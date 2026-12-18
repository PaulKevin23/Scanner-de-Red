import os
import re
import json
import time
import ipaddress
import subprocess
from concurrent.futures import ThreadPoolExecutor

import requests
from dotenv import load_dotenv
from scapy.all import ARP, Ether, srp, conf, get_if_hwaddr
from supabase import create_client, Client

load_dotenv()
url = os.environ.get("SUPABASE_URL")
key = os.environ.get("SUPABASE_KEY")
supabase: Client = create_client(url, key)


def obtener_config_red_automatica():
    # conf.route.route devuelve (interfaz, ip_local, gateway)
    interfaz, ip_local, gateway = conf.route.route("8.8.8.8")
    nombre_interfaz = interfaz if isinstance(interfaz, str) else getattr(interfaz, "name", "Desconocida")
    partes = ip_local.split(".")
    subred = f"{partes[0]}.{partes[1]}.{partes[2]}.0/24"
    return subred, interfaz, nombre_interfaz, ip_local


def obtener_fabricante(mac):
    # 1) Base OUI offline de Scapy (instantánea)
    try:
        marca = conf.manufdb._get_manuf(mac)
        if marca and marca.lower() != mac.lower():
            return marca
    except Exception:
        pass
    # 2) Respaldo: API online (límite de 1 consulta por segundo)
    try:
        r = requests.get(f"https://api.macvendors.com/{mac}", timeout=3)
        time.sleep(1)
        if r.status_code == 200:
            return r.text
    except Exception:
        pass
    return "Desconocido"


def _ping(ip):
    subprocess.run(["ping", "-n", "1", "-w", "400", str(ip)], capture_output=True)


def scan_arp_table(subred):
    """Ping sweep + lectura de la tabla ARP de Windows (no depende de Npcap)."""
    red = ipaddress.ip_network(subred)
    with ThreadPoolExecutor(100) as ex:
        list(ex.map(_ping, red.hosts()))
    salida = subprocess.run(["arp", "-a"], capture_output=True, text=True).stdout
    encontrados = {}
    patron = r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})"
    for ip, mac in re.findall(patron, salida, re.I):
        mac = mac.replace("-", ":").lower()
        if (ipaddress.ip_address(ip) in red
                and not ip.endswith(".255")
                and mac != "ff:ff:ff:ff:ff:ff"):
            encontrados[ip] = mac
    return encontrados


def scan_network(ip_range, interfaz, ip_local):
    print(f"Escaneando la red: {ip_range} mediante la interfaz activa...")

    # Escaneo ARP con Scapy
    paquete = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip_range)
    ans, _ = srp(paquete, timeout=4, retry=3, inter=0.01, verbose=0, iface=interfaz)
    por_mac = {}
    for _, recibido in ans:
        por_mac[recibido.hwsrc.lower()] = recibido.psrc

    # Complemento: ping sweep + tabla ARP del sistema
    print("Complementando con ping sweep y tabla ARP del sistema...")
    for ip, mac in scan_arp_table(ip_range).items():
        por_mac.setdefault(mac, ip)

    # Tu propia PC (el ARP scan nunca la ve)
    try:
        mi_mac = get_if_hwaddr(interfaz).lower()
        por_mac.setdefault(mi_mac, ip_local)
    except Exception as e:
        print(f"No se pudo obtener la MAC propia: {e}")

    print("Identificando fabricantes...")
    devices = []
    for mac, ip in por_mac.items():
        devices.append({
            "ip_address": ip,
            "mac_address": mac,
            "vendor": obtener_fabricante(mac),
            "status": "online",
        })
    return devices


def update_database(devices):
    print(f"Se encontraron {len(devices)} dispositivos. Sincronizando con Supabase...")
    for dev in devices:
        supabase.table("devices").upsert(dev, on_conflict="mac_address").execute()
        print(f"Registrado -> IP: {dev['ip_address']} | MAC: {dev['mac_address']} | Marca: {dev['vendor']}")


def guardar_local(devices, ruta="ultimo_escaneo.json"):
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(devices, f, indent=2, ensure_ascii=False)
    print(f"Escaneo guardado localmente en {ruta}")


if __name__ == "__main__":
    target_ip, iface, nombre_iface, ip_local = obtener_config_red_automatica()
    print(f"Subred detectada: {target_ip} | Interfaz activa: {nombre_iface} | IP local: {ip_local}")

    found_devices = scan_network(target_ip, iface, ip_local)

    if found_devices:
        guardar_local(found_devices)
        try:
            update_database(found_devices)
            print("Sincronización completada.")
        except Exception as e:
            print(f"No se pudo sincronizar con Supabase: {e}")
    else:
        print("No se encontraron dispositivos. Verifica la conexión o permisos.")