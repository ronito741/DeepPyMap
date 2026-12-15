#!/usr/bin/env python3
import html
import ipaddress
import json
import math
import os
import queue
import random
import re
import shlex
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.parse
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from tkinter import filedialog, messagebox, ttk

try:
    import resource
except ImportError:
    resource = None

try:
    from scapy.all import ARP, Ether, srp  # type: ignore
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

MAX_FD = 1024
if resource is not None:
    try:
        s, h = resource.getrlimit(resource.RLIMIT_NOFILE)
        if s < 8192:
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(8192, h), h))
        MAX_FD, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    except Exception:
        pass


def safe_workers(requested: int, min_floor: int = 1) -> int:
    return max(min_floor, min(requested, max(min_floor, MAX_FD // 4)))


IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0

SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1,
    "INFO": 0,
}

SEVERITY_EMOJIS = {
    "CRITICAL": "🚨",
    "HIGH": "🔥",
    "MEDIUM": "⚠️",
    "LOW": "ℹ️",
    "INFO": "📝",
}


def format_severity_badge(sev: str) -> str:
    clean_sev = sev.strip().upper()
    emoji = SEVERITY_EMOJIS.get(clean_sev, "🔍")
    return f"{emoji} {clean_sev}"


def classify_finding_emoji(desc: str) -> str:
    low = desc.lower()
    if "cve-" in low:
        return "💥 [CVE]"
    if any(k in low for k in ("/.env", "/.git", "unauthenticated", "backdoor", "path traversal", "kubelet", "etcd")):
        return "🔑 [EXPOSURE]"
    if any(k in low for k in ("tls", "ssl", "cipher", "certificate", "self-signed")):
        return "🔒 [TLS/CERT]"
    if any(k in low for k in ("http", "cors", "cookie", "hsts", "x-frame", "header leak", "swagger", "actuator", "admin", "robots.txt")):
        return "🌐 [WEB/API]"
    if any(k in low for k in ("firewall", "unfiltered", "stateless", "ack probe")):
        return "🧱 [FIREWALL]"
    if any(k in low for k in ("smb", "ftp", "telnet", "snmp", "postgresql", "rtsp", "openssh", "mqtt", "upnp", "adb")):
        return "🛡️ [SERVICE]"
    return "🔍 [AUDIT]"


def format_finding_label(desc: str) -> str:
    return f"{classify_finding_emoji(desc)} {desc}"


OUI_CACHE_DIR = os.path.join(os.path.expanduser("~"), ".deeppymap")
OUI_CACHE_FILE = os.path.join(OUI_CACHE_DIR, "global_oui_db.json")
OUI_META_FILE = os.path.join(OUI_CACHE_DIR, "global_oui_meta.json")

# Comprehensive 200+ global vendor seed prefixes (Routers/ISPs, Cameras, TVs, Mobile, IoT, Printers, Enterprise, SBCs)
SEED_OUI_VENDORS = {
    # Virtualization & Cloud
    "00:50:56": "VMware", "00:0C:29": "VMware", "00:05:69": "VMware", "00:1C:14": "VMware",
    "08:00:27": "Oracle VirtualBox", "52:54:00": "QEMU / KVM", "00:15:5D": "Microsoft Hyper-V",
    "00:16:3E": "Xen / Docker", "02:42:AC": "Docker Container",
    # Single-Board Computers & Microcontrollers
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi", "2C:CF:67": "Raspberry Pi", "D8:3A:DD": "Raspberry Pi",
    "24:0A:C4": "Espressif (ESP32/8266)", "30:AE:A4": "Espressif (ESP32/8266)",
    "A4:CF:12": "Espressif (ESP32/8266)", "EC:FA:BC": "Espressif (ESP32/8266)",
    "84:CC:A8": "Espressif (ESP32/8266)", "7C:9E:BD": "Espressif (ESP32/8266)",
    "C8:C9:A3": "Espressif (ESP32/8266)", "48:3F:DA": "Espressif (ESP32/8266)",
    "90:A2:DA": "Arduino", "A8:61:0A": "Arduino",
    # ISP Gateways, Modems & Consumer Routers (Ubee, Arris, Netgear, TP-Link, ASUS, Linksys, D-Link, MikroTik, Ubiquiti)
    "00:1A:2B": "Ubee / Ayecom Gateway", "64:7C:34": "Ubee Interactive", "00:26:5B": "Ubee Interactive",
    "00:1D:D5": "Arris / Motorola", "00:15:9A": "Arris Group", "20:3D:66": "Arris Group",
    "84:94:8C": "Hitron Technologies", "00:26:42": "Hitron Technologies",
    "E8:ED:05": "Technicolor / Sagemcom", "00:1E:69": "Technicolor", "34:8A:AE": "Sagemcom",
    "00:26:F2": "Netgear", "28:C6:8E": "Netgear", "20:4E:7F": "Netgear", "A0:40:A0": "Netgear",
    "C0:3F:0E": "Netgear", "E4:F4:C6": "Netgear", "9C:3D:CF": "Netgear",
    "50:C7:BF": "TP-Link", "C0:25:E9": "TP-Link", "98:DA:C4": "TP-Link", "B0:BE:76": "TP-Link",
    "14:CC:20": "TP-Link", "EC:08:6B": "TP-Link", "F4:F2:6D": "TP-Link", "60:E3:27": "TP-Link",
    "04:D9:F5": "ASUS", "1C:87:2C": "ASUS", "2C:FD:A1": "ASUS", "38:D5:47": "ASUS",
    "AC:9E:17": "ASUS", "F0:2F:74": "ASUS", "00:1E:46": "Cisco / Linksys", "C0:56:27": "Linksys",
    "1C:7E:E5": "D-Link", "B8:A3:86": "D-Link", "C8:BE:19": "D-Link", "28:10:7B": "D-Link",
    "78:8A:20": "Ubiquiti UniFi", "F0:9F:C2": "Ubiquiti UniFi", "24:5A:4C": "Ubiquiti UniFi",
    "B4:FB:E4": "Ubiquiti UniFi", "74:83:C2": "Ubiquiti UniFi", "68:D7:9A": "Ubiquiti UniFi",
    "4C:5E:0C": "MikroTik", "64:D1:54": "MikroTik", "D4:CA:6D": "MikroTik", "E4:8D:8C": "MikroTik",
    "00:1A:A1": "Cisco Systems", "00:26:99": "Cisco Systems", "00:18:0A": "Cisco Meraki",
    "00:0B:86": "Aruba Networks", "24:DE:C6": "Aruba Networks", "00:09:0F": "Fortinet",
    "90:6C:AC": "Fortinet", "00:1B:17": "Palo Alto Networks", "00:17:C5": "SonicWall",
    "00:08:A2": "ADI / pfSense Appliance", "00:90:0B": "Lanner / Firewall Appliance",
    # Apple (iPhone, iPad, Mac, Apple TV, HomePod)
    "A4:83:E7": "Apple", "F0:18:98": "Apple", "00:1B:63": "Apple", "AC:BC:32": "Apple",
    "14:7D:DA": "Apple", "00:1E:C2": "Apple", "28:CF:E9": "Apple", "3C:15:C2": "Apple",
    "60:F8:1D": "Apple", "88:66:5A": "Apple", "F4:5C:89": "Apple", "D0:03:4B": "Apple",
    "78:4F:43": "Apple", "BC:52:B7": "Apple", "DC:2B:2A": "Apple", "98:01:A7": "Apple",
    # Samsung, Google, LG, Sony, Xiaomi, Motorola, Huawei
    "F4:42:8F": "Samsung", "00:12:FB": "Samsung", "8C:77:12": "Samsung", "CC:07:AB": "Samsung",
    "50:01:BB": "Samsung", "84:25:DB": "Samsung", "BC:14:85": "Samsung", "D0:22:BE": "Samsung",
    "F4:F5:D8": "Google (Nest/Pixel/Cast)", "54:60:09": "Google (Nest/Pixel/Cast)",
    "44:07:0B": "Google Nest", "18:B4:30": "Google Nest", "64:16:66": "Google Nest",
    "3C:5A:B4": "Google", "94:EB:2C": "Google", "A4:77:33": "Google",
    "00:1E:75": "LG Electronics", "34:4D:F7": "LG Electronics", "A8:23:FE": "LG Electronics",
    "10:F9:6F": "LG Electronics", "64:99:5D": "LG Electronics", "78:5D:C8": "LG Electronics",
    "00:1D:BA": "Sony", "00:24:BE": "Sony PlayStation", "78:C8:81": "Sony PlayStation",
    "F8:46:1C": "Sony PlayStation", "28:0D:FC": "Sony Interactive",
    "64:B4:73": "Xiaomi", "28:6C:07": "Xiaomi", "7C:1D:D9": "Xiaomi",
    "00:0C:E7": "MediaTek / Android", "00:08:22": "InPro / Android",
    # Smart TVs, Streaming Sticks & Audio (Roku, Amazon Fire/Echo, Sonos, Vizio, Bose)
    "D8:EB:46": "Roku", "B0:A7:37": "Roku", "AC:3A:7A": "Roku", "C8:3A:6B": "Roku",
    "DC:3A:5E": "Roku", "84:EA:ED": "Roku",
    "44:65:0D": "Amazon (Echo/Fire TV)", "FC:65:DE": "Amazon (Echo/Fire TV)",
    "68:37:E9": "Amazon (Echo/Fire TV)", "74:C2:46": "Amazon Technologies",
    "A0:02:DC": "Amazon Technologies", "F0:F0:A4": "Amazon Technologies",
    "00:0E:58": "Sonos", "5C:AA:FD": "Sonos", "94:9F:3E": "Sonos", "34:7E:5C": "Sonos",
    "A4:8D:3B": "Vizio Smart TV", "00:19:9D": "Vizio Smart TV",
    "04:52:C7": "Bose Corporation", "08:DF:1F": "Bose Corporation",
    # Gaming Consoles
    "98:B6:E9": "Nintendo", "E0:0C:7F": "Nintendo", "7C:BB:8A": "Nintendo", "00:1F:32": "Nintendo",
    "00:50:F2": "Microsoft / Xbox", "7C:1E:52": "Microsoft / Xbox", "28:18:78": "Microsoft / Xbox",
    "98:5F:D3": "Microsoft Surface/Xbox", "C8:3F:26": "Microsoft Xbox",
    # IP Cameras, NVRs & Security (Hikvision, Dahua, Reolink, Wyze, Ring, Axis, Amcrest)
    "00:12:41": "Hikvision", "44:19:B6": "Hikvision", "C0:56:E3": "Hikvision",
    "BC:AD:28": "Hikvision", "54:C4:15": "Hikvision", "18:68:CB": "Hikvision",
    "3C:EF:8C": "Dahua Technology", "90:02:A9": "Dahua Technology", "E0:50:8B": "Dahua Technology",
    "EC:71:DB": "Reolink", "2C:AA:8E": "Wyze Labs", "D0:3F:27": "Wyze Labs",
    "34:3E:A4": "Ring LLC", "54:E0:19": "Ring LLC", "9C:76:13": "Ring LLC",
    "00:40:8C": "Axis Communications", "AC:CC:8E": "Axis Communications",
    "9C:8E:CD": "Amcrest Technologies",
    # Smart Home & Lighting (Philips Hue, Belkin Wemo, Tuya, Shelly, Lutron, Ecobee)
    "00:17:88": "Philips Hue", "EC:B5:FA": "Philips Hue",
    "14:91:82": "Belkin / Wemo", "EC:1A:59": "Belkin / Wemo",
    "D8:F1:5B": "Tuya Smart IoT", "50:8A:06": "Tuya Smart IoT", "10:D5:61": "Tuya Smart IoT",
    "8C:AA:B5": "Shelly / Allterco", "E8:DB:84": "Shelly / Allterco",
    "44:61:32": "Ecobee Thermostat", "00:D0:2D": "Honeywell / Resideo",
    # Printers & Scanners (HP, Brother, Epson, Canon, Xerox, Kyocera, Zebra)
    "3C:D9:2B": "HP Inc.", "00:21:5A": "HP Inc.", "00:0E:7F": "HP Inc.", "10:1F:74": "HP Inc.",
    "00:1B:A9": "Brother Printer", "30:05:5C": "Brother Printer", "00:80:77": "Brother Printer",
    "00:00:48": "Epson Printer", "00:26:AB": "Epson Printer", "44:D2:44": "Epson Printer",
    "00:1E:8F": "Canon Printer", "18:0C:AC": "Canon Printer", "88:87:17": "Canon Printer",
    "00:00:AA": "Xerox", "9C:93:4E": "Xerox", "00:17:C8": "Kyocera",
    "00:07:4D": "Zebra Technologies", "AC:3F:A4": "Zebra Technologies",
    # NAS & Storage
    "00:11:32": "Synology NAS", "90:09:D0": "Synology NAS",
    "00:08:9B": "QNAP NAS", "24:5E:BE": "QNAP NAS",
    "00:90:A9": "Western Digital", "00:14:EE": "Western Digital",
    # PCs, Motherboards, NICs & Chipsets (Intel, Dell, Lenovo, Realtek, Broadcom, ASRock, MSI)
    "00:1E:65": "Intel", "3C:F0:11": "Intel", "8C:8D:28": "Intel", "A4:4C:C8": "Intel",
    "00:14:22": "Dell", "18:03:73": "Dell", "B8:CA:3A": "Dell", "F8:DB:88": "Dell",
    "00:06:1B": "Lenovo", "28:D2:44": "Lenovo", "98:FA:9B": "Lenovo",
    "70:85:C2": "ASRock", "D8:CB:8A": "MSI", "00:E0:4C": "Realtek", "52:54:00": "Realtek/QEMU",
    "B8:D7:AF": "Murata / IoT", "7C:2F:80": "Gigaset / Smart",
}

GLOBAL_OUI_DB: dict[str, str] = {}
OUI_LAST_SYNC_TIME: str = "Built-in + Local System DB"


def _load_local_system_ouis() -> dict[str, str]:
    """Merge built-in global seeds, Nmap nmap-mac-prefixes, Wireshark manuf, and cached IEEE registries."""
    global OUI_LAST_SYNC_TIME
    db: dict[str, str] = {}

    # 1. Start with built-in 200+ global vendor seed prefixes
    for k, v in SEED_OUI_VENDORS.items():
        db[k.replace(":", "").upper()] = v

    # 2. Merge Nmap nmap-mac-prefixes if installed on system
    nmap_paths = [
        "/usr/share/nmap/nmap-mac-prefixes",
        "/usr/local/share/nmap/nmap-mac-prefixes",
        r"C:\Program Files (x86)\Nmap\nmap-mac-prefixes",
        r"C:\Program Files\Nmap\nmap-mac-prefixes",
    ]
    for p in nmap_paths:
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split(None, 1)
                        if len(parts) == 2 and len(parts[0]) == 6:
                            db[parts[0].upper()] = parts[1].strip()
                break
            except Exception:
                pass

    # 3. Merge Wireshark manuf file (covers 24-bit MA-L, 28-bit MA-M, and 36-bit MA-S prefixes)
    manuf_paths = [
        "/usr/share/wireshark/manuf",
        "/etc/manuf",
        r"C:\Program Files\Wireshark\manuf",
    ]
    for p in manuf_paths:
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split("\t")
                        if len(parts) >= 2:
                            raw_prefix = parts[0].split("/")[0].replace(":", "").replace("-", "").upper()
                            vendor = (parts[2].strip() if len(parts) >= 3 and parts[2].strip() else parts[1].strip())
                            if len(raw_prefix) in (6, 7, 9) and vendor:
                                db[raw_prefix] = vendor
                break
            except Exception:
                pass

    # 4. Merge user-cached Global IEEE DB if synced previously
    if os.path.isfile(OUI_CACHE_FILE):
        try:
            with open(OUI_CACHE_FILE, "r", encoding="utf-8") as f:
                cached = json.load(f)
            if isinstance(cached, dict) and cached:
                db.update(cached)
            if os.path.isfile(OUI_META_FILE):
                with open(OUI_META_FILE, "r", encoding="utf-8") as mf:
                    meta = json.load(mf)
                if meta.get("synced_at"):
                    OUI_LAST_SYNC_TIME = f"IEEE Synced {meta['synced_at']}"
        except Exception:
            pass

    return db


GLOBAL_OUI_DB.update(_load_local_system_ouis())


def sync_global_ieee_oui_database(progress_cb=None) -> tuple[int, str]:
    """Download official IEEE MA-L (/24), MA-M (/28), and MA-S (/36) registries and record sync timestamp."""
    import csv
    import io
    global OUI_LAST_SYNC_TIME

    sources = [
        ("MA-L (24-bit Global OUI)", "https://standards-oui.ieee.org/oui/oui.csv"),
        ("MA-M (28-bit Medium Block)", "https://standards-oui.ieee.org/oui28/mam.csv"),
        ("MA-S (36-bit Small Block)", "https://standards-oui.ieee.org/oui36/oui36.csv"),
    ]
    merged: dict[str, str] = {}
    for idx, (label, url) in enumerate(sources, 1):
        if progress_cb:
            progress_cb(f"Downloading {label} ({idx}/{len(sources)}) from IEEE...")
        req = urllib.request.Request(url, headers={"User-Agent": "DeepPyMap-GlobalOUI/9.5"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw_txt = resp.read().decode("utf-8", errors="ignore")
        reader = csv.reader(io.StringIO(raw_txt))
        next(reader, None)
        for row in reader:
            if len(row) >= 3:
                prefix = re.sub(r"[^0-9A-Fa-f]", "", row[1]).upper()
                org = row[2].strip()
                if len(prefix) in (6, 7, 9) and org and org != "IEEE Registration Authority":
                    merged[prefix] = org

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if merged:
        os.makedirs(OUI_CACHE_DIR, exist_ok=True)
        with open(OUI_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(merged, f)
        with open(OUI_META_FILE, "w", encoding="utf-8") as mf:
            json.dump({"synced_at": now_str, "count": len(merged)}, mf)
        GLOBAL_OUI_DB.update(merged)
        OUI_LAST_SYNC_TIME = f"IEEE Synced {now_str}"
    return len(GLOBAL_OUI_DB), OUI_LAST_SYNC_TIME


def lookup_vendor(mac: str) -> str:
    """Resolve any MAC address worldwide across 36-bit (MA-S), 28-bit (MA-M), and 24-bit (MA-L) IEEE blocks."""
    if not mac or mac == "-":
        return "-"
    hex_only = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(hex_only) < 6:
        return "Unknown"

    for plen in (9, 7, 6):
        if len(hex_only) >= plen:
            hit = GLOBAL_OUI_DB.get(hex_only[:plen])
            if hit:
                return hit

    try:
        first_octet = int(hex_only[:2], 16)
        if first_octet & 0x02:
            return "Randomized / Private MAC (iOS/Android/Win11)"
    except ValueError:
        pass
    return "Unknown Vendor"


def classify_device_type(
    ip: str,
    gw: str | None,
    vendor: str,
    device_name: str,
    model_info: str,
    layers: list[str],
    open_ports: list[int] | None = None,
) -> str:
    """Classify any discovered host into 22+ global hardware/OS categories."""
    blob = f"{vendor} {device_name} {model_info} {' '.join(layers)}".lower()
    ports = set(open_ports or [])

    if gw and ip == gw:
        return "🌐 Router / ISP Gateway"
    if any(k in blob for k in ("onvif", "camera", "ipcam", "hikvision", "dahua", "reolink", "amcrest", "wyze", "ring", "axis", "bosch", "hanwha", "vivotek", "nvr", "dvr")) or 554 in ports or 37777 in ports:
        return "📷 IP Camera / NVR"
    if any(k in blob for k in ("printer", "ipp", "jetdirect", "laserjet", "officejet", "deskjet", "epson", "brother", "canon", "xerox", "ricoh", "kyocera", "lexmark", "zebra", "konica")) or 9100 in ports or 631 in ports or 515 in ports:
        return "🖨️ Printer / Scanner"
    if any(k in blob for k in ("synology", "qnap", "nas", "diskstation", "truenas", "freenas", "asustor", "terramaster", "drobo", "western digital", "mycloud")):
        return "💾 NAS / Storage Server"
    if any(k in blob for k in ("playstation", "ps4", "ps5", "xbox", "nintendo", "switch", "steam deck", "valve")):
        return "🎮 Gaming Console"
    if any(k in blob for k in ("roku", "chromecast", "google cast", "apple tv", "appletv", "fire tv", "firetv", "bravia", "webos", "tizen", "smart tv", "sonos", "bose", "denon", "yamaha", "onkyo", "marantz", "airplay", "kodi", "plex", "vizio", "hisense", "tcl")) or 8008 in ports or 8009 in ports:
        return "📺 Smart TV / Streaming"
    if any(k in blob for k in ("voip", "sip", "polycom", "yealink", "grandstream", "cisco ip phone", "avaya", "snom", "fanvil")) or 5060 in ports or 5061 in ports:
        return "☎️ VoIP / SIP Phone"
    if any(k in blob for k in ("echo", "alexa", "google home", "nest", "hue", "espressif", "tuya", "shelly", "wemo", "kasa", "tapo", "smart plug", "thermostat", "ecobee", "honeywell", "lutron", "zigbee", "zwave", "matter", "homekit", "home assistant", "sonoff", "aqara")) or 1883 in ports or 8883 in ports:
        return "💡 Smart Home / IoT"
    if any(k in blob for k in ("whirlpool", "lg thinq", "samsung family", "refrigerator", "washer", "dryer", "roomba", "irobot", "roborock", "ecovacs", "dishwasher", "oven")):
        return "🏠 Smart Appliance"
    if any(k in blob for k in ("tesla", "chargepoint", "wallbox", "enphase", "solaredge", "fronius", "sma solar", "inverter", "ev charger")):
        return "⚡ Energy / EV / Solar"
    if any(k in blob for k in ("siemens", "rockwell", "allen-bradley", "schneider", "modbus", "bacnet", "omron", "mitsubishi electric", "plc", "scada")) or 502 in ports or 47808 in ports:
        return "🏭 Industrial PLC / OT"
    if any(k in blob for k in ("iphone", "ipad", "android", "pixel", "galaxy", "oneplus", "xiaomi", "redmi", "huawei", "oppo", "vivo", "motorola", "randomized / private mac")) or 62078 in ports:
        return "📱 Mobile / Tablet"
    if any(k in blob for k in ("vmware", "virtualbox", "qemu", "kvm", "hyper-v", "proxmox", "esxi", "docker", "container")):
        return "☁️ VM / Container"
    if any(k in blob for k in ("raspberry pi", "esp32", "esp8266", "arduino", "beaglebone", "jetson", "odroid", "dropbear", "openwrt", "orange pi")):
        return "📟 Embedded / SBC"
    if any(k in blob for k in ("ubiquiti", "unifi", "cisco", "meraki", "mikrotik", "netgear", "tp-link", "asus", "aruba", "ruckus", "fortinet", "palo alto", "sonicwall", "pfsense", "opnsense", "access point", "switch", "gateway", "arris", "ubee", "modem")):
        return "📡 Network Infra / AP"
    if any(k in blob for k in ("macbook", "imac", "mac mini", "mac studio", "mac pro", "apple")) and 62078 not in ports:
        return "🍎 Mac Workstation"
    if any(k in blob for k in ("windows", "workstation", "desktop", "laptop", "nbns", "dell", "lenovo", "hp inc", "acer", "msi", "razer", "surface")) or 3389 in ports or 135 in ports or 5357 in ports:
        return "🪟 Windows PC / Server"
    if any(k in blob for k in ("ubuntu", "debian", "fedora", "kali", "red hat", "centos", "arch", "suse", "linux", "openssh")) or (22 in ports and 3389 not in ports):
        return "🐧 Linux / Unix Host"
    return "🖥️ Network Device"


TCP_PROBES = {
    "http": (
        b"GET / HTTP/1.1\r\nHost: {host}\r\n"
        b"User-Agent: DeepPyMap/9.7\r\nConnection: close\r\n\r\n"
    ),
    "redis": b"INFO server\r\n",
    "smtp": b"EHLO deeppymap.local\r\n",
    "docker": (
        b"GET /version HTTP/1.1\r\nHost: {host}\r\n"
        b"Connection: close\r\n\r\n"
    ),
    "rtsp": b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: DeepPyMap/9.7\r\n\r\n",
    "mqtt": b"\x10\x10\x00\x04MQTT\x04\x02\x00\x3c\x00\x04dpm9",
    "postgres": b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
    "rdp": (
        b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"
    ),
    "ldap": (
        b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"
    ),
    "modbus": (
        b"\x00\x01\x00\x00\x00\x06\x01\x2b\x0e\x01\x00"
    ),
    "sip": (
        b"OPTIONS sip:nm@{host} SIP/2.0\r\n"
        b"Via: SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-dpm9\r\n"
        b"From: <sip:audit@deeppymap.local>;tag=1\r\n"
        b"To: <sip:nm@{host}>\r\nCall-ID: dpm9-probe\r\n"
        b"CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ),
    "winrm": (
        b"POST /wsman HTTP/1.1\r\nHost: {host}\r\n"
        b"Content-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: 0\r\n\r\n"
    ),
    "memcached": b"version\r\n",
    "mongodb": (
        b"\x3a\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00"
        b"\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff"
        b"\x13\x00\x00\x00\x10ismaster\x00\x01\x00\x00\x00\x00"
    ),
    "smb": (
        b"\x00\x00\x00\x54\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xfe"
        b"\x00\x00\x00\x00\x00\x31\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x31\x2e"
        b"\x30\x00\x02\x4c\x4d\x31\x2e\x32\x58\x30\x30\x32\x00\x02\x4e\x54"
        b"\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00\x02\x53\x4d\x42\x20\x32\x2e"
        b"\x30\x30\x32\x00\x02\x53\x4d\x42\x20\x32\x2e\x3f\x3f\x3f\x00"
    ),
}

UDP_PROBES = {
    53: (
        b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x07version\x04bind\x00\x00\x10\x00\x03"
    ),
    69: b"\x00\x01nonexistent\x00octet\x00",
    111: (
        b"\x80\x00\x00\x28\x72\xfe\x1d\x13\x00\x00\x00\x00"
        b"\x00\x00\x00\x02\x00\x01\x86\xa0\x00\x00\x00\x02"
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00"
    ),
    123: b"\x1b" + 47 * b"\x00",
    137: (
        b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
    ),
    161: (
        b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04"
        b"\x71\xb4\xb5\x68\x02\x01\x00\x02\x01\x00\x30\x0b"
        b"\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"
    ),
    500: (
        b"\x00" * 16 + b"\x01\x10\x02\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x30\x00\x00\x00\x14\x00\x00\x00\x01"
        b"\x00\x00\x00\x01\x00\x00\x00\x08\x01\x01\x00\x00"
    ),
    1900: (
        b"M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\n"
        b'MAN:"ssdp:discover"\r\nST:ssdp:all\r\nMX:1\r\n\r\n'
    ),
    5353: (
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"
    ),
    11211: b"\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n",
}

SIGS = [
    (r"OpenSSH[_\s]+([\d\.p]+)", "OpenSSH"),
    (r"Apache/([\d\.]+)", "Apache HTTP Server"),
    (r"nginx/([\d\.]+)", "nginx"),
    (r"Microsoft-IIS/([\d\.]+)", "Microsoft IIS"),
    (r"Cloudflare", "Cloudflare"),
    (r"vsFTPd ([\d\.]+)", "vsFTPd"),
    (r"ProFTPD ([\d\.]+)", "ProFTPD"),
    (r"Postfix", "Postfix"),
    (r"redis_version:([\d\.]+)", "Redis"),
    (r"MariaDB|([\d\.]+)-MariaDB", "MariaDB"),
    (r"MySQL\s+([\d\.]+)", "MySQL"),
    (r"PostgreSQL", "PostgreSQL"),
    (r"Dropbear sshd ([\d\.]+)", "Dropbear"),
    (r"lighttpd/([\d\.]+)", "lighttpd"),
    (r"Docker/([\d\.]+)", "Docker Engine"),
    (r"Jetty\(([\d\.]+)", "Eclipse Jetty"),
    (r"Werkzeug/([\d\.]+)", "Werkzeug"),
    (r"Express", "Node.js Express"),
]

CVE_RULES = [
    (
        r"Apache/2\.4\.(49|50)\b",
        "CRITICAL",
        "Apache 2.4.49/2.4.50 Path Traversal & RCE (CVE-2021-41773 / CVE-2021-42013)",
        "Upgrade Apache HTTP Server immediately to 2.4.51 or later and ensure `Require all denied` is set on the root filesystem directory.",
    ),
    (
        r"vsFTPd 2\.3\.4\b",
        "CRITICAL",
        "vsFTPd 2.3.4 Backdoor Command Execution (CVE-2011-2523)",
        "Replace vsFTPd 2.3.4 with a verified distro package (`sudo apt install --reinstall vsftpd`) or migrate to SFTP over SSH.",
    ),
    (
        r"OpenSSH[_\s]+([1-6]\.|7\.[0-6]\b)",
        "MEDIUM",
        "Legacy OpenSSH < 7.7 (User Enumeration CVE-2018-15473 / outdated crypto)",
        "Upgrade OpenSSH to 9.8p1+ and set `MaxAuthTries 3`, `PermitRootLogin no`, and `PasswordAuthentication no` in `/etc/ssh/sshd_config`.",
    ),
    (
        r"OpenSSH[_\s]+(8\.[5-9]|9\.[0-7])p1",
        "HIGH",
        "Check OpenSSH regreSSHion patch status (CVE-2024-6387)",
        "Update `openssh-server` via OS security repositories to >= 9.8p1 (or vendor backport) and set `LoginGraceTime 0` if immediate patching is delayed.",
    ),
    (
        r"nginx/1\.(1[0-9]|20)\.",
        "LOW",
        "End-of-life nginx branch (< 1.22) - verify security backports",
        "Upgrade nginx to a supported mainline/stable branch (>= 1.26) and set `server_tokens off;` in `nginx.conf`.",
    ),
    (
        r"Microsoft-IIS/(6\.0|7\.[05]|8\.[05])\b",
        "HIGH",
        "End-of-life Microsoft IIS version (< 10.0)",
        "Migrate web applications to a supported Windows Server release running IIS 10.0+ with TLS 1.2/1.3 enforced.",
    ),
    (
        r"ProFTPD 1\.3\.5\b",
        "HIGH",
        "ProFTPD 1.3.5 mod_copy Unauthenticated File Copy (CVE-2015-3306)",
        "Upgrade ProFTPD to >= 1.3.6 and disable `mod_copy` unless strictly required.",
    ),
    (
        r"Werkzeug/(0\.|1\.0\.|2\.[0-2]\.)",
        "MEDIUM",
        "Outdated Python Werkzeug debugger/server release",
        "Never expose Flask/Werkzeug development servers in production; deploy behind Gunicorn/uWSGI + nginx and upgrade Werkzeug >= 3.0.3.",
    ),
]

REMEDIATION_PLAYBOOKS = [
    ("SMBv1", "Disable SMBv1 immediately: Windows PowerShell `Set-SmbServerConfiguration -EnableSMB1Protocol $false`; Linux Samba `/etc/samba/smb.conf`: `server min protocol = SMB2`."),
    ("Deprecated TLS", "Disable TLS 1.0/1.1 in server config (nginx: `ssl_protocols TLSv1.2 TLSv1.3;`; Apache: `SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1`) and reload the service."),
    ("Weak TLS cipher", "Configure AEAD-only cipher suites (ECDHE + AES-GCM / ChaCha20-Poly1305) and disable RC4, 3DES, DES, and NULL ciphers."),
    ("Self-signed TLS", "Replace self-signed certificates with certificates issued by an internal PKI or Let's Encrypt ACME client."),
    ("TLS certificate expired", "Renew the X.509 certificate immediately and automate renewal via certbot or internal PKI rotation."),
    ("Unauthenticated Docker API", "Bind Docker daemon only to local UNIX socket (`unix:///var/run/docker.sock`) or require mutual TLS (`--tlsverify`) and firewall TCP 2375."),
    ("Unauthenticated Redis", "Bind Redis to `127.0.0.1`, enable `requirepass` / ACLs in `redis.conf`, and block TCP 6379 at the host firewall."),
    ("Unauthenticated MQTT", "Enable username/password authentication (`allow_anonymous false` in `mosquitto.conf`) and enforce TLS on TCP 8883."),
    ("Android Debug Bridge", "Disable network ADB (`adb usb` or `setprop service.adb.tcp.port -1`) and block TCP 5555 on untrusted networks."),
    ("Kubernetes Kubelet", "Set `--anonymous-auth=false` and `--authorization-mode=Webhook` in kubelet configuration and restrict TCP 10250 to the control plane."),
    ("Cleartext FTP", "Disable cleartext FTP (port 21) and migrate file transfers to SFTP (SSH port 22) or explicit FTPS."),
    ("Insecure Telnet", "Stop and disable the Telnet daemon (`systemctl disable --now telnet.socket`) and use key-based SSH."),
    ("Unencrypted HTTP", "Redirect all HTTP (port 80/8080) traffic to HTTPS (443) with a 301 permanent redirect."),
    ("Missing HSTS", "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to all HTTPS responses."),
    ("Missing X-Frame-Options", "Add `Content-Security-Policy: frame-ancestors 'self'` and `X-Frame-Options: SAMEORIGIN` headers."),
    ("Missing X-Content-Type-Options", "Add `X-Content-Type-Options: nosniff` to prevent MIME-sniffing attacks."),
    ("Header leak", "Suppress version disclosure headers (`server_tokens off;` in nginx; `ServerTokens Prod` and `ServerSignature Off` in Apache)."),
    ("/.env", "Remove `.env` from the web root immediately, block dotfiles in web server config (`location ~ /\\. { deny all; }`), and rotate all exposed secrets/keys."),
    ("/.git/HEAD", "Remove `.git` from the deployed web directory and deny access to hidden files (`location ~ /\\. { deny all; }`)."),
    ("/swagger.json", "Restrict OpenAPI/Swagger documentation endpoints to internal networks or authenticated developer roles."),
    ("/actuator/health", "Restrict Spring Boot Actuator endpoints (`management.endpoints.web.exposure.include=health`) behind authentication or management VLAN."),
    ("unsafe HTTP methods", "Disable unused HTTP methods (`PUT`, `DELETE`, `TRACE`, `CONNECT`) in web server or reverse proxy configuration."),
    ("Permissive CORS", "Replace `Access-Control-Allow-Origin: *` with an explicit allowlist of trusted origins when `Access-Control-Allow-Credentials: true` is enabled."),
    ("Cookie missing", "Set `HttpOnly; Secure; SameSite=Lax` flags on all session and authentication cookies."),
    ("PostgreSQL", "Set `ssl = on` in `postgresql.conf` and enforce `hostssl` rules in `pg_hba.conf`."),
    ("SNMPv2c", "Disable SNMPv2c `'public'` community strings, restrict UDP 161 via ACLs, and migrate to SNMPv3 with `authPriv`."),
    ("Unfiltered", "Configure a stateful host firewall (`ufw enable` or `nftables` stateful `ct state established,related accept`) so unsolicited ACK packets are dropped."),
    ("SMB signing", "Enforce SMB message signing via Group Policy ('Microsoft network server: Digitally sign communications (always)') or Samba `server signing = mandatory` to prevent NTLM relay attacks."),
    ("RDP without NLA", "Enable Network Level Authentication (NLA / CredSSP) in System Properties -> Remote Desktop and restrict TCP 3389 behind VPN or RD Gateway."),
    ("Unauthenticated VNC", "Configure VNC authentication with a strong password, tunnel VNC over SSH, or restrict TCP 5900 to trusted management IPs."),
    ("WinRM", "Restrict Windows Remote Management (TCP 5985/5986) to HTTPS (5986) with Kerberos/Certificate auth and firewall management subnets."),
    ("Cleartext LDAP", "Disable anonymous binds, enforce LDAP signing + LDAPS (TCP 636) or StartTLS, and block unencrypted TCP 389 from untrusted subnets."),
    ("Modbus TCP", "Segment OT/ICS PLC networks behind an industrial firewall/VPN and restrict TCP 502 exclusively to authorized SCADA/HMI controllers."),
    ("Cleartext login form", "Serve all authentication pages exclusively over HTTPS (TLS 1.2+) and enable HSTS so credentials are never transmitted in cleartext."),
    ("CVE-", "Verify package version against vendor security advisories, apply vendor patches, and restrict network exposure via host firewall."),
]


def lookup_remediation(description: str, custom_rem: str = "") -> str:
    if custom_rem:
        return custom_rem
    for keyword, advice in REMEDIATION_PLAYBOOKS:
        if keyword.lower() in description.lower():
            return advice
    return "Restrict network access to trusted management IPs via firewall rules and verify service configuration against CIS benchmarks."


HTTP_AUDIT_PATHS = [
    ("/.env", "CRITICAL", "Exposed environment configuration file (/.env)"),
    ("/.git/HEAD", "HIGH", "Exposed Git repository metadata (/.git/HEAD)"),
    ("/swagger.json", "MEDIUM", "Public OpenAPI/Swagger specification (/swagger.json)"),
    ("/actuator/health", "MEDIUM", "Exposed Spring Boot Actuator endpoint (/actuator/health)"),
    ("/admin", "INFO", "Admin interface reachable (/admin)"),
    ("/robots.txt", "INFO", "robots.txt file present (/robots.txt)"),
]

WEB_PORTS = [
    80, 81, 443, 591, 2375, 2376, 3000, 3001, 4443, 5000, 5001,
    6443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9443, 10250,
]
DB_PORTS = [
    21, 22, 23, 25, 53, 88, 110, 111, 135, 139, 143, 389, 445,
    465, 554, 587, 636, 993, 995, 1433, 1521, 2049, 2375, 3306, 3389,
    5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017,
]
IOT_PORTS = [
    21, 22, 23, 53, 80, 81, 443, 554, 1883, 1900, 3702, 5000, 5353,
    5555, 7547, 8000, 8080, 8081, 8443, 8883, 9000, 37777, 49152,
]
CLOUD_PORTS = [
    22, 80, 443, 2375, 2376, 2379, 2380, 3000, 4243, 5000, 5432,
    6379, 6443, 8080, 8443, 9000, 9090, 9100, 9200, 10250, 10255, 27017,
]
QUICK_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 554, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
]

NVD_CACHE: dict[str, list[tuple[str, str]]] = {}
NVD_LOCK = threading.Lock()
LAST_NVD_CALL = 0.0
CUSTOM_CVE_RULES: list[tuple[str, str, str, str]] = []


def query_nvd_cves(product_version: str, api_key: str = "") -> list[tuple[str, str]]:
    global LAST_NVD_CALL
    parts = product_version.strip().rsplit(" ", 1)
    if len(parts) != 2 or not re.search(r"\d", parts[1]):
        return []
    product, version = parts[0], parts[1]
    cache_key = f"{product.lower()}:{version.lower()}"

    with NVD_LOCK:
        if cache_key in NVD_CACHE:
            return NVD_CACHE[cache_key]

        min_interval = 0.7 if api_key.strip() else 6.2
        wait = min_interval - (time.monotonic() - LAST_NVD_CALL)
        if wait > 0:
            time.sleep(wait)

        keyword = urllib.parse.quote(f"{product} {version}")
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}&resultsPerPage=4"
        headers = {"User-Agent": "DeepPyMap-Audit/9.3"}
        if api_key.strip():
            headers["apiKey"] = api_key.strip()

        hits: list[tuple[str, str]] = []
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=4.5) as resp:
                LAST_NVD_CALL = time.monotonic()
                data = json.loads(resp.read().decode("utf-8", "ignore"))
                for item in data.get("vulnerabilities", []):
                    cve = item.get("cve", {})
                    cve_id = cve.get("id", "CVE-UNKNOWN")
                    metrics = cve.get("metrics", {})
                    score = 0.0
                    sev = "MEDIUM"
                    for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                        if mkey in metrics and metrics[mkey]:
                            cdata = metrics[mkey][0].get("cvssData", {})
                            score = float(cdata.get("baseScore", 0.0))
                            sev = str(cdata.get("baseSeverity", sev)).upper()
                            break
                    if sev not in SEVERITY_WEIGHTS:
                        sev = "HIGH" if score >= 7.0 else ("MEDIUM" if score >= 4.0 else "LOW")
                    desc = next(
                        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                        "No English description provided.",
                    )
                    clean_desc = re.sub(r"\s+", " ", desc).strip()[:165]
                    hits.append((sev, f"{cve_id} (CVSS {score}): {clean_desc}"))
        except Exception:
            LAST_NVD_CALL = time.monotonic()

        NVD_CACHE[cache_key] = hits
        return hits


def parse_ports(raw: str) -> list[int]:
    pset = set()
    for part in raw.split(","):
        part = part.strip()
        if "-" in part:
            try:
                a, b = map(int, part.split("-", 1))
                pset.update(range(max(1, min(a, b)), min(65535, max(a, b)) + 1))
            except ValueError:
                pass
        elif part.isdigit() and 1 <= int(part) <= 65535:
            pset.add(int(part))
    return sorted(pset)


def parse_custom_nmap_command(cmd_str: str) -> dict:
    """Parse an Nmap-style flag string (e.g., '-sS -sV -Pn -T4 -p 22,80,443,8000-8100')."""
    cfg = {
        "scan_tech": "connect",  # connect, syn, fin, null, xmas, ack, udp
        "include_udp": False,
        "ports": list(QUICK_PORTS),
        "deep": True,
        "threads": 150,
        "timeout": 0.6,
        "jitter": 0.0,
        "shuffle": False,
        "skip_ping": False,
        "enable_nvd": False,
        "summary": [],
    }
    tokens = shlex.split(cmd_str.strip()) if cmd_str.strip() else []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "-sS":
            cfg["scan_tech"] = "syn"
            cfg["summary"].append("SYN Half-Open (-sS)")
        elif tok == "-sT":
            cfg["scan_tech"] = "connect"
            cfg["summary"].append("TCP Connect (-sT)")
        elif tok == "-sF":
            cfg["scan_tech"] = "fin"
            cfg["summary"].append("TCP FIN (-sF)")
        elif tok == "-sN":
            cfg["scan_tech"] = "null"
            cfg["summary"].append("TCP NULL (-sN)")
        elif tok == "-sX":
            cfg["scan_tech"] = "xmas"
            cfg["summary"].append("TCP Xmas (-sX)")
        elif tok == "-sA":
            cfg["scan_tech"] = "ack"
            cfg["summary"].append("TCP ACK Firewall (-sA)")
        elif tok == "-sU":
            cfg["include_udp"] = True
            cfg["summary"].append("UDP Probes (-sU)")
        elif tok in ("-sV", "-A", "-O", "-sC"):
            cfg["deep"] = True
            cfg["summary"].append(f"Service/OS Audit ({tok})")
        elif tok == "-Pn":
            cfg["skip_ping"] = True
            cfg["summary"].append("No-Ping (-Pn)")
        elif tok == "-F":
            cfg["ports"] = list(QUICK_PORTS)
            cfg["summary"].append("Fast Top Ports (-F)")
        elif tok == "-p-":
            cfg["ports"] = list(range(1, 65536))
            cfg["summary"].append("All 65,535 Ports (-p-)")
        elif tok == "-p" and i + 1 < len(tokens):
            i += 1
            parsed = parse_ports(tokens[i])
            if parsed:
                cfg["ports"] = parsed
                cfg["summary"].append(f"{len(parsed)} Port(s) (-p)")
        elif tok.startswith("-p") and len(tok) > 2:
            parsed = parse_ports(tok[2:])
            if parsed:
                cfg["ports"] = parsed
                cfg["summary"].append(f"{len(parsed)} Port(s) (-p)")
        elif tok == "--top-ports" and i + 1 < len(tokens):
            i += 1
            if tokens[i].isdigit():
                n = max(1, min(1024, int(tokens[i])))
                cfg["ports"] = list(range(1, n + 1))
                cfg["summary"].append(f"Top {n} Ports")
        elif tok == "--randomize-hosts" or tok == "-r":
            cfg["shuffle"] = tok == "--randomize-hosts"
        elif tok == "--script" and i + 1 < len(tokens):
            i += 1
            cfg["deep"] = True
            if "vuln" in tokens[i].lower():
                cfg["enable_nvd"] = True
            cfg["summary"].append(f"Script ({tokens[i]})")
        elif tok.startswith("--script="):
            val = tok.split("=", 1)[1]
            cfg["deep"] = True
            if "vuln" in val.lower():
                cfg["enable_nvd"] = True
            cfg["summary"].append(f"Script ({val})")
        elif tok == "-T0":
            cfg["threads"], cfg["timeout"], cfg["jitter"], cfg["shuffle"] = 1, 3.0, 1.5, True
            cfg["summary"].append("Paranoid (-T0)")
        elif tok == "-T1":
            cfg["threads"], cfg["timeout"], cfg["jitter"], cfg["shuffle"] = 4, 2.0, 0.7, True
            cfg["summary"].append("Sneaky (-T1)")
        elif tok == "-T2":
            cfg["threads"], cfg["timeout"], cfg["jitter"] = 15, 1.2, 0.25
            cfg["summary"].append("Polite (-T2)")
        elif tok == "-T3":
            cfg["threads"], cfg["timeout"], cfg["jitter"] = 120, 0.6, 0.0
            cfg["summary"].append("Normal (-T3)")
        elif tok == "-T4":
            cfg["threads"], cfg["timeout"], cfg["jitter"] = 300, 0.45, 0.0
            cfg["summary"].append("Aggressive (-T4)")
        elif tok == "-T5":
            cfg["threads"], cfg["timeout"], cfg["jitter"] = 500, 0.3, 0.0
            cfg["summary"].append("Insane (-T5)")
        i += 1
    return cfg


def detect_network():
    gw, local_ip, cidr, prefix_len = None, None, None, 24
    routes = []
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 8:
                    routes.append(parts)
                    if parts[1] == "00000000" and gw is None:
                        gw = socket.inet_ntoa(struct.pack("<L", int(parts[2], 16)))
    except Exception:
        pass

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((gw or "8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except Exception:
        pass

    if local_ip and routes:
        try:
            ip_obj = ipaddress.IPv4Address(local_ip)
            for parts in routes:
                dest_hex, mask_hex = parts[1], parts[7]
                if dest_hex == "00000000":
                    continue
                net_ip = socket.inet_ntoa(struct.pack("<L", int(dest_hex, 16)))
                mask_ip = socket.inet_ntoa(struct.pack("<L", int(mask_hex, 16)))
                cand = ipaddress.IPv4Network(f"{net_ip}/{mask_ip}", strict=False)
                if ip_obj in cand and 8 <= cand.prefixlen <= 30:
                    prefix_len = cand.prefixlen
                    break
        except Exception:
            pass

    if local_ip:
        try:
            cidr = str(ipaddress.ip_network(f"{local_ip}/{prefix_len}", strict=False))
        except Exception:
            pass
    return local_ip, gw, cidr


def _get_source_ip_for(target_ip: str) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((target_ip, 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def _tcp_checksum(src_ip: str, dst_ip: str, tcp_header: bytes) -> int:
    pseudo = (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(tcp_header))
    )
    pkt = pseudo + tcp_header
    if len(pkt) % 2:
        pkt += b"\x00"
    chk = sum(struct.unpack("!%dH" % (len(pkt) // 2), pkt))
    chk = (chk >> 16) + (chk & 0xFFFF)
    chk += chk >> 16
    return ~chk & 0xFFFF


def raw_tcp_flag_probe(dst_ip: str, dst_port: int, tech: str, timeout: float = 0.6) -> str | None:
    """
    Perform raw IPv4 TCP flag probes (requires root):
    - 'syn': returns 'open' on SYN+ACK (0x12)
    - 'ack': returns 'unfiltered' on RST (0x04)
    - 'fin'/'null'/'xmas': returns 'open|filtered' when no RST is received
    """
    if not IS_ROOT or ":" in dst_ip:
        return None

    flag_map = {
        "syn": 0x02,   # SYN
        "ack": 0x10,   # ACK
        "fin": 0x01,   # FIN
        "null": 0x00,  # NULL
        "xmas": 0x29,  # FIN + PSH + URG
    }
    tcp_flags = flag_map.get(tech, 0x02)
    src_ip = _get_source_ip_for(dst_ip)
    src_port = random.randint(40000, 64000)
    seq = random.randint(100000, 0xFFFFFFFF)

    raw_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        0,
        (5 << 4),
        tcp_flags,
        65535,
        0,
        0,
    )
    csum = _tcp_checksum(src_ip, dst_ip, raw_hdr)
    tcp_pkt = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        0,
        (5 << 4),
        tcp_flags,
        65535,
        csum,
        0,
    )

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as s:
            s.settimeout(timeout)
            s.sendto(tcp_pkt, (dst_ip, 0))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                rem = max(0.03, deadline - time.monotonic())
                s.settimeout(rem)
                data, addr = s.recvfrom(1024)
                if addr[0] != dst_ip or len(data) < 40:
                    continue
                ihl = (data[0] & 0x0F) * 4
                if len(data) < ihl + 14:
                    continue
                r_sport, r_dport = struct.unpack("!HH", data[ihl : ihl + 4])
                if r_sport != dst_port or r_dport != src_port:
                    continue
                r_flags = data[ihl + 13]
                if tech == "syn":
                    if (r_flags & 0x12) == 0x12:
                        rst_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq + 1, 0, (5 << 4), 0x04, 0, 0, 0)
                        rst_csum = _tcp_checksum(src_ip, dst_ip, rst_hdr)
                        rst_pkt = struct.pack("!HHIIBBHHH", src_port, dst_port, seq + 1, 0, (5 << 4), 0x04, 0, rst_csum, 0)
                        s.sendto(rst_pkt, (dst_ip, 0))
                        return "open"
                    if r_flags & 0x04:
                        return None
                elif tech == "ack":
                    if r_flags & 0x04:
                        return "unfiltered"
                elif tech in ("fin", "null", "xmas"):
                    if r_flags & 0x04:
                        return None
    except socket.timeout:
        if tech in ("fin", "null", "xmas"):
            return "open|filtered"
        return None
    except Exception:
        return None

    if tech in ("fin", "null", "xmas"):
        return "open|filtered"
    return None


def read_arp_table():
    arp = {}
    try:
        with open("/proc/net/arp", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) >= 4 and p[3] != "00:00:00:00:00:00":
                    arp[p[0]] = p[3].upper()
    except Exception:
        pass
    if not arp and sys.platform.startswith("win"):
        try:
            out = subprocess.check_output(["arp", "-a"], text=True, timeout=2)
            for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})", out):
                mac = m.group(2).replace("-", ":").upper()
                if mac != "FF:FF:FF:FF:FF:FF":
                    arp[m.group(1)] = mac
        except Exception:
            pass
    return arp


def arp_broadcast_sweep(cidr: str, timeout: float = 1.8) -> dict[str, str]:
    found = {}
    if HAS_SCAPY and IS_ROOT:
        try:
            ans, _ = srp(
                Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr),
                timeout=timeout,
                verbose=False,
            )
            for _, rcv in ans:
                found[rcv.psrc] = rcv.hwsrc.upper()
        except Exception:
            pass
    for ip_a, mac_a in read_arp_table().items():
        found.setdefault(ip_a, mac_a)
    return found


def query_netbios_name(ip_addr: str, timeout: float = 0.45) -> dict:
    """Query UDP 137 (NBNS Node Status) to extract Windows/Samba NetBIOS name, workgroup, and MAC."""
    txid = random.randint(1, 0xFFFF)
    pkt = (
        struct.pack("!HHHHHH", txid, 0x0000, 1, 0, 0, 0)
        + b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        + struct.pack("!HH", 0x0021, 0x0001)
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(pkt, (ip_addr, 137))
            data, _ = s.recvfrom(1024)
            if len(data) < 57:
                return {}
            num_names = data[56]
            offset = 57
            host_name = ""
            group_name = ""
            for _ in range(num_names):
                if offset + 18 > len(data):
                    break
                raw_n = data[offset : offset + 15].decode("ascii", "ignore").strip()
                suffix = data[offset + 15]
                flags = struct.unpack("!H", data[offset + 16 : offset + 18])[0]
                is_group = bool(flags & 0x8000)
                if raw_n and not raw_n.startswith("\x01"):
                    if not is_group and suffix in (0x00, 0x20) and not host_name:
                        host_name = raw_n
                    elif is_group and suffix == 0x00 and not group_name:
                        group_name = raw_n
                offset += 18
            mac_str = ""
            if offset + 6 <= len(data):
                mac_bytes = data[offset : offset + 6]
                if any(b != 0 for b in mac_bytes):
                    mac_str = ":".join(f"{b:02X}" for b in mac_bytes)
            if host_name or group_name or mac_str:
                return {"name": host_name, "group": group_name, "mac": mac_str}
    except Exception:
        pass
    return {}


def _fetch_upnp_xml_metadata(location_url: str, timeout: float = 0.8) -> dict:
    """Fetch UPnP device description XML to extract friendlyName, manufacturer, and modelName."""
    if not location_url.lower().startswith(("http://", "https://")):
        return {}
    try:
        req = urllib.request.Request(location_url, headers={"User-Agent": "DeepPyMap/9.3"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            xml_bytes = resp.read(16384)
        root = ET.fromstring(xml_bytes)
        info = {}
        for elem in root.iter():
            tag = elem.tag.split("}", 1)[-1]
            if elem.text and elem.text.strip():
                val = re.sub(r"\s+", " ", elem.text).strip()
                if tag == "friendlyName" and "friendly_name" not in info:
                    info["friendly_name"] = val
                elif tag == "manufacturer" and "manufacturer" not in info:
                    info["manufacturer"] = val
                elif tag == "modelName" and "model_name" not in info:
                    info["model_name"] = val
                elif tag == "modelNumber" and "model_number" not in info:
                    info["model_number"] = val
        return info
    except Exception:
        return {}


def ssdp_multicast_discover(timeout: float = 1.8) -> dict[str, dict]:
    """Send SSDP M-SEARCH and fetch UPnP XML descriptors for human-readable device names & models."""
    devices: dict[str, dict] = {}
    locations: dict[str, str] = {}
    msg = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b"ST: ssdp:all\r\n\r\n"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.settimeout(timeout)
            s.sendto(msg, ("239.255.255.250", 1900))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    data, addr = s.recvfrom(2048)
                    txt = data.decode("utf-8", "ignore")
                    srv_m = re.search(r"(?im)^SERVER:\s*(.+)$", txt)
                    loc_m = re.search(r"(?im)^LOCATION:\s*(.+)$", txt)
                    ip_a = addr[0]
                    devices.setdefault(ip_a, {"server": srv_m.group(1).strip() if srv_m else "UPnP/SSDP Device"})
                    if loc_m and ip_a not in locations:
                        locations[ip_a] = loc_m.group(1).strip()
                except socket.timeout:
                    break
    except Exception:
        pass

    if locations:
        with ThreadPoolExecutor(max_workers=min(12, len(locations))) as ex:
            futs = {ex.submit(_fetch_upnp_xml_metadata, url, 0.8): ip_a for ip_a, url in locations.items()}
            for fut in as_completed(futs):
                ip_a = futs[fut]
                meta = fut.result()
                if meta:
                    devices[ip_a].update(meta)
    return devices


def _parse_dns_name(buf: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """Decode RFC 1035 compressed DNS/mDNS labels into a readable hostname."""
    if depth > 8 or offset >= len(buf):
        return "", offset
    labels = []
    orig_next = offset
    jumped = False
    pos = offset
    while pos < len(buf):
        length = buf[pos]
        if length == 0:
            if not jumped:
                orig_next = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                orig_next = pos + 2
            jumped = True
            pos = ptr
            depth += 1
            if depth > 8:
                break
            continue
        pos += 1
        if pos + length > len(buf):
            break
        labels.append(buf[pos : pos + length].decode("utf-8", "ignore"))
        pos += length
        if not jumped:
            orig_next = pos
    return ".".join(labels), orig_next


def _parse_mdns_packet(data: bytes) -> dict:
    """Extract clean .local hostname, service types, and TXT model/device properties from mDNS packets."""
    info: dict = {"hostname": "", "services": set(), "txt": {}}
    if len(data) < 12:
        return info
    qdcount, ancount, nscount, arcount = struct.unpack("!HHHH", data[4:12])
    pos = 12
    for _ in range(qdcount):
        _, pos = _parse_dns_name(data, pos)
        pos += 4

    total_rr = min(32, ancount + nscount + arcount)
    for _ in range(total_rr):
        if pos >= len(data):
            break
        rr_name, pos = _parse_dns_name(data, pos)
        if pos + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[pos : pos + 10])
        pos += 10
        rdata_end = pos + rdlen
        if rdata_end > len(data):
            break

        if rr_name.endswith(".local") and not rr_name.startswith("_"):
            info["hostname"] = rr_name
        elif "._tcp.local" in rr_name or "._udp.local" in rr_name:
            svc_clean = rr_name.split("._")[0]
            if svc_clean and not svc_clean.startswith("_"):
                info["hostname"] = info["hostname"] or f"{svc_clean}.local"
            m_svc = re.search(r"(_[a-zA-Z0-9-]+\._(?:tcp|udp))", rr_name)
            if m_svc:
                info["services"].add(m_svc.group(1))

        if rtype == 12:  # PTR
            target, _ = _parse_dns_name(data, pos)
            if target.endswith(".local") and not target.startswith("_"):
                info["hostname"] = info["hostname"] or target
            m_svc = re.search(r"(_[a-zA-Z0-9-]+\._(?:tcp|udp))", target)
            if m_svc:
                info["services"].add(m_svc.group(1))
        elif rtype == 33 and rdlen > 6:  # SRV
            target, _ = _parse_dns_name(data, pos + 6)
            if target.endswith(".local") and not target.startswith("_"):
                info["hostname"] = target
        elif rtype == 16:  # TXT
            tpos = pos
            while tpos < rdata_end:
                slen = data[tpos]
                tpos += 1
                if tpos + slen > rdata_end:
                    break
                kv = data[tpos : tpos + slen].decode("utf-8", "ignore")
                tpos += slen
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    if k.lower() in ("md", "fn", "model", "ty", "rpmd", "am", "usb_mfg", "usb_mdl"):
                        info["txt"][k.lower()] = v.strip()
        pos = rdata_end
    return info


def mdns_multicast_discover(timeout: float = 1.8) -> dict[str, dict]:
    """Query mDNS (UDP 5353) for .local hostnames, Apple/Google Cast TXT models, and AirPlay/IPP services."""
    devices: dict[str, dict] = {}
    # Query both _services._dns-sd._udp.local and common named endpoints (_airplay, _googlecast, _ipp)
    queries = [
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01",
        b"\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08_airplay\x04_tcp\x05local\x00\x00\x0c\x00\x01",
        b"\x00\x02\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0b_googlecast\x04_tcp\x05local\x00\x00\x0c\x00\x01",
        b"\x00\x03\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04_ipp\x04_tcp\x05local\x00\x00\x0c\x00\x01",
    ]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.settimeout(timeout)
            for q in queries:
                s.sendto(q, ("224.0.0.251", 5353))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    data, addr = s.recvfrom(4096)
                    parsed = _parse_mdns_packet(data)
                    ip_a = addr[0]
                    entry = devices.setdefault(ip_a, {"hostname": "", "services": set(), "txt": {}})
                    if parsed["hostname"] and not entry["hostname"]:
                        entry["hostname"] = parsed["hostname"]
                    entry["services"].update(parsed["services"])
                    entry["txt"].update(parsed["txt"])
                except socket.timeout:
                    break
    except Exception:
        pass
    return devices


def ws_discovery_cameras(timeout: float = 1.8) -> dict[str, str]:
    devices = {}
    probe = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">'
        b'<Header><Action xmlns="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
        b'http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</Action></Header>'
        b'<Body><Probe xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery"/></Body>'
        b"</Envelope>"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.settimeout(timeout)
            s.sendto(probe, ("239.255.255.250", 3702))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    data, addr = s.recvfrom(4096)
                    txt = data.decode("utf-8", "ignore")
                    is_cam = "NetworkVideoTransmitter" in txt or "onvif" in txt.lower()
                    devices[addr[0]] = "ONVIF IP Camera" if is_cam else "WS-Discovery Host"
                except socket.timeout:
                    break
    except Exception:
        pass
    return devices


def grab_quick_device_banner(ip_addr: str, timeout: float = 0.55) -> dict:
    """Grab HTTP <title>/Server/Auth-Realm, TLS Cert CN/Org, or SSH banner to reveal exact device models."""
    info = {}
    for port in (80, 8080, 8008, 443, 8443):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                raw.settimeout(timeout)
                raw.connect((ip_addr, port))
                req = (
                    f"GET / HTTP/1.1\r\nHost: {ip_addr}\r\n"
                    f"User-Agent: DeepPyMap/9.3\r\nConnection: close\r\n\r\n"
                ).encode()
                if port in (443, 8443):
                    ctx = ssl.create_default_context()
                    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                    with ctx.wrap_socket(raw) as tls:
                        tls.settimeout(timeout)
                        try:
                            cert_bin = tls.getpeercert(binary_form=True)
                            if cert_bin:
                                pem = ssl.DER_cert_to_PEM_cert(cert_bin)
                                # Extract readable CN / O strings from DER bytes
                                ascii_runs = re.findall(rb"[A-Za-z0-9_.\- ]{4,48}", cert_bin)
                                filtered = [
                                    r.decode("ascii", "ignore").strip()
                                    for r in ascii_runs
                                    if not any(x in r.lower() for x in (b"sha256", b"rsa", b"encryption", b"authority", b"us1", b"ca"))
                                ]
                                if filtered:
                                    info["tls_cn"] = filtered[-1][:45]
                        except Exception:
                            pass
                        tls.sendall(req)
                        resp = tls.recv(4096).decode("utf-8", "ignore")
                else:
                    raw.sendall(req)
                    resp = raw.recv(4096).decode("utf-8", "ignore")

                if resp:
                    title_m = re.search(r"<title[^>]*>(.*?)</title>", resp, re.I | re.S)
                    srv_m = re.search(r"(?im)^Server:\s*(.+)$", resp)
                    realm_m = re.search(r'(?im)^WWW-Authenticate:.*realm="([^"]+)"', resp)
                    xpow_m = re.search(r"(?im)^X-Powered-By:\s*(.+)$", resp)

                    if title_m:
                        t_clean = html.unescape(re.sub(r"\s+", " ", title_m.group(1))).strip()
                        if t_clean and t_clean.lower() not in (
                            "index", "home", "login", "401 unauthorized", "404 not found", "302 found", "document"
                        ):
                            info["http_title"] = t_clean[:55]
                    if realm_m:
                        r_clean = realm_m.group(1).strip()
                        if r_clean and r_clean.lower() not in ("login", "admin", "restricted"):
                            info["auth_realm"] = r_clean[:45]
                    if srv_m:
                        s_clean = srv_m.group(1).strip()
                        if s_clean:
                            info["http_server"] = s_clean[:45]
                    if xpow_m:
                        info["x_powered"] = xpow_m.group(1).strip()[:40]
                    if info:
                        return info
        except Exception:
            continue

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip_addr, 22))
            banner = s.recv(128).decode("utf-8", "ignore").strip()
            if banner.startswith("SSH-"):
                info["ssh_banner"] = banner[:45]
    except Exception:
        pass
    return info


INVENTORY_FILE = os.path.join(OUI_CACHE_DIR, "device_inventory.json")


def load_device_inventory() -> dict:
    """Load persistent device nicknames, trust tags, and last-seen baseline from disk."""
    if os.path.isfile(INVENTORY_FILE):
        try:
            with open(INVENTORY_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {"devices": {}, "last_sweep_ips": []}


def save_device_inventory(inv: dict) -> None:
    try:
        os.makedirs(OUI_CACHE_DIR, exist_ok=True)
        with open(INVENTORY_FILE, "w", encoding="utf-8") as f:
            json.dump(inv, f, indent=2)
    except Exception:
        pass


def query_snmp_sysdescr(ip_addr: str, community: str = "public", timeout: float = 0.45) -> str:
    """Send lightweight SNMPv1 GetRequest for sysDescr (1.3.6.1.2.1.1.1.0) on UDP 161."""
    comm_b = community.encode("ascii", "ignore")
    # OID 1.3.6.1.2.1.1.1.0 -> 2b 06 01 02 01 01 01 00
    oid_tlv = b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00"
    varbind = b"\x30" + bytes([len(oid_tlv)]) + oid_tlv
    varbind_list = b"\x30" + bytes([len(varbind)]) + varbind
    pdu_body = b"\x02\x01\x01\x02\x01\x00\x02\x01\x00" + varbind_list
    pdu = b"\xa0" + bytes([len(pdu_body)]) + pdu_body
    msg_body = b"\x02\x01\x00\x04" + bytes([len(comm_b)]) + comm_b + pdu
    pkt = b"\x30" + bytes([len(msg_body)]) + msg_body
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(pkt, (ip_addr, 161))
            resp, _ = s.recvfrom(2048)
            # Extract printable ASCII runs after the OID echo
            idx = resp.find(b"\x2b\x06\x01\x02\x01\x01\x01\x00")
            tail = resp[idx + 8 :] if idx != -1 else resp
            runs = re.findall(rb"[ -~]{6,120}", tail)
            if runs:
                return max(runs, key=len).decode("ascii", "ignore").strip()[:80]
    except Exception:
        pass
    return ""


def _mmh3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python 32-bit MurmurHash3 (Shodan-compatible favicon hash)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h1 = seed & 0xFFFFFFFF
    length = len(data)
    rounded_end = length & 0xFFFFFFFC
    for i in range(0, rounded_end, 4):
        k1 = (
            data[i]
            | (data[i + 1] << 8)
            | (data[i + 2] << 16)
            | (data[i + 3] << 24)
        )
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    k1 = 0
    rem = length & 3
    if rem == 3:
        k1 ^= data[rounded_end + 2] << 16
    if rem >= 2:
        k1 ^= data[rounded_end + 1] << 8
    if rem >= 1:
        k1 ^= data[rounded_end]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 & 0x80000000 else h1


KNOWN_FAVICON_HASHES = {
    -1588080585: "MikroTik RouterOS",
    116323821: "Ubiquiti UniFi",
    -1275226814: "Synology DiskStation",
    999357577: "Hikvision IP Camera",
    1485257654: "Dahua IP Camera / NVR",
    -335242539: "ASUS Router",
    1768726119: "TP-Link Router",
    -1166125415: "Netgear Router",
    -632888174: "pfSense / OPNsense Firewall",
    1913529382: "Proxmox VE",
    -1350763795: "Home Assistant",
}


def probe_http_favicon_hash(ip_addr: str, timeout: float = 0.45) -> tuple[int | None, str]:
    """Fetch /favicon.ico and return (mmh3_hash, matched_product_name)."""
    import base64

    for scheme, port in (("http", 80), ("https", 443), ("http", 8080)):
        url = f"{scheme}://{ip_addr}:{port}/favicon.ico"
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            req = urllib.request.Request(url, headers={"User-Agent": "DeepPyMap/9.6"})
            opener = urllib.request.urlopen(req, timeout=timeout, context=ctx if scheme == "https" else None)
            with opener as resp:
                raw = resp.read(65536)
            if raw and len(raw) >= 32 and not raw.lstrip().startswith(b"<"):
                b64 = base64.encodebytes(raw)
                h = _mmh3_32(b64)
                return h, KNOWN_FAVICON_HASHES.get(h, "")
        except Exception:
            continue
    return None, ""


def ipv6_multicast_ndp_discover(timeout: float = 1.2) -> dict[str, str]:
    """Trigger IPv6 all-nodes multicast (ff02::1) and parse neighbor cache MAC->IPv6 mappings."""
    mac_to_v6: dict[str, str] = {}
    try:
        # Detect primary interface
        iface = ""
        if os.path.isfile("/proc/net/route"):
            with open("/proc/net/route", "r", encoding="utf-8") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] == "00000000":
                        iface = parts[0]
                        break
        if iface and not sys.platform.startswith("win"):
            subprocess.run(
                ["ping", "-6", "-c", "1", "-W", "1", "-I", iface, "ff02::1"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout + 0.5,
            )
            out = subprocess.check_output(["ip", "-6", "neigh", "show"], text=True, timeout=1.5)
            for line in out.splitlines():
                m = re.search(r"^([0-9a-fA-F:]+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})", line)
                if m:
                    mac_to_v6[m.group(2).upper()] = m.group(1)
    except Exception:
        pass
    return mac_to_v6


def probe_service_communication(ip: str, port: int, proto: str = "tcp", timeout: float = 0.75) -> dict:
    """Perform deep active protocol negotiation & communication security analysis on an open port."""
    res = {"banner": "", "service_detail": "", "comm_findings": []}
    if proto.lower() != "tcp":
        return res

    try:
        # 1. SMB (445 / 139): Dialect + Signing check
        if port in (445, 139):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                s.sendall(TCP_PROBES["smb"])
                resp = s.recv(1024)
                if len(resp) >= 36:
                    if resp[4:8] == b"\xffSMB":
                        res["service_detail"] = "SMBv1 / Legacy CIFS Enabled"
                        res["comm_findings"].append(
                            ("CRITICAL", "SMBv1 legacy protocol enabled (EternalBlue / WannaCry / NTLM relay risk)")
                        )
                    elif resp[4:8] == b"\xfeSMB":
                        # SMB2 Negotiate Response: SecurityMode is at offset 64+2 = 66 (bit 0x02 = signing required)
                        sec_mode = resp[66] if len(resp) > 66 else 0
                        signing_req = bool(sec_mode & 0x02)
                        res["service_detail"] = f"SMB2/3 (Signing {'Required' if signing_req else 'NOT Required'})"
                        if not signing_req:
                            res["comm_findings"].append(
                                ("HIGH", "SMB signing not enforced — vulnerable to SMB/NTLM relay lateral movement")
                            )

        # 2. RDP (3389): X.224 / CredSSP NLA check
        elif port == 3389:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                s.sendall(TCP_PROBES["rdp"])
                resp = s.recv(256)
                if len(resp) >= 19 and resp[0] == 0x03:
                    proto_selected = resp[15] if len(resp) > 15 else 0
                    if proto_selected & 0x02:
                        res["service_detail"] = "Microsoft RDP (CredSSP / NLA Enforced)"
                    else:
                        res["service_detail"] = "Microsoft RDP (Standard Security / No NLA)"
                        res["comm_findings"].append(
                            ("HIGH", "RDP without NLA (Network Level Authentication) exposes pre-auth login screen")
                        )

        # 3. VNC (5900-5905): RFB Handshake & Security Type check
        elif 5900 <= port <= 5905:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                rfb = s.recv(64)
                if rfb.startswith(b"RFB "):
                    ver_str = rfb.decode("ascii", "ignore").strip()
                    res["banner"] = ver_str
                    s.sendall(b"RFB 003.008\n")
                    sec_resp = s.recv(64)
                    if sec_resp and len(sec_resp) >= 2:
                        n_types = sec_resp[0]
                        types = list(sec_resp[1 : 1 + n_types])
                        res["service_detail"] = f"{ver_str} (Auth types: {types})"
                        if 1 in types:
                            res["comm_findings"].append(
                                ("CRITICAL", "Unauthenticated VNC service (Security Type 1: None) allows direct desktop control")
                            )

        # 4. Modbus TCP (502): Industrial PLC Function 43 / Unit ID probe
        elif port == 502:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                s.sendall(TCP_PROBES["modbus"])
                resp = s.recv(256)
                if len(resp) >= 8 and resp[2:4] == b"\x00\x00":
                    res["service_detail"] = "Modbus TCP Industrial PLC/SCADA Endpoint"
                    res["comm_findings"].append(
                        ("HIGH", "Unauthenticated Modbus TCP (port 502) exposed — allows direct PLC register read/write")
                    )

        # 5. LDAP (389): Cleartext Anonymous Bind check
        elif port == 389:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                s.sendall(TCP_PROBES["ldap"])
                resp = s.recv(256)
                if resp and resp[0] == 0x30:
                    res["service_detail"] = "Cleartext LDAP Directory Service"
                    res["comm_findings"].append(
                        ("MEDIUM", "Cleartext LDAP (TCP 389) exposed — enforce LDAPS (636) or StartTLS with LDAP signing")
                    )

        # 6. WinRM (5985 / 5986)
        elif port in (5985, 5986):
            res["service_detail"] = f"Windows Remote Management ({'HTTPS' if port == 5986 else 'Cleartext HTTP'})"
            if port == 5985:
                res["comm_findings"].append(
                    ("MEDIUM", "Cleartext WinRM HTTP (TCP 5985) active — restrict to HTTPS 5986 and management VLANs")
                )

        # 7. SIP / VoIP (5060)
        elif port == 5060:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                s.sendall(TCP_PROBES["sip"].replace(b"{host}", ip.encode()))
                resp = s.recv(1024).decode("utf-8", "ignore")
                if "SIP/2.0" in resp:
                    ua = re.search(r"(?im)^(?:Server|User-Agent):\s*(.+)$", resp)
                    res["service_detail"] = f"SIP VoIP Signaling ({ua.group(1).strip() if ua else 'SIP/2.0'})"
                    res["comm_findings"].append(
                        ("LOW", "Unencrypted SIP signaling (TCP 5060) — consider TLS SIPS (5061) to prevent call metadata interception")
                    )

        # 8. Memcached (11211)
        elif port == 11211:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                s.sendall(TCP_PROBES["memcached"])
                resp = s.recv(256).decode("utf-8", "ignore").strip()
                if resp.startswith("VERSION "):
                    res["banner"] = resp
                    res["service_detail"] = f"Memcached ({resp})"
                    res["comm_findings"].append(
                        ("HIGH", "Unauthenticated Memcached instance exposed — allows cache dump/poisoning")
                    )

        # 9. HTTP/HTTPS Cleartext Login Form & Communication Exposure Check
        elif port in (80, 8080, 8000, 8888):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                s.sendall(TCP_PROBES["http"].replace(b"{host}", ip.encode()))
                resp = s.recv(4096).decode("utf-8", "ignore")
                if re.search(r'type=["\']?password["\']?', resp, re.I):
                    res["comm_findings"].append(
                        ("HIGH", f"Cleartext login form served over unencrypted HTTP (port {port}) — credentials vulnerable to LAN sniffing")
                    )
    except Exception:
        pass
    return res


def audit_service_misconfigs(ip: str, port: int, timeout: float = 0.85) -> list[tuple[str, str]]:
    """Active non-destructive security & communication checks for FTP, SMTP, DNS, and HTTP."""
    extra_findings: list[tuple[str, str]] = []
    try:
        # 1. Anonymous FTP check (port 21)
        if port == 21:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, 21))
                _ = s.recv(512)
                s.sendall(b"USER anonymous\r\n")
                r1 = s.recv(512).decode("utf-8", "ignore")
                if r1.startswith("230"):
                    extra_findings.append(("HIGH", "Anonymous FTP login permitted without password (TCP 21)"))
                elif r1.startswith("331"):
                    s.sendall(b"PASS anonymous@deeppymap.local\r\n")
                    r2 = s.recv(512).decode("utf-8", "ignore")
                    if r2.startswith("230"):
                        extra_findings.append(("HIGH", "Anonymous FTP login enabled (TCP 21) — verify directory permissions"))

        # 2. SMTP STARTTLS & VRFY enumeration check (ports 25, 587)
        elif port in (25, 587):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                _ = s.recv(512)
                s.sendall(b"EHLO deeppymap.local\r\n")
                ehlo = s.recv(1024).decode("utf-8", "ignore")
                if ehlo and "STARTTLS" not in ehlo.upper():
                    extra_findings.append(("MEDIUM", f"SMTP server on port {port} does not advertise STARTTLS encryption"))
                s.sendall(b"VRFY root\r\n")
                vrfy = s.recv(512).decode("utf-8", "ignore")
                if vrfy.startswith(("250", "252")):
                    extra_findings.append(("LOW", f"SMTP VRFY user enumeration enabled on port {port}"))

        # 3. DNS TCP Version/Recursion check (port 53)
        elif port == 53:
            # TCP DNS query for version.bind CHAOS TXT
            q_body = (
                b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                b"\x07version\x04bind\x00\x00\x10\x00\x03"
            )
            pkt = struct.pack("!H", len(q_body)) + q_body
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, 53))
                s.sendall(pkt)
                resp = s.recv(512)
                if len(resp) > 14 and (resp[5] & 0x0F) == 0:
                    runs = re.findall(rb"[ -~]{4,60}", resp[14:])
                    ver_txt = runs[-1].decode("ascii", "ignore") if runs else "disclosed"
                    extra_findings.append(("LOW", f"DNS server responds to CHAOS version.bind query ({ver_txt})"))

        # 4. HTTP Security Headers & Directory Listing check
        elif port in (80, 443, 8080, 8443):
            use_tls = port in (443, 8443)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                raw.settimeout(timeout)
                raw.connect((ip, port))
                sock_obj = raw
                if use_tls:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                    sock_obj = ctx.wrap_socket(raw, server_hostname=ip)
                req = f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: DeepPyMap/9.8\r\nConnection: close\r\n\r\n".encode()
                sock_obj.sendall(req)
                resp = sock_obj.recv(4096).decode("utf-8", "ignore")
                if use_tls:
                    sock_obj.close()
                if resp.startswith("HTTP/"):
                    hdrs = resp.split("\r\n\r\n", 1)[0].lower()
                    body = resp.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in resp else ""
                    if "index of /" in body.lower():
                        extra_findings.append(("MEDIUM", f"Web directory listing enabled on port {port} (Index of /)"))
                    if use_tls and "strict-transport-security:" not in hdrs:
                        extra_findings.append(("LOW", f"Missing HSTS security header on HTTPS port {port}"))
                    if "x-frame-options:" not in hdrs and "frame-ancestors" not in hdrs:
                        extra_findings.append(("LOW", f"Missing X-Frame-Options / CSP frame-ancestors header on port {port}"))
                    if "x-content-type-options:" not in hdrs:
                        extra_findings.append(("LOW", f"Missing X-Content-Type-Options: nosniff header on port {port}"))
    except Exception:
        pass
    return extra_findings


def run_fast_traceroute(target: str) -> str:
    """Execute a fast numeric traceroute and annotate private vs public network hops."""
    clean_t = re.sub(r"[^0-9A-Za-z\.\-\:]", "", target.split(",")[0].split("/")[0].strip())
    if not clean_t:
        return "Invalid target for traceroute."
    cmd = ["tracert", "-d", "-h", "15", "-w", "500", clean_t] if sys.platform.startswith("win") else ["traceroute", "-n", "-m", "15", "-w", "1", clean_t]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=18)
    except FileNotFoundError:
        # Fallback to tracepath on minimal Linux systems
        try:
            out = subprocess.check_output(["tracepath", "-n", "-m", "15", clean_t], stderr=subprocess.STDOUT, text=True, timeout=18)
        except Exception as exc:
            return f"Traceroute utility unavailable: {exc}"
    except Exception as exc:
        out = getattr(exc, "output", str(exc))

    annotated = [f"Network Path Trace to {clean_t} ({datetime.now().strftime('%H:%M:%S')}):", "─" * 68]
    for line in out.splitlines():
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
        tag = ""
        if m:
            try:
                ip_o = ipaddress.ip_address(m.group(1))
                tag = "  [LAN / Private Hop]" if ip_o.is_private else "  [ISP / Public Internet Hop]"
            except ValueError:
                pass
        annotated.append(f"{line}{tag}")
    return "\n".join(annotated)


def build_executive_html_report(sessions: dict, lan_rows: list) -> str:
    """Generate a self-contained executive HTML network & security audit report."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    finding_rows_html = []
    port_rows_html = []

    for host_ip, sdata in sessions.items():
        for item in sdata.get("ports", []):
            p_num = item.get("port", "")
            proto = item.get("proto", "tcp")
            svc = html.escape(str(item.get("service", "-")))
            det = html.escape(str(item.get("detail", "-")))
            port_rows_html.append(f"<tr><td>{html.escape(host_ip)}</td><td>{p_num}/{proto}</td><td>{svc}</td><td>{det}</td></tr>")
            for sev, desc in item.get("findings", []):
                sev_u = sev.upper()
                sev_counts[sev_u] = sev_counts.get(sev_u, 0) + 1
                rem = html.escape(lookup_remediation(desc))
                finding_rows_html.append(
                    f"<tr><td><span class='badge {sev_u}'>{sev_u}</span></td>"
                    f"<td>{html.escape(host_ip)}:{p_num}</td>"
                    f"<td>{html.escape(desc)}</td><td>{rem}</td></tr>"
                )

    lan_html = []
    for r in lan_rows:
        cells = "".join(f"<td>{html.escape(str(c))}</td>" for c in r)
        lan_html.append(f"<tr>{cells}</tr>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>DeepPyMap Security & LAN Intelligence Report</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px; }}
  .wrap {{ max-width: 1200px; margin: auto; }}
  h1 {{ color: #38bdf8; margin-bottom: 4px; }}
  h2 {{ color: #7dd3fc; border-bottom: 1px solid #1e293b; padding-bottom: 6px; margin-top: 28px; }}
  .cards {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 16px 0; }}
  .card {{ background: #111827; border: 1px solid #1e293b; border-radius: 8px; padding: 14px 20px; min-width: 140px; }}
  .card .num {{ font-size: 24px; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; background: #111827; margin-top: 10px; font-size: 13px; }}
  th, td {{ border: 1px solid #1e293b; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #1e293b; color: #93c5fd; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 11px; }}
  .CRITICAL {{ background: #7f1d1d; color: #fecaca; }}
  .HIGH {{ background: #7c2d12; color: #fed7aa; }}
  .MEDIUM {{ background: #713f12; color: #fef08a; }}
  .LOW {{ background: #1e3a8a; color: #bfdbfe; }}
  .INFO {{ background: #1f2937; color: #d1d5db; }}
  @media print {{ body {{ background: #fff; color: #111; }} table, .card {{ background: #fff; border-color: #ccc; }} th {{ background: #f1f5f9; color: #111; }} }}
</style>
</head>
<body>
<div class="wrap">
  <h1>🛡️ DeepPyMap Network & Security Audit Report</h1>
  <div>Generated: {now_str} • Audited Hosts: {len(sessions)} • Discovered LAN Devices: {len(lan_rows)}</div>
  <div class="cards">
    <div class="card"><div class="num" style="color:#f87171">{sev_counts['CRITICAL']}</div><div>CRITICAL</div></div>
    <div class="card"><div class="num" style="color:#fb923c">{sev_counts['HIGH']}</div><div>HIGH</div></div>
    <div class="card"><div class="num" style="color:#facc15">{sev_counts['MEDIUM']}</div><div>MEDIUM</div></div>
    <div class="card"><div class="num" style="color:#60a5fa">{sev_counts['LOW']}</div><div>LOW</div></div>
    <div class="card"><div class="num" style="color:#4ade80">{len(lan_rows)}</div><div>LAN DEVICES</div></div>
  </div>
  <h2>⚠️ Security & Communication Findings ({len(finding_rows_html)})</h2>
  <table>
    <tr><th>Severity</th><th>Target</th><th>Finding</th><th>Remediation Playbook</th></tr>
    {''.join(finding_rows_html) or '<tr><td colspan="4">No security findings recorded in current session.</td></tr>'}
  </table>
  <h2>📡 Discovered LAN Inventory ({len(lan_rows)})</h2>
  <table>
    <tr><th>Status</th><th>IP</th><th>Name / Alias</th><th>Type</th><th>Vendor</th><th>MAC</th><th>Ports</th><th>Layers</th><th>Telemetry</th></tr>
    {''.join(lan_html) or '<tr><td colspan="9">No subnet sweep data recorded.</td></tr>'}
  </table>
  <h2>🔌 Audited Ports & Services ({len(port_rows_html)})</h2>
  <table>
    <tr><th>Host</th><th>Port</th><th>Service</th><th>Fingerprint / Banner</th></tr>
    {''.join(port_rows_html) or '<tr><td colspan="4">No port scan sessions recorded.</td></tr>'}
  </table>
</div>
</body>
</html>"""


# Known DHCP Option 55 (Parameter Request List) OS Signatures
DHCP_OPT55_SIGNATURES = {
    "1,121,3,6,15,108,114,119,252": ("Apple iOS / iPadOS", "Mobile / Tablet"),
    "1,3,6,15,119,252": ("Apple iOS / iPadOS (Legacy)", "Mobile / Tablet"),
    "1,121,3,6,15,108,114,119,252,95,44,46": ("Apple macOS", "Computer / Laptop"),
    "1,3,6,15,119,95,252,44,46": ("Apple macOS", "Computer / Laptop"),
    "1,3,6,15,26,28,51,58,59,43": ("Google Android", "Mobile / Tablet"),
    "1,3,6,15,26,28,51,58,59,43,114,108": ("Google Android 13/14+", "Mobile / Tablet"),
    "1,3,6,15,31,33,43,44,46,47,119,121,249,252": ("Microsoft Windows 10/11", "Windows Workstation"),
    "1,3,6,15,31,33,43,44,46,47,121,249,252": ("Microsoft Windows 10/11", "Windows Workstation"),
    "1,28,2,3,15,6,119,12,44,47,26,121,42": ("Linux / Debian / Raspberry Pi", "Linux Host / SBC"),
    "1,28,2,121,15,6,12,40,41,42,26,119,3,121,249,252,42": ("Linux / Fedora / Workstation", "Linux Host"),
    "1,3,15,6": ("PlayStation / Game Console", "Gaming Console"),
    "1,3,6,15,28,33": ("Smart TV / Streaming Stick", "Smart TV / Media"),
}


def decode_eui64_mac_from_ipv6(ipv6_str: str) -> str:
    """Extract embedded hardware MAC address from IPv6 SLAAC / Link-Local EUI-64 address."""
    try:
        addr = ipaddress.IPv6Address(ipv6_str.split("%")[0])
        raw = addr.packed
        # EUI-64 has 0xff 0xfe at bytes 11 and 12
        if raw[11] == 0xFF and raw[12] == 0xFE:
            b0 = raw[8] ^ 0x02
            mac_bytes = bytes([b0, raw[9], raw[10], raw[13], raw[14], raw[15]])
            return ":".join(f"{b:02X}" for b in mac_bytes)
    except Exception:
        pass
    return ""


def probe_multicast_discovery(timeout: float = 1.1) -> dict[str, dict]:
    """Active LLMNR (5355), ONVIF WS-Discovery (3702), and CoAP IoT (5683) multicast sweeps."""
    found: dict[str, dict] = {}

    def _record(ip: str, layer: str, name: str = "", dtype: str = "", detail: str = ""):
        if not ip or ip.startswith("127."):
            return
        rec = found.setdefault(ip, {"layers": set(), "name": "", "type": "", "details": []})
        rec["layers"].add(layer)
        if name and not rec["name"]:
            rec["name"] = name
        if dtype and not rec["type"]:
            rec["type"] = dtype
        if detail and detail not in rec["details"]:
            rec["details"].append(detail)

    # 1. ONVIF WS-Discovery Multicast (239.255.255.250:3702) -> IP Cameras / NVRs
    ws_probe = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<Envelope xmlns:dn="http://www.onvif.org/ver10/network/wsdl" xmlns="http://www.w3.org/2003/05/soap-envelope">'
        '<Header><wsa:MessageID xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">uuid:11111111-2222-3333-4444-555555555555</wsa:MessageID>'
        '<wsa:To xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>'
        '<wsa:Action xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action></Header>'
        '<Body><Probe xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery"><Types>dn:NetworkVideoTransmitter</Types></Probe></Body>'
        '</Envelope>'
    ).encode("utf-8")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            s.settimeout(timeout)
            s.sendto(ws_probe, ("239.255.255.250", 3702))
            t_end = time.monotonic() + timeout
            while time.monotonic() < t_end:
                try:
                    data, addr = s.recvfrom(4096)
                    txt = data.decode("utf-8", "ignore")
                    m_hw = re.search(r"onvif://www\.onvif\.org/hardware/([^\s<]+)", txt)
                    m_nm = re.search(r"onvif://www\.onvif\.org/name/([^\s<]+)", txt)
                    cam_name = urllib.parse.unquote(m_nm.group(1)) if m_nm else "ONVIF Camera/NVR"
                    cam_hw = urllib.parse.unquote(m_hw.group(1)) if m_hw else ""
                    _record(addr[0], "ONVIF", name=cam_name, dtype="IP Camera / NVR", detail=f"ONVIF {cam_hw}".strip())
                except socket.timeout:
                    break
    except Exception:
        pass

    # 2. CoAP IoT Multicast Discovery (224.0.1.187:5683) -> Smart Home / Matter / Bridges
    # Confirmable GET /.well-known/core
    coap_pkt = b"\x40\x01\x13\x37\xbb.well-known\x04core"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            s.settimeout(timeout * 0.8)
            s.sendto(coap_pkt, ("224.0.1.187", 5683))
            t_end = time.monotonic() + (timeout * 0.8)
            while time.monotonic() < t_end:
                try:
                    data, addr = s.recvfrom(2048)
                    txt = data.decode("utf-8", "ignore")
                    _record(addr[0], "CoAP-IoT", dtype="IoT / Smart Hub", detail=f"CoAP resource: {txt[:48]}")
                except socket.timeout:
                    break
    except Exception:
        pass

    # 3. Kernel IPv6 Neighbor Cache -> EUI-64 MAC Unmasking
    try:
        neigh_out = subprocess.check_output(["ip", "-6", "neigh", "show"], stderr=subprocess.DEVNULL, text=True, timeout=2)
        for line in neigh_out.splitlines():
            parts = line.split()
            if len(parts) >= 5 and "lladdr" in parts:
                v6_ip = parts[0]
                ll_mac = parts[parts.index("lladdr") + 1].upper()
                eui_mac = decode_eui64_mac_from_ipv6(v6_ip)
                real_mac = eui_mac or ll_mac
                # Match IPv6 neighbor to IPv4 neighbor with same MAC
                v4_out = subprocess.check_output(["ip", "-4", "neigh", "show"], stderr=subprocess.DEVNULL, text=True, timeout=2)
                for l4 in v4_out.splitlines():
                    p4 = l4.split()
                    if len(p4) >= 5 and "lladdr" in p4 and p4[parts.index("lladdr") + 1].upper() == ll_mac:
                        _record(p4[0], "IPv6-EUI64", detail=f"IPv6: {v6_ip} (MAC {real_mac})")
    except Exception:
        pass

    return found


def query_upnp_igd_port_mappings(timeout: float = 1.5) -> dict:
    """Discover UPnP Internet Gateway Device (IGD) WAN IP and enumerate active port forwards."""
    result = {"gateway_url": "", "external_ip": "Unavailable / UPnP Disabled", "mappings": [], "error": ""}
    msearch = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    ).encode("ascii")
    loc_url = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.settimeout(timeout)
            s.sendto(msearch, ("239.255.255.250", 1900))
            data, _ = s.recvfrom(4096)
            resp = data.decode("utf-8", "ignore")
            m = re.search(r"(?im)^LOCATION:\s*(\S+)", resp)
            if m:
                loc_url = m.group(1).strip()
    except Exception as exc:
        result["error"] = f"No UPnP IGD gateway responded ({exc})"
        return result

    if not loc_url:
        result["error"] = "UPnP IGD LOCATION header not found."
        return result

    result["gateway_url"] = loc_url
    try:
        with urllib.request.urlopen(loc_url, timeout=2.5) as r:
            xml_txt = r.read().decode("utf-8", "ignore")
        # Locate WANIPConnection or WANPPPConnection service block
        svc_m = re.search(
            r"<serviceType>\s*(urn:schemas-upnp-org:service:WAN(?:IP|PPP)Connection:\d+)\s*</serviceType>.*?<controlURL>\s*([^<]+)\s*</controlURL>",
            xml_txt,
            re.DOTALL | re.IGNORECASE,
        )
        if not svc_m:
            result["error"] = "WANIPConnection/WANPPPConnection service not found in IGD XML."
            return result

        service_type = svc_m.group(1).strip()
        ctrl_path = svc_m.group(2).strip()
        ctrl_url = urllib.parse.urljoin(loc_url, ctrl_path)

        def _soap_call(action: str, inner_xml: str = "") -> str:
            body = (
                '<?xml version="1.0"?>'
                '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
                f'<s:Body><u:{action} xmlns:u="{service_type}">{inner_xml}</u:{action}></s:Body>'
                '</s:Envelope>'
            ).encode("utf-8")
            req = urllib.request.Request(
                ctrl_url,
                data=body,
                headers={
                    "Content-Type": 'text/xml; charset="utf-8"',
                    "SOAPAction": f'"{service_type}#{action}"',
                },
            )
            with urllib.request.urlopen(req, timeout=2.0) as sr:
                return sr.read().decode("utf-8", "ignore")

        # 1. External WAN IP
        try:
            ext_xml = _soap_call("GetExternalIPAddress")
            m_ip = re.search(r"<NewExternalIPAddress>([^<]+)</NewExternalIPAddress>", ext_xml)
            if m_ip:
                result["external_ip"] = m_ip.group(1).strip()
        except Exception:
            pass

        # 2. Enumerate active port forwards (index 0..64)
        for idx in range(64):
            try:
                map_xml = _soap_call("GetGenericPortMappingEntry", f"<NewPortMappingIndex>{idx}</NewPortMappingIndex>")
                def _tag(t):
                    mt = re.search(rf"<{t}>([^<]*)</{t}>", map_xml)
                    return mt.group(1).strip() if mt else ""
                result["mappings"].append({
                    "index": idx,
                    "ext_port": _tag("NewExternalPort"),
                    "proto": _tag("NewProtocol"),
                    "int_client": _tag("NewInternalClient"),
                    "int_port": _tag("NewInternalPort"),
                    "enabled": _tag("NewEnabled"),
                    "desc": _tag("NewPortMappingDescription"),
                    "lease": _tag("NewLeaseDuration"),
                })
            except Exception:
                break
    except Exception as exc:
        result["error"] = f"UPnP SOAP query error: {exc}"
    return result


def parse_dhcp_options_fingerprint(udp_payload: bytes) -> dict:
    """Parse BOOTP/DHCP payload for Option 55 (PRL), Option 60 (Vendor Class), and Option 12 (Hostname)."""
    info = {"mac": "", "hostname": "", "opt55": "", "opt60": "", "os_guess": "", "dev_type": ""}
    if len(udp_payload) < 244:
        return info
    # Check magic cookie 99.130.83.99 at offset 236
    if udp_payload[236:240] != b"\x63\x82\x53\x63":
        return info
    chaddr = udp_payload[28:34]
    info["mac"] = ":".join(f"{b:02X}" for b in chaddr)

    idx = 240
    n = len(udp_payload)
    while idx < n:
        opt = udp_payload[idx]
        if opt == 255:
            break
        if opt == 0:
            idx += 1
            continue
        if idx + 1 >= n:
            break
        olen = udp_payload[idx + 1]
        oval = udp_payload[idx + 2 : idx + 2 + olen]
        idx += 2 + olen
        if opt == 12:
            info["hostname"] = oval.decode("utf-8", "ignore").strip()
        elif opt == 55:
            seq = ",".join(str(b) for b in oval)
            info["opt55"] = seq
            if seq in DHCP_OPT55_SIGNATURES:
                info["os_guess"], info["dev_type"] = DHCP_OPT55_SIGNATURES[seq]
        elif opt == 60:
            vcls = oval.decode("utf-8", "ignore").strip()
            info["opt60"] = vcls
            if not info["os_guess"]:
                vl = vcls.lower()
                if "android" in vl:
                    info["os_guess"], info["dev_type"] = "Google Android", "Mobile / Tablet"
                elif "msft" in vl:
                    info["os_guess"], info["dev_type"] = "Microsoft Windows", "Windows Workstation"
                elif "dhcpcd" in vl or "udhcp" in vl:
                    info["os_guess"], info["dev_type"] = "Linux / Embedded", "Linux / IoT"
    return info


def extract_tls_sni(tcp_payload: bytes) -> str:
    """Extract Server Name Indication (SNI) hostname from a TLS ClientHello packet."""
    try:
        if len(tcp_payload) < 45 or tcp_payload[0] != 0x16 or tcp_payload[5] != 0x01:
            return ""
        pos = 43
        sess_len = tcp_payload[pos]
        pos += 1 + sess_len
        cipher_len = struct.unpack("!H", tcp_payload[pos : pos + 2])[0]
        pos += 2 + cipher_len
        comp_len = tcp_payload[pos]
        pos += 1 + comp_len
        ext_end = pos + 2 + struct.unpack("!H", tcp_payload[pos : pos + 2])[0]
        pos += 2
        while pos + 4 <= ext_end and pos + 4 <= len(tcp_payload):
            etype, elen = struct.unpack("!HH", tcp_payload[pos : pos + 4])
            pos += 4
            if etype == 0x0000 and elen >= 5:  # server_name extension
                sni_len = struct.unpack("!H", tcp_payload[pos + 3 : pos + 5])[0]
                return tcp_payload[pos + 5 : pos + 5 + sni_len].decode("ascii", "ignore")
            pos += elen
    except Exception:
        pass
    return ""


def icmp_ping(ip, timeout=0.4):
    if not IS_ROOT or ":" in ip:
        return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
            s.settimeout(timeout)
            pid = os.getpid() & 0xFFFF
            hdr = struct.pack("!BBHHH", 8, 0, 0, pid, 1)
            data = b"DeepPyMapPing"
            pkt = hdr + data
            chk = 0
            for i in range(0, len(pkt), 2):
                w = (pkt[i] << 8) + (pkt[i + 1] if i + 1 < len(pkt) else 0)
                chk += w
            chk = (chk >> 16) + (chk & 0xFFFF)
            chk += chk >> 16
            chk = ~chk & 0xFFFF
            pkt = struct.pack("!BBHHH", 8, 0, chk, pid, 1) + data
            s.sendto(pkt, (ip, 0))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                rem = max(0.05, deadline - time.monotonic())
                s.settimeout(rem)
                rec, addr = s.recvfrom(1024)
                if addr[0] == ip and len(rec) >= 28 and rec[20] == 0:
                    return True
    except Exception:
        return False
    return False


def fast_rdns(ip_addr: str, timeout: float = 0.3) -> str:
    result = ["-"]

    def _lookup():
        try:
            result[0] = socket.gethostbyaddr(ip_addr)[0]
        except Exception:
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout)
    return result[0]


def resolve_target(target):
    infos = socket.getaddrinfo(target, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    for fam, _, _, _, sockaddr in infos:
        if fam == socket.AF_INET:
            return sockaddr[0], socket.AF_INET
    fam, _, _, _, sockaddr = infos[0]
    return sockaddr[0], fam


def guess_os(banners, ports):
    c = " ".join(banners).lower()
    if "ubuntu" in c:
        return "Linux (Ubuntu)", "High"
    if "debian" in c:
        return "Linux (Debian)", "High"
    if any(k in c for k in ("centos", "red hat", "el7", "el8", "el9", "rocky")):
        return "Linux (RHEL)", "High"
    if "microsoft-iis" in c or "windows" in c or 3389 in ports or 445 in ports:
        return "Microsoft Windows", "High"
    if "dropbear" in c:
        return "Embedded Linux (Router / IoT)", "High"
    if 22 in ports:
        return "Unix / Linux (SSH)", "Medium"
    if 80 in ports or 443 in ports:
        return "Linux / Network Appliance", "Low"
    return "Unknown (No OS signature)", "None"


def probe_tls(ip, fam, host, port, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    is_ip = re.match(r"^[\d\.:a-fA-F]+$", host) is not None
    sni = None if is_ip else host
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as raw:
            raw.settimeout(timeout)
            raw.connect((ip, port))
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                cipher = tls.cipher()
                cert = tls.getpeercert()
                cn = next(
                    (
                        v
                        for r in (cert or {}).get("subject", ())
                        for k, v in r
                        if k == "commonName"
                    ),
                    "",
                )
                issuer_cn = next(
                    (
                        v
                        for r in (cert or {}).get("issuer", ())
                        for k, v in r
                        if k == "commonName"
                    ),
                    "",
                )
                not_after = (cert or {}).get("notAfter", "")
                info = {
                    "tls_version": tls.version() or "unknown",
                    "cipher": cipher[0] if cipher else "unknown",
                    "cn": cn,
                    "issuer": issuer_cn,
                    "not_after": not_after,
                    "banner": "",
                }
                try:
                    tls.settimeout(timeout)
                    req = TCP_PROBES["http"].replace(
                        b"{host}", host.encode("utf-8", "ignore")
                    )
                    tls.sendall(req)
                    resp = tls.recv(4096)
                    if resp:
                        info["banner"] = resp.decode("utf-8", "ignore")
                except Exception:
                    pass
                return info
    except Exception:
        return None


def probe_mysql(ip, fam, port, timeout):
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            data = s.recv(512)
            if len(data) > 6 and data[4] == 10:
                end_idx = data.find(b"\x00", 5)
                if end_idx > 5:
                    ver = data[5:end_idx].decode("utf-8", "ignore")
                    return f"MySQL {ver}"
    except Exception:
        pass
    return ""


def probe_postgres(ip, fam, port, timeout):
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.sendall(TCP_PROBES["postgres"])
            resp = s.recv(16)
            if resp in (b"S", b"N"):
                ssl_state = "SSL Supported" if resp == b"S" else "SSL Disabled"
                return f"PostgreSQL Server ({ssl_state})"
    except Exception:
        pass
    return ""


def probe_smb(ip, fam, port, timeout):
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.sendall(TCP_PROBES["smb"])
            resp = s.recv(256)
            if len(resp) >= 8:
                if resp[4:8] == b"\xffSMB":
                    return "SMB / CIFS (SMBv1 Enabled!)"
                if resp[4:8] == b"\xfeSMB":
                    return "SMB / CIFS (SMBv2/v3)"
    except Exception:
        pass
    return ""


def probe_mqtt(ip, fam, port, timeout):
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.sendall(TCP_PROBES["mqtt"])
            resp = s.recv(32)
            if len(resp) >= 4 and resp[0] == 0x20:
                rc = resp[3]
                if rc == 0:
                    return "MQTT Broker (Anonymous Access Allowed)"
                return f"MQTT Broker (CONNACK rc={rc})"
    except Exception:
        pass
    return ""


def audit_http_advanced(ip, fam, host, port, use_tls, timeout):
    hits = []
    ctx = None
    sni = None
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        is_ip = re.match(r"^[\d\.:a-fA-F]+$", host) is not None
        sni = None if is_ip else host

    def _send_http(raw_req: bytes) -> str:
        with socket.socket(fam, socket.SOCK_STREAM) as raw:
            raw.settimeout(min(0.65, timeout))
            raw.connect((ip, port))
            if use_tls and ctx:
                with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                    tls.settimeout(min(0.65, timeout))
                    tls.sendall(raw_req)
                    return tls.recv(2048).decode("utf-8", "ignore")
            raw.sendall(raw_req)
            return raw.recv(2048).decode("utf-8", "ignore")

    for path, sev, desc in HTTP_AUDIT_PATHS:
        try:
            req = (
                f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\n"
                f"User-Agent: DeepPyMap/9.3\r\nConnection: close\r\n\r\n"
            ).encode("utf-8", "ignore")
            resp = _send_http(req)
            first_line = resp.splitlines()[0] if resp else ""
            if re.search(r"HTTP/1\.[01]\s+200\b", first_line):
                hits.append((sev, f"{desc} [HTTP 200]"))
        except Exception:
            continue

    try:
        opt_req = (
            f"OPTIONS / HTTP/1.1\r\nHost: {host}\r\n"
            f"Origin: https://audit.example.local\r\n"
            f"User-Agent: DeepPyMap/9.3\r\nConnection: close\r\n\r\n"
        ).encode("utf-8", "ignore")
        opt_resp = _send_http(opt_req)
        allow_m = re.search(r"(?im)^Allow:\s*(.+)$", opt_resp)
        if allow_m:
            methods = {m.strip().upper() for m in allow_m.group(1).split(",")}
            risky = methods & {"PUT", "DELETE", "TRACE", "CONNECT"}
            if risky:
                hits.append(("MEDIUM", f"Potentially unsafe HTTP methods enabled: {', '.join(sorted(risky))}"))
        if re.search(r"(?im)^Access-Control-Allow-Origin:\s*\*", opt_resp) and re.search(
            r"(?im)^Access-Control-Allow-Credentials:\s*true", opt_resp
        ):
            hits.append(("HIGH", "Permissive CORS wildcard (*) combined with Allow-Credentials: true"))
    except Exception:
        pass

    return hits


def fingerprint(
    ip,
    fam,
    host,
    port,
    timeout,
    deep=True,
    enable_nvd=False,
    nvd_api_key="",
    port_state="open",
    scan_tech="connect",
):
    res = {
        "port": port,
        "proto": "tcp",
        "state": port_state,
        "service": "unknown",
        "product": "",
        "banner": "",
        "full_banner": "",
        "title": "",
        "tls": None,
        "findings": [],
        "custom_remediations": {},
    }
    try:
        res["service"] = socket.getservbyport(port, "tcp")
    except OSError:
        pass

    if port_state == "unfiltered":
        res["product"] = "Stateless Firewall / Unfiltered (ACK -> RST)"
        res["banner"] = "TCP ACK probe elicited RST packet (port is not filtered by stateful firewall)"
        res["full_banner"] = res["banner"]
        res["findings"].append(("INFO", f"Unfiltered port {port}/tcp detected via TCP ACK probe (stateless firewall rule)"))
        return res

    if port_state == "open|filtered":
        res["product"] = f"No RST on {scan_tech.upper()} probe"
        res["banner"] = f"TCP {scan_tech.upper()} scan received no RST response (open or packet-filtered)"
        res["full_banner"] = res["banner"]
        return res

    if not deep:
        return res

    if port == 3306:
        my_ver = probe_mysql(ip, fam, port, timeout)
        if my_ver:
            res["service"] = "mysql"
            res["product"] = my_ver
            res["banner"] = my_ver
            res["full_banner"] = my_ver
            if enable_nvd:
                res["findings"].extend(query_nvd_cves(my_ver, nvd_api_key))
            return res
    elif port == 5432:
        pg_ver = probe_postgres(ip, fam, port, timeout)
        if pg_ver:
            res["service"] = "postgresql"
            res["product"] = pg_ver
            res["banner"] = pg_ver
            res["full_banner"] = pg_ver
            if "SSL Disabled" in pg_ver:
                res["findings"].append(("MEDIUM", "PostgreSQL server does not enforce TLS/SSL"))
            return res
    elif port == 445:
        smb_ver = probe_smb(ip, fam, port, timeout)
        if smb_ver:
            res["service"] = "microsoft-ds"
            res["product"] = smb_ver
            res["banner"] = smb_ver
            res["full_banner"] = smb_ver
            if "SMBv1" in smb_ver:
                res["findings"].append(("HIGH", "Legacy SMBv1 protocol negotiated (vulnerable to EternalBlue/MS17-010)"))
            else:
                res["findings"].append(("INFO", "SMBv2/v3 active (verify share permissions and SMB signing)"))
            return res
    elif port == 1883:
        mqtt_ver = probe_mqtt(ip, fam, port, timeout)
        if mqtt_ver:
            res["service"] = "mqtt"
            res["product"] = mqtt_ver
            res["banner"] = mqtt_ver
            res["full_banner"] = mqtt_ver
            if "Anonymous" in mqtt_ver:
                res["findings"].append(("HIGH", "Unauthenticated MQTT broker allows anonymous topic pub/sub"))
            return res

    raw, tls = "", probe_tls(ip, fam, host, port, timeout)
    if tls:
        res["tls"] = {
            "tls_version": tls["tls_version"],
            "cipher": tls["cipher"],
            "cn": tls["cn"],
            "issuer": tls.get("issuer", ""),
            "not_after": tls.get("not_after", ""),
        }
        if tls["banner"]:
            raw = tls["banner"]
            if res["service"] == "unknown":
                res["service"] = "https"
        if tls["tls_version"] in ("TLSv1", "TLSv1.1", "SSLv3"):
            res["findings"].append(("HIGH", f"Deprecated TLS supported: {tls['tls_version']}"))
        c_up = tls["cipher"].upper()
        if any(w in c_up for w in ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5")):
            res["findings"].append(("HIGH", f"Weak TLS cipher negotiated: {tls['cipher']}"))
        if tls.get("cn") and tls.get("issuer") and tls["cn"] == tls["issuer"]:
            res["findings"].append(("LOW", "Self-signed TLS certificate detected"))
        if tls.get("not_after"):
            try:
                exp_dt = datetime.strptime(tls["not_after"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp_dt - datetime.now(timezone.utc)).days
                if days_left < 0:
                    res["findings"].append(("MEDIUM", f"TLS certificate expired ({tls['not_after']})"))
                elif days_left <= 30:
                    res["findings"].append(("LOW", f"TLS certificate expiring soon ({days_left} days left)"))
            except Exception:
                pass

    if not raw:
        if port == 2375:
            order = ["docker", "http"]
        elif port == 554:
            order = ["rtsp", "passive"]
        elif port in WEB_PORTS or res["service"] in ("http", "http-alt"):
            order = ["http"]
        elif port == 6379:
            order = ["redis"]
        elif port in (25, 587):
            order = ["smtp"]
        else:
            order = ["passive", "http"]

        for mode in order:
            try:
                with socket.socket(fam, socket.SOCK_STREAM) as s:
                    if mode == "passive":
                        s.settimeout(min(0.45, timeout))
                        s.connect((ip, port))
                        d = s.recv(2048)
                    else:
                        s.settimeout(timeout)
                        s.connect((ip, port))
                        pay = (
                            TCP_PROBES[mode].replace(b"{host}", host.encode("utf-8", "ignore"))
                            if mode in ("http", "docker")
                            else TCP_PROBES[mode]
                        )
                        s.sendall(pay)
                        d = s.recv(4096)
                    if d:
                        raw = d.decode("utf-8", "ignore")
                        break
            except Exception:
                continue

    clean = re.sub(r"[^\x20-\x7e\r\n]", "", raw)
    lines = [l.strip() for l in clean.splitlines() if l.strip()]
    title_m = re.search(r"<title[^>]*>(.*?)</title>", clean, re.I | re.S)
    if title_m:
        res["title"] = re.sub(r"\s+", " ", title_m.group(1)).strip()[:60]

    res["banner"] = " | ".join(lines[:3])[:140]
    res["full_banner"] = clean[:2500]

    for pat, name in SIGS:
        m = re.search(pat, clean, re.I)
        if m:
            ver = next((g for g in m.groups() if g), "") if m.lastindex else ""
            res["product"] = f"{name} {ver}".strip()
            break

    for cve_pat, cve_sev, cve_msg, cve_rem in CVE_RULES + CUSTOM_CVE_RULES:
        if re.search(cve_pat, clean, re.I):
            res["findings"].append((cve_sev, cve_msg))
            if cve_rem:
                res["custom_remediations"][cve_msg] = cve_rem

    if enable_nvd and res["product"]:
        res["findings"].extend(query_nvd_cves(res["product"], nvd_api_key))

    if port == 2375 and "ApiVersion" in clean:
        res["findings"].append(("CRITICAL", "Unauthenticated Docker API exposed"))
    if port == 6379 and "redis_version" in clean:
        res["findings"].append(("CRITICAL", "Unauthenticated Redis exposed"))
    if port == 5555:
        res["findings"].append(("HIGH", "Android Debug Bridge (ADB) TCP port 5555 exposed"))
    if port == 10250 and "HTTP/" in clean:
        res["findings"].append(("HIGH", "Kubernetes Kubelet API endpoint reachable on port 10250"))
    if port == 21 and "220" in clean:
        res["findings"].append(("MEDIUM", "Cleartext FTP service active"))
    if port == 23:
        res["findings"].append(("HIGH", "Insecure Telnet service active"))
    if port == 554 and "RTSP/" in clean:
        res["service"] = "rtsp"
        res["findings"].append(("INFO", "RTSP media stream endpoint active (verify authentication)"))
    if port in (80, 8080) and not tls and "HTTP/" in clean:
        res["findings"].append(("LOW", "Unencrypted HTTP service active"))

    low_raw = clean.lower()
    if "http/" in low_raw:
        for l in lines:
            if l.lower().startswith(("server:", "x-powered-by:")):
                res["findings"].append(("INFO", f"Header leak -> {l}"))
            if l.lower().startswith("set-cookie:"):
                c_low = l.lower()
                c_name = l.split(":", 1)[1].strip().split(";", 1)[0]
                if "httponly" not in c_low:
                    res["findings"].append(("LOW", f"Cookie missing HttpOnly flag ({c_name})"))
                if tls and "secure" not in c_low:
                    res["findings"].append(("LOW", f"Cookie missing Secure flag over HTTPS ({c_name})"))
        if tls and "strict-transport-security:" not in low_raw:
            res["findings"].append(("LOW", "Missing HSTS security header"))
        if "x-frame-options:" not in low_raw and "frame-ancestors" not in low_raw:
            res["findings"].append(("INFO", "Missing X-Frame-Options / CSP frame-ancestors"))
        if "x-content-type-options:" not in low_raw:
            res["findings"].append(("INFO", "Missing X-Content-Type-Options: nosniff"))

        adv_hits = audit_http_advanced(ip, fam, host, port, bool(tls), timeout)
        res["findings"].extend(adv_hits)

    return res


def scan_port(
    ip,
    fam,
    host,
    port,
    timeout,
    jitter,
    deep,
    stop_event,
    enable_nvd=False,
    nvd_api_key="",
    scan_tech="connect",
):
    if stop_event.is_set():
        return None
    if jitter > 0:
        if stop_event.wait(random.uniform(0, jitter)):
            return None

    port_state = None
    if scan_tech in ("syn", "fin", "null", "xmas", "ack") and IS_ROOT and fam == socket.AF_INET:
        port_state = raw_tcp_flag_probe(ip, port, scan_tech, timeout)
        if not port_state:
            return None
    else:
        try:
            with socket.socket(fam, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, port)) != 0:
                    return None
                port_state = "open"
        except OSError:
            return None

    if stop_event.is_set():
        return None
    return fingerprint(
        ip,
        fam,
        host,
        port,
        max(0.45, timeout * 1.2),
        deep,
        enable_nvd,
        nvd_api_key,
        port_state=port_state,
        scan_tech=scan_tech,
    )


def _probe_single_udp(ip, fam, port, pay, timeout, stop_event):
    if stop_event.is_set():
        return None
    try:
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(pay, (ip, port))
            data, _ = s.recvfrom(2048)
            if data:
                try:
                    svc = socket.getservbyport(port, "udp")
                except OSError:
                    svc = "udp-service"
                raw_txt = data.decode("utf-8", "ignore").strip()
                clean = re.sub(r"[^\x20-\x7e]", ".", raw_txt)[:65]
                fnd = (
                    [("HIGH", "SNMPv2c 'public' community string enabled")]
                    if port == 161
                    else []
                )
                return {
                    "port": port,
                    "proto": "udp",
                    "state": "open",
                    "service": svc,
                    "product": "UDP Active",
                    "banner": clean or f"{len(data)} bytes received",
                    "full_banner": re.sub(r"[^\x20-\x7e\r\n]", ".", raw_txt)[:2500],
                    "title": "",
                    "tls": None,
                    "findings": fnd,
                    "custom_remediations": {},
                }
    except Exception:
        return None
    return None


def compute_risk_score(ports_list: list[dict]) -> int:
    total = 0
    for p in ports_list:
        for sev, _ in p.get("findings", []):
            total += SEVERITY_WEIGHTS.get(sev, 0)
    return total


def _render_report_section(rep: dict) -> str:
    rows = ""
    for p in rep["ports"]:
        tls = (
            f"<br><small style='color:#38bdf8'>🔒 TLS: {html.escape(p['tls']['tls_version'])} "
            f"({html.escape(p['tls']['cipher'])})</small>"
            if p.get("tls")
            else ""
        )
        title_h = (
            f"<br><small style='color:#f8fafc'>🌐 Title: {html.escape(p['title'])}</small>"
            if p.get("title")
            else ""
        )
        fnd = "".join(
            f"<div style='margin-top:4px'><span style='background:{'#dc2626' if s in ('CRITICAL','HIGH') else '#2563eb'};"
            f"color:#fff;padding:1px 6px;border-radius:4px;font-size:11px'>{html.escape(format_severity_badge(s))}</span> "
            f"{html.escape(format_finding_label(m))}</div>"
            for s, m in p.get("findings", [])
        )
        st_lbl = html.escape(p.get("state", "open").upper())
        rows += (
            f"<tr><td><b>{p['port']}/{html.escape(p['proto'])}</b></td>"
            f"<td style='color:#4ade80'><b>🟢 {st_lbl}</b></td><td>{html.escape(p['service'])}</td>"
            f"<td>{html.escape(p['product'] or '-')}</td>"
            f"<td><code>{html.escape(p['banner'][:120])}</code>{title_h}{tls}{fnd}</td></tr>"
        )
    if not rows:
        rows = "<tr><td colspan='5' style='color:#94a3b8'>No open ports discovered on this target.</td></tr>"
    return (
        f"<div class='host-card'>"
        f"<h2 style='color:#38bdf8;margin-bottom:4px'>🖥️ {html.escape(rep['target'])} ({html.escape(rep['ip'])}) "
        f"<span style='color:#facc15;font-size:15px'>[⚡ Risk Score: {rep.get('risk_score', 0)}]</span></h2>"
        f"<p style='color:#94a3b8;margin-top:0'>OS: {html.escape(rep['os_guess'])} | Technique: {html.escape(rep.get('technique', 'connect').upper())} | "
        f"Ports: {len(rep['ports'])} | Duration: {rep['duration_seconds']}s | {html.escape(rep['timestamp'])}</p>"
        f"<table><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Product</th><th>Details & Findings</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>"
    )


def export_html(fname: str, reports: list[dict], title: str = "DeepPyMap Scan Report"):
    sections = "\n".join(_render_report_section(r) for r in reports)
    total_ports = sum(len(r["ports"]) for r in reports)
    total_findings = sum(len(p.get("findings", [])) for r in reports for p in r["ports"])
    report_html = (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
        f"<style>body{{font-family:system-ui;background:#0f172a;color:#e2e8f0;margin:40px}}"
        f".host-card{{background:#1e293b;padding:20px;border-radius:10px;margin-bottom:28px;border:1px solid #334155}}"
        f"table{{width:100%;border-collapse:collapse;background:#0f172a;margin-top:12px}}"
        f"th,td{{padding:10px 12px;text-align:left;border-bottom:1px solid #334155;vertical-align:top}}"
        f"th{{background:#0284c7;color:#fff}}</style></head><body>"
        f"<h1 style='color:#38bdf8'>🛡️ {html.escape(title)}</h1>"
        f"<p>Hosts Scanned: <b>{len(reports)}</b> | Total Ports Found: <b>{total_ports}</b> | "
        f"Total Findings: <b>{total_findings}</b></p>"
        f"{sections}</body></html>"
    )
    with open(fname, "w", encoding="utf-8") as f:
        f.write(report_html)


class DeepPyMapGUI:
    MODES = [
        ("1", "1 - Quick Triage (Top 21 TCP Connect Ports)"),
        ("2", "2 - Standard Vulnerability Audit (1-1024 + CVE/CORS/Paths)"),
        ("3", "3 - Full TCP Vulnerability Scan (All 65,535 Ports)"),
        ("A", "A - Scan Everything (65,535 TCP + UDP + Deep Audit)"),
        ("4", "4 - Web & API Security Audit (23 Ports + CORS/Cookies/Paths)"),
        ("5", "5 - Database & Infra Audit (MySQL/PG/SMB/MQTT/RTSP)"),
        ("6", "6 - Extended UDP Service Probe (10 Protocols)"),
        ("7", "7 - Low & Slow Stealth (Jitter + Randomized Order)"),
        ("S", "S - TCP SYN Half-Open Stealth (-sS, Root Raw Socket)"),
        ("F", "F - TCP FIN / NULL / Xmas Firewall Probe (-sF/-sN/-sX)"),
        ("K", "K - TCP ACK Stateful Firewall Mapper (-sA)"),
        ("I", "I - IoT / Smart Home & Embedded Device Audit (23 Ports)"),
        ("C", "C - Cloud / Docker / Kubernetes Container Audit (22 Ports)"),
        ("9", "9 - Custom Port Range (-p)"),
        ("10", "10 - Custom Nmap-Style Command (Flags + Ports)"),
    ]

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("DeepPyMap v9.3  •  Multi-Technique Scanner, Device Profiler & Remediation Suite")
        self.root.geometry("1520x940")
        self.root.minsize(1160, 740)

        self.bg = "#0b1120"
        self.panel = "#162032"
        self.row_alt = "#1c283e"
        self.card = "#24324a"
        self.fg = "#f1f5f9"
        self.muted = "#94a3b8"
        self.accent = "#38bdf8"
        self.green = "#4ade80"
        self.yellow = "#facc15"
        self.red = "#f87171"

        self.font_size = 11
        self.root.configure(bg=self.bg)
        self.ui_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.scanning = False

        self.sessions = {}
        self.discovered_lan = []
        self.inventory = load_device_inventory()
        self.watchdog_active = False
        self.watchdog_stop = threading.Event()
        self.host_filter_var = tk.StringVar()
        self.active_session_key = None
        self.live_items = []
        self.live_findings_count = 0
        self.diff_rows_cache = []
        self.sort_state = {}

        self.local_ip, self.gw, self.auto_cidr = detect_network()

        self._setup_styles()
        self._build_ui()
        self._render_inspector_welcome()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(80, self._poll_queue)

    def _on_close(self):
        self.stop_event.set()
        self.root.destroy()

    def _adjust_font(self, delta: int):
        self.font_size = max(9, min(16, self.font_size + delta))
        self._setup_styles()
        self.inspector_text.config(font=("Consolas", self.font_size))

    def _setup_styles(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        row_h = max(28, int(self.font_size * 2.8))
        style.configure("TFrame", background=self.bg)
        style.configure("Panel.TFrame", background=self.panel)
        style.configure("TLabel", background=self.panel, foreground=self.fg, font=("Segoe UI", self.font_size))
        style.configure("Header.TLabel", background=self.bg, foreground=self.accent, font=("Segoe UI", 15, "bold"))
        style.configure("Sub.TLabel", background=self.bg, foreground=self.muted, font=("Segoe UI", 10))

        style.configure(
            "Treeview",
            background=self.panel,
            foreground=self.fg,
            fieldbackground=self.panel,
            rowheight=row_h,
            borderwidth=0,
            font=("Consolas", self.font_size),
        )
        style.configure(
            "Treeview.Heading",
            background="#0284c7",
            foreground="#ffffff",
            font=("Segoe UI", self.font_size, "bold"),
            relief="flat",
            padding=(6, 6),
        )
        style.map("Treeview", background=[("selected", "#0369a1")], foreground=[("selected", "#ffffff")])

        style.configure(
            "Horizontal.TProgressbar",
            troughcolor=self.card,
            background=self.accent,
            bordercolor=self.card,
            lightcolor=self.accent,
            darkcolor=self.accent,
        )

    def _build_ui(self):
        top_bar = ttk.Frame(self.root)
        top_bar.pack(fill="x", padx=18, pady=(12, 6))

        ttk.Label(top_bar, text="🛡️ DeepPyMap v9.3", style="Header.TLabel").pack(side="left")

        zoom_frame = ttk.Frame(top_bar)
        zoom_frame.pack(side="right", padx=(12, 0))
        tk.Button(
            zoom_frame,
            text="A-",
            command=lambda: self._adjust_font(-1),
            bg=self.card,
            fg=self.fg,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=7,
            pady=2,
            cursor="hand2",
        ).pack(side="left", padx=2)
        tk.Button(
            zoom_frame,
            text="A+",
            command=lambda: self._adjust_font(1),
            bg=self.card,
            fg=self.fg,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=7,
            pady=2,
            cursor="hand2",
        ).pack(side="left", padx=2)

        priv_txt = "🔑 ROOT (SYN/FIN/ACK + ARP + ICMP)" if IS_ROOT else "👤 USER (TCP Connect + Multicast/NBNS)"
        net_info = (
            f"Host: {self.local_ip or '?'}   |   Gateway: {self.gw or '?'}   |   "
            f"Subnet: {self.auto_cidr or '?'}   |   {priv_txt}"
        )
        ttk.Label(top_bar, text=net_info, style="Sub.TLabel").pack(side="right", pady=4)

        # Control Panel
        ctrl = ttk.Frame(self.root, style="Panel.TFrame", padding=12)
        ctrl.pack(fill="x", padx=18, pady=6)

        ttk.Label(ctrl, text="Target(s) (IP / List / CIDR):").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=4)
        self.target_var = tk.StringVar(value="")
        self.target_entry = tk.Entry(
            ctrl,
            textvariable=self.target_var,
            width=28,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        )
        self.target_entry.grid(row=0, column=1, sticky="we", padx=(0, 6), pady=4, ipady=5)
        self.target_entry.bind("<Return>", lambda _e: self.start_scan())

        tk.Button(
            ctrl,
            text="Fill Gateway",
            command=self._fill_gateway,
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).grid(row=0, column=2, padx=(0, 14), pady=4)

        ttk.Label(ctrl, text="Scan Profile:").grid(row=0, column=3, sticky="w", padx=(0, 8), pady=4)
        self.mode_var = tk.StringVar(value=self.MODES[1][1])
        self.mode_combo = ttk.Combobox(
            ctrl,
            textvariable=self.mode_var,
            values=[m[1] for m in self.MODES],
            state="readonly",
            width=48,
            font=("Segoe UI", 10),
        )
        self.mode_combo.grid(row=0, column=4, columnspan=3, sticky="we", padx=(0, 10), pady=4, ipady=2)
        self.mode_combo.bind("<<ComboboxSelected>>", self._on_mode_change)

        ttk.Label(ctrl, text="Custom Ports (Mode 9):").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=4)
        self.ports_var = tk.StringVar(value="")
        self.ports_entry = tk.Entry(
            ctrl,
            textvariable=self.ports_var,
            width=28,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        )
        self.ports_entry.grid(row=1, column=1, columnspan=2, sticky="we", padx=(0, 14), pady=4, ipady=5)

        ttk.Label(ctrl, text="Threads:").grid(row=1, column=3, sticky="w", padx=(0, 8), pady=4)
        self.threads_var = tk.StringVar(value="")
        tk.Entry(
            ctrl,
            textvariable=self.threads_var,
            width=7,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        ).grid(row=1, column=4, sticky="w", padx=(0, 10), pady=4, ipady=5)

        ttk.Label(ctrl, text="Timeout (s):").grid(row=1, column=5, sticky="w", padx=(0, 8), pady=4)
        self.timeout_var = tk.StringVar(value="")
        tk.Entry(
            ctrl,
            textvariable=self.timeout_var,
            width=7,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        ).grid(row=1, column=6, sticky="w", padx=(0, 10), pady=4, ipady=5)

        # Row 2: Custom Nmap-Style Flag Engine (Mode 10)
        ttk.Label(ctrl, text="Nmap Flags (Mode 10):").grid(row=2, column=0, sticky="w", padx=(0, 8), pady=4)
        self.nmap_flags_var = tk.StringVar(value="")
        self.nmap_flags_entry = tk.Entry(
            ctrl,
            textvariable=self.nmap_flags_var,
            bg=self.card,
            fg="#e0f2fe",
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 10),
        )
        self.nmap_flags_entry.grid(row=2, column=1, columnspan=4, sticky="we", padx=(0, 8), pady=4, ipady=5)
        self.nmap_flags_entry.bind("<Return>", lambda _e: self._run_custom_nmap_profile())

        preset_bar = ttk.Frame(ctrl, style="Panel.TFrame")
        preset_bar.grid(row=2, column=5, columnspan=2, sticky="w", pady=4)
        for lbl, flag_preset in [
            ("SYN+Ver", "-sS -sV -T4 -p 21,22,25,53,80,139,443,445,3306,3389,8080"),
            ("Stealth FIN", "-sF -T2 -p 22,80,443,445,3389"),
            ("FW ACK", "-sA -T3 -p 22,80,443,445,3389,8080"),
            ("Full Vuln", "-sT -sV -sU --script vuln -T4 -p 1-1024"),
        ]:
            tk.Button(
                preset_bar,
                text=lbl,
                command=lambda fp=flag_preset: self._apply_nmap_preset(fp),
                bg=self.card,
                fg=self.accent,
                activebackground="#334155",
                activeforeground="#ffffff",
                relief="flat",
                font=("Segoe UI", 8, "bold"),
                padx=6,
                pady=3,
                cursor="hand2",
            ).pack(side="left", padx=2)

        # Row 3: Threat Intel & Signature Sources
        self.nvd_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            ctrl,
            text="🌐 Live NIST NVD CVE Lookup",
            variable=self.nvd_var,
            bg=self.panel,
            fg=self.yellow,
            selectcolor=self.card,
            activebackground=self.panel,
            activeforeground=self.yellow,
            font=("Segoe UI", 10, "bold"),
        ).grid(row=3, column=0, columnspan=2, sticky="w", pady=(4, 0))

        ttk.Label(ctrl, text="NVD API Key (opt):").grid(row=3, column=2, sticky="e", padx=(0, 6), pady=(4, 0))
        self.nvd_key_var = tk.StringVar(value="")
        tk.Entry(
            ctrl,
            textvariable=self.nvd_key_var,
            show="*",
            width=18,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 10),
        ).grid(row=3, column=3, sticky="we", padx=(0, 10), pady=(4, 0), ipady=4)

        tk.Button(
            ctrl,
            text="📂 Load Offline CVE JSON",
            command=self._load_custom_cve_json,
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).grid(row=3, column=4, columnspan=2, sticky="w", pady=(4, 0))

        self.custom_rules_lbl = tk.Label(
            ctrl,
            text=f"Signatures: {len(CVE_RULES)} built-in",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 9),
        )
        self.custom_rules_lbl.grid(row=3, column=6, sticky="w", pady=(4, 0))

        btn_frame = ttk.Frame(ctrl, style="Panel.TFrame")
        btn_frame.grid(row=0, column=7, rowspan=4, sticky="e", padx=(10, 0))

        self.start_btn = tk.Button(
            btn_frame,
            text="▶ Start Scan",
            command=self.start_scan,
            bg="#0284c7",
            fg="#ffffff",
            activebackground="#0369a1",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            padx=16,
            pady=8,
            cursor="hand2",
        )
        self.start_btn.pack(side="top", fill="x", pady=(0, 6))
        tk.Button(
            btn_frame,
            text="🔥 Deep Scan All",
            command=self._run_deep_scan_all,
            bg="#dc2626",
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=11,
            pady=5,
            cursor="hand2",
        ).pack(side="left", padx=(4, 4))

        sub_btns = ttk.Frame(btn_frame, style="Panel.TFrame")
        sub_btns.pack(side="top", fill="x")

        self.sweep_btn = tk.Button(
            sub_btns,
            text="📡 Omni Subnet Sweep",
            command=self.start_subnet_sweep,
            bg=self.card,
            fg=self.green,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            cursor="hand2",
        )
        self.sweep_btn.pack(side="left", padx=(0, 5))

        self.stop_btn = tk.Button(
            sub_btns,
            text="■ Stop",
            command=self.stop_scan,
            state="disabled",
            bg=self.card,
            fg=self.red,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            cursor="hand2",
        )
        self.stop_btn.pack(side="left")

        ctrl.columnconfigure(1, weight=1)
        ctrl.columnconfigure(4, weight=1)

        # Summary & Filter Bar
        stats = ttk.Frame(self.root)
        stats.pack(fill="x", padx=18, pady=(4, 6))

        self.os_lbl = tk.Label(stats, text="🖥️ OS: —", bg=self.card, fg=self.accent, font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        self.os_lbl.pack(side="left", padx=(0, 6))

        self.risk_lbl = tk.Label(stats, text="⚡ Risk: 0", bg=self.card, fg=self.red, font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        self.risk_lbl.pack(side="left", padx=(0, 6))

        self.open_lbl = tk.Label(stats, text="🟢 Open: 0", bg=self.card, fg=self.green, font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        self.open_lbl.pack(side="left", padx=(0, 6))

        self.find_lbl = tk.Label(stats, text="⚠️ Host Findings: 0", bg=self.card, fg=self.yellow, font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        self.find_lbl.pack(side="left", padx=(0, 6))

        self.global_find_lbl = tk.Label(stats, text="🚨 All Findings: 0", bg=self.card, fg=self.red, font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        self.global_find_lbl.pack(side="left", padx=(0, 6))

        self.time_lbl = tk.Label(stats, text="⏱️ 0.00s", bg=self.card, fg=self.fg, font=("Segoe UI", 10), padx=10, pady=6)
        self.time_lbl.pack(side="left", padx=(0, 10))

        tk.Label(stats, text="🔍 Filter:", bg=self.bg, fg=self.muted, font=("Segoe UI", 10)).pack(side="left", padx=(0, 4))
        self.filter_var = tk.StringVar(value="")
        self.filter_var.trace_add("write", lambda *_args: self._apply_filter())
        tk.Entry(
            stats,
            textvariable=self.filter_var,
            width=15,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 10),
        ).pack(side="left", ipady=5)

        tk.Button(
            stats,
            text="Clear All",
            command=self.clear_results,
            bg=self.card,
            fg=self.muted,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=5,
            cursor="hand2",
        ).pack(side="right", padx=(5, 0))

        self.export_all_btn = tk.Button(
            stats,
            text="Export All (HTML)",
            command=self.export_all_html,
            state="disabled",
            bg=self.card,
            fg=self.green,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=5,
            cursor="hand2",
        )
        self.export_all_btn.pack(side="right", padx=(5, 0))

        self.export_html_btn = tk.Button(
            stats,
            text="Export HTML",
            command=lambda: self.export_report("html"),
            state="disabled",
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=5,
            cursor="hand2",
        )
        self.export_html_btn.pack(side="right", padx=(5, 0))

        self.export_json_btn = tk.Button(
            stats,
            text="Export JSON",
            command=lambda: self.export_report("json"),
            state="disabled",
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=5,
            cursor="hand2",
        )
        self.export_json_btn.pack(side="right", padx=(5, 0))

        self.diff_btn = tk.Button(
            stats,
            text="Compare Baseline",
            command=self.compare_baseline,
            state="disabled",
            bg=self.card,
            fg=self.yellow,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=5,
            cursor="hand2",
        )
        self.diff_btn.pack(side="right")

        # Main Split Workspace
        workspace = ttk.Frame(self.root)
        workspace.pack(fill="both", expand=True, padx=18, pady=4)

        sidebar = ttk.Frame(workspace, style="Panel.TFrame", width=255)
        sidebar.pack(side="left", fill="y", padx=(0, 12))
        sidebar.pack_propagate(False)

        tk.Label(
            sidebar,
            text="SCANNED HOSTS (BY RISK)",
            bg=self.panel,
            fg=self.accent,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
            padx=12,
            pady=9,
        ).pack(fill="x")

        self.session_tree = ttk.Treeview(sidebar, columns=("host", "open", "risk"), show="headings")
        self.session_tree.heading("host", text="TARGET")
        self.session_tree.heading("open", text="OPEN")
        self.session_tree.heading("risk", text="RISK")
        self.session_tree.column("host", width=145, anchor="w")
        self.session_tree.column("open", width=52, anchor="center", stretch=False)
        self.session_tree.column("risk", width=55, anchor="center", stretch=False)
        self.session_tree.pack(fill="both", expand=True)
        self.session_tree.bind("<<TreeviewSelect>>", self._on_session_select)

        right_pane = tk.PanedWindow(
            workspace,
            orient="vertical",
            bg=self.bg,
            sashwidth=6,
            sashrelief="flat",
            bd=0,
        )
        right_pane.pack(side="left", fill="both", expand=True)

        nb_style = ttk.Style()
        nb_style.configure("TNotebook", background=self.bg, borderwidth=0)
        nb_style.configure("TNotebook.Tab", background=self.card, foreground=self.fg, padding=(12, 7), font=("Segoe UI", 10, "bold"))
        nb_style.map("TNotebook.Tab", background=[("selected", "#0284c7")], foreground=[("selected", "#ffffff")])

        self.notebook = ttk.Notebook(right_pane)
        right_pane.add(self.notebook, minsize=280, stretch="always")
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        # ===================================================================
        # TAB 1: 🟢 Ports & Services (with Quick Category Filter Bar)
        # ===================================================================
        ports_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(ports_tab, text="1. 🟢 Ports & Services")

        ports_bar = ttk.Frame(ports_tab, style="Panel.TFrame", padding=(8, 6))
        ports_bar.pack(fill="x")
        tk.Label(ports_bar, text="Quick Filter:", bg=self.panel, fg=self.muted, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 6))
        self.port_cat_var = tk.StringVar(value="ALL")
        for cat_id, cat_lbl in [
            ("ALL", "All Ports"),
            ("WEB", "🌐 Web / HTTP"),
            ("ADMIN", "🔐 Remote Admin"),
            ("DATA", "🗄️ DB / Brokers"),
            ("IOT", "📡 IoT / Media"),
        ]:
            tk.Button(
                ports_bar,
                text=cat_lbl,
                command=lambda c=cat_id: self._filter_ports_category(c),
                bg=self.card,
                fg=self.fg,
                relief="flat",
                font=("Segoe UI", 8, "bold"),
                padx=8,
                pady=3,
                cursor="hand2",
            ).pack(side="left", padx=2)

        self.ports_summary_lbl = tk.Label(
            ports_bar,
            text="Right-click any port to test live connection, open in browser, or copy Nmap command.",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 9),
        )
        self.ports_summary_lbl.pack(side="right", padx=6)

        p_cols = ("port", "proto", "state", "service", "detail", "latency", "risk")
        self.ports_tree = ttk.Treeview(ports_tab, columns=p_cols, show="headings")
        for col, txt, w, anc in [
            ("port", "PORT", 80, "center"),
            ("proto", "PROTO", 68, "center"),
            ("state", "STATE", 95, "center"),
            ("service", "SERVICE", 150, "w"),
            ("detail", "VERSION / BANNER / TLS / HEADERS", 470, "w"),
            ("latency", "RTT", 75, "center"),
            ("risk", "RISK", 105, "center"),
        ]:
            self.ports_tree.heading(col, text=txt, command=lambda c=col: self._sort_treeview(self.ports_tree, c))
            self.ports_tree.column(col, width=w, anchor=anc, stretch=(col == "detail"))

        self.ports_tree.tag_configure("CRITICAL", foreground="#f87171")
        self.ports_tree.tag_configure("HIGH", foreground="#fb923c")
        self.ports_tree.tag_configure("MEDIUM", foreground="#facc15")
        self.ports_tree.tag_configure("LOW", foreground="#60a5fa")
        self.ports_tree.tag_configure("SAFE", foreground="#4ade80")
        self.ports_tree.tag_configure("FILTERED", foreground="#94a3b8")
        self.ports_tree.bind("<<TreeviewSelect>>", self._on_port_select)
        self.ports_tree.bind("<Button-3>", self._show_port_context_menu)

        p_vsb = ttk.Scrollbar(ports_tab, orient="vertical", command=self.ports_tree.yview)
        self.ports_tree.configure(yscrollcommand=p_vsb.set)
        p_vsb.pack(side="right", fill="y")
        self.ports_tree.pack(side="left", fill="both", expand=True)
        self.tree = self.ports_tree

        # ===================================================================
        # TAB 2: ⚠️ Host Security & Communication Findings (with Severity Bar)
        # ===================================================================
        find_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(find_tab, text="2. ⚠️ Host Findings")

        find_bar = ttk.Frame(find_tab, style="Panel.TFrame", padding=(8, 6))
        find_bar.pack(fill="x")
        tk.Label(find_bar, text="Severity Filter:", bg=self.panel, fg=self.muted, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 6))
        for sev_id, sev_col in [
            ("ALL", self.fg),
            ("CRITICAL", "#f87171"),
            ("HIGH", "#fb923c"),
            ("MEDIUM", "#facc15"),
            ("LOW", "#60a5fa"),
        ]:
            tk.Button(
                find_bar,
                text=sev_id,
                command=lambda s=sev_id: self._filter_findings_tree(self.find_tree, s, is_global=False),
                bg=self.card,
                fg=sev_col,
                relief="flat",
                font=("Segoe UI", 8, "bold"),
                padx=8,
                pady=3,
                cursor="hand2",
            ).pack(side="left", padx=2)
        tk.Label(
            find_bar,
            text="Click any finding below to view its step-by-step Remediation Playbook in the inspector.",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 9),
        ).pack(side="right", padx=6)

        f_cols = ("sev", "port", "desc", "remediation")
        self.find_tree = ttk.Treeview(find_tab, columns=f_cols, show="headings")
        self.find_tree.heading("sev", text="SEVERITY", command=lambda: self._sort_treeview(self.find_tree, "sev"))
        self.find_tree.heading("port", text="PORT", command=lambda: self._sort_treeview(self.find_tree, "port"))
        self.find_tree.heading("desc", text="SECURITY / COMMUNICATION FINDING", command=lambda: self._sort_treeview(self.find_tree, "desc"))
        self.find_tree.heading("remediation", text="RECOMMENDED REMEDIATION", command=lambda: self._sort_treeview(self.find_tree, "remediation"))
        self.find_tree.column("sev", width=105, anchor="center", stretch=False)
        self.find_tree.column("port", width=95, anchor="center", stretch=False)
        self.find_tree.column("desc", width=440, anchor="w")
        self.find_tree.column("remediation", width=420, anchor="w")
        for tag, col in [("CRITICAL", "#f87171"), ("HIGH", "#fb923c"), ("MEDIUM", "#facc15"), ("LOW", "#60a5fa"), ("INFO", "#94a3b8")]:
            self.find_tree.tag_configure(tag, foreground=col)
        self.find_tree.bind("<<TreeviewSelect>>", self._on_finding_select)

        f_vsb = ttk.Scrollbar(find_tab, orient="vertical", command=self.find_tree.yview)
        self.find_tree.configure(yscrollcommand=f_vsb.set)
        f_vsb.pack(side="right", fill="y")
        self.find_tree.pack(side="left", fill="both", expand=True)

        # ===================================================================
        # TAB 3: 🚨 Global Findings Across All Audited Hosts
        # ===================================================================
        global_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(global_tab, text="3. 🚨 Global Findings")

        gfind_bar = ttk.Frame(global_tab, style="Panel.TFrame", padding=(8, 6))
        gfind_bar.pack(fill="x")
        tk.Label(gfind_bar, text="Global Severity:", bg=self.panel, fg=self.muted, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 6))
        for sev_id, sev_col in [
            ("ALL", self.fg),
            ("CRITICAL", "#f87171"),
            ("HIGH", "#fb923c"),
            ("MEDIUM", "#facc15"),
            ("LOW", "#60a5fa"),
        ]:
            tk.Button(
                gfind_bar,
                text=sev_id,
                command=lambda s=sev_id: self._filter_findings_tree(self.global_find_tree, s, is_global=True),
                bg=self.card,
                fg=sev_col,
                relief="flat",
                font=("Segoe UI", 8, "bold"),
                padx=8,
                pady=3,
                cursor="hand2",
            ).pack(side="left", padx=2)
        tk.Button(
            gfind_bar,
            text="📄 Export HTML Report",
            command=self._export_html_report,
            bg="#1d4ed8",
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 8, "bold"),
            padx=9,
            pady=3,
            cursor="hand2",
        ).pack(side="right", padx=4)

        gf_cols = ("sev", "host", "port", "service", "desc", "remediation")
        self.global_find_tree = ttk.Treeview(global_tab, columns=gf_cols, show="headings")
        self.global_find_tree.heading("sev", text="SEVERITY", command=lambda: self._sort_treeview(self.global_find_tree, "sev"))
        self.global_find_tree.heading("host", text="HOST IP", command=lambda: self._sort_treeview(self.global_find_tree, "host"))
        self.global_find_tree.heading("port", text="PORT", command=lambda: self._sort_treeview(self.global_find_tree, "port"))
        self.global_find_tree.heading("service", text="SERVICE", command=lambda: self._sort_treeview(self.global_find_tree, "service"))
        self.global_find_tree.heading("desc", text="SECURITY FINDING", command=lambda: self._sort_treeview(self.global_find_tree, "desc"))
        self.global_find_tree.heading("remediation", text="RECOMMENDED REMEDIATION", command=lambda: self._sort_treeview(self.global_find_tree, "remediation"))
        self.global_find_tree.column("sev", width=100, anchor="center", stretch=False)
        self.global_find_tree.column("host", width=130, anchor="w", stretch=False)
        self.global_find_tree.column("port", width=85, anchor="center", stretch=False)
        self.global_find_tree.column("service", width=115, anchor="w", stretch=False)
        self.global_find_tree.column("desc", width=360, anchor="w")
        self.global_find_tree.column("remediation", width=340, anchor="w")
        for tag, col in [("CRITICAL", "#f87171"), ("HIGH", "#fb923c"), ("MEDIUM", "#facc15"), ("LOW", "#60a5fa"), ("INFO", "#94a3b8")]:
            self.global_find_tree.tag_configure(tag, foreground=col)
        self.global_find_tree.bind("<<TreeviewSelect>>", self._on_global_finding_select)
        self.global_find_tree.bind("<Double-1>", self._jump_from_global_finding)

        gf_vsb = ttk.Scrollbar(global_tab, orient="vertical", command=self.global_find_tree.yview)
        self.global_find_tree.configure(yscrollcommand=gf_vsb.set)
        gf_vsb.pack(side="right", fill="y")
        self.global_find_tree.pack(side="left", fill="both", expand=True)
        self.global_tree = self.global_find_tree

        # ===================================================================
        # TAB 4: 📡 LAN Discovery, Watchdog & Device Inventory (2 Clean Rows)
        # ===================================================================
        hosts_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(hosts_tab, text="4. 📡 LAN Discovery")

        # Row 1: Active Discovery & Live Monitoring Controls
        host_row1 = ttk.Frame(hosts_tab, style="Panel.TFrame", padding=(8, 6, 8, 3))
        host_row1.pack(fill="x")
        tk.Label(host_row1, text="Discovery:", bg=self.panel, fg=self.muted, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 6))
        tk.Button(
            host_row1,
            text="🔍 Omni Subnet Sweep",
            command=self.start_subnet_sweep,
            bg="#0284c7",
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).pack(side="left", padx=(0, 4))
        tk.Button(
            host_row1,
            text="🔥 Deep Audit All LAN",
            command=self._run_deep_scan_all,
            bg="#dc2626",
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).pack(side="left", padx=4)
        tk.Button(
            host_row1,
            text="⚡ Scan All Discovered",
            command=self._scan_all_discovered,
            bg=self.card,
            fg=self.accent,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=4,
            cursor="hand2",
        ).pack(side="left", padx=4)
        self.watchdog_btn = tk.Button(
            host_row1,
            text="👁️ Live Watchdog: OFF",
            command=self._toggle_watchdog,
            bg=self.card,
            fg=self.yellow,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=4,
            cursor="hand2",
        )
        self.watchdog_btn.pack(side="left", padx=4)
        self.autosweep_active = False
        self.autosweep_btn = tk.Button(
            host_row1,
            text="⏱️ Auto-Sweep: OFF",
            command=self._toggle_autosweep,
            bg=self.card,
            fg=self.accent,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=4,
            cursor="hand2",
        )
        self.autosweep_btn.pack(side="left", padx=4)
        tk.Button(
            host_row1,
            text="🛣️ Trace Route",
            command=self._run_traceroute_dialog,
            bg=self.card,
            fg="#c084fc",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=4,
            cursor="hand2",
        ).pack(side="left", padx=4)
        tk.Button(
            host_row1,
            text="🔌 UPnP Port Map",
            command=self._show_upnp_port_map_dialog,
            bg=self.card,
            fg="#38bdf8",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=4,
            cursor="hand2",
        ).pack(side="left", padx=4)
        self.show_offline_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            host_row1,
            text="👻 Show Offline History",
            variable=self.show_offline_var,
            command=self._toggle_offline_history,
            bg=self.panel,
            fg=self.muted,
            selectcolor="#0d1526",
            activebackground=self.panel,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="right", padx=6)

        # Row 2: Search Filter, OUI Vendor Sync & Export Controls
        host_row2 = ttk.Frame(hosts_tab, style="Panel.TFrame", padding=(8, 3, 8, 6))
        host_row2.pack(fill="x")
        tk.Label(host_row2, text="🔎 Filter:", bg=self.panel, fg=self.muted, font=("Segoe UI", 9, "bold")).pack(side="left")
        hf_entry = tk.Entry(
            host_row2,
            textvariable=self.host_filter_var,
            bg="#0d1526",
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Segoe UI", 9),
            width=26,
        )
        hf_entry.pack(side="left", padx=(6, 10), ipady=3)
        self.host_filter_var.trace_add("write", lambda *_: self._refresh_host_tree())

        tk.Button(
            host_row2,
            text="🌐 Sync IEEE OUI DB",
            command=self._start_oui_sync,
            bg="#0f766e",
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=3,
            cursor="hand2",
        ).pack(side="left", padx=3)
        tk.Button(
            host_row2,
            text="💾 Export CSV/JSON",
            command=self._export_subnet_inventory,
            bg=self.card,
            fg=self.green,
            relief="flat",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=3,
            cursor="hand2",
        ).pack(side="left", padx=3)
        tk.Button(
            host_row2,
            text="📄 HTML Report",
            command=self._export_html_report,
            bg="#1d4ed8",
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=3,
            cursor="hand2",
        ).pack(side="left", padx=3)

        self.oui_db_lbl = tk.Label(
            host_row2,
            text=f"  OUI DB: {len(GLOBAL_OUI_DB):,} prefixes ({OUI_LAST_SYNC_TIME})",
            bg=self.panel,
            fg=self.green,
            font=("Segoe UI", 8, "bold"),
        )
        self.oui_db_lbl.pack(side="left", padx=(6, 0))

        self.subnet_stats_lbl = tk.Label(
            host_row2,
            text="Right-click row: Set Nickname / Trusted / Rogue",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 8),
        )
        self.subnet_stats_lbl.pack(side="right", padx=4)

        h_cols = ("status", "ip", "device_name", "device_type", "vendor", "mac", "open_ports", "method", "details")
        self.host_tree = ttk.Treeview(hosts_tab, columns=h_cols, show="headings")
        self.host_tree.heading("status", text="STATUS / TRUST", command=lambda: self._sort_treeview(self.host_tree, "status"))
        self.host_tree.heading("ip", text="IP ADDRESS", command=lambda: self._sort_treeview(self.host_tree, "ip"))
        self.host_tree.heading("device_name", text="DEVICE NAME / ALIAS", command=lambda: self._sort_treeview(self.host_tree, "device_name"))
        self.host_tree.heading("device_type", text="DEVICE TYPE", command=lambda: self._sort_treeview(self.host_tree, "device_type"))
        self.host_tree.heading("vendor", text="VENDOR / MAKE", command=lambda: self._sort_treeview(self.host_tree, "vendor"))
        self.host_tree.heading("mac", text="MAC ADDRESS", command=lambda: self._sort_treeview(self.host_tree, "mac"))
        self.host_tree.heading("open_ports", text="ACTIVE PORTS", command=lambda: self._sort_treeview(self.host_tree, "open_ports"))
        self.host_tree.heading("method", text="DISCOVERY LAYERS", command=lambda: self._sort_treeview(self.host_tree, "method"))
        self.host_tree.heading("details", text="MODEL / OS / SNMP / FAVICON / TIMESTAMPS", command=lambda: self._sort_treeview(self.host_tree, "details"))

        self.host_tree.column("status", width=130, anchor="center", stretch=False)
        self.host_tree.column("ip", width=122, anchor="w", stretch=False)
        self.host_tree.column("device_name", width=180, anchor="w", stretch=False)
        self.host_tree.column("device_type", width=155, anchor="w", stretch=False)
        self.host_tree.column("vendor", width=155, anchor="w", stretch=False)
        self.host_tree.column("mac", width=140, anchor="center", stretch=False)
        self.host_tree.column("open_ports", width=145, anchor="w", stretch=False)
        self.host_tree.column("method", width=130, anchor="w", stretch=False)
        self.host_tree.column("details", width=380, anchor="w")

        self.host_tree.tag_configure("NEW", foreground="#facc15")
        self.host_tree.tag_configure("ROGUE", foreground="#f87171")
        self.host_tree.tag_configure("TRUSTED", foreground="#4ade80")

        self.host_tree.bind("<Double-1>", self._select_discovered_host)
        self.host_tree.bind("<<TreeviewSelect>>", self._on_host_select)
        self.host_tree.bind("<Button-3>", self._show_host_context_menu)

        h_vsb = ttk.Scrollbar(hosts_tab, orient="vertical", command=self.host_tree.yview)
        h_hsb = ttk.Scrollbar(hosts_tab, orient="horizontal", command=self.host_tree.xview)
        self.host_tree.configure(yscrollcommand=h_vsb.set, xscrollcommand=h_hsb.set)
        h_vsb.pack(side="right", fill="y")
        h_hsb.pack(side="bottom", fill="x")
        self.host_tree.pack(side="left", fill="both", expand=True)

        # ===================================================================
        # TAB 5: 🗺️ Visual Network Topology Map (with Legend Bar)
        # ===================================================================
        topo_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(topo_tab, text="5. 🗺️ Topology Map")

        topo_bar = ttk.Frame(topo_tab, style="Panel.TFrame", padding=(8, 6))
        topo_bar.pack(fill="x")
        tk.Button(
            topo_bar,
            text="🔄 Refresh Topology",
            command=self._draw_topology,
            bg=self.card,
            fg=self.accent,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=4,
            cursor="hand2",
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            topo_bar,
            text="📡 Run Subnet Sweep",
            command=self.start_subnet_sweep,
            bg="#0284c7",
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=4,
            cursor="hand2",
        ).pack(side="left", padx=(0, 12))
        tk.Label(
            topo_bar,
            text="Legend:  🌐 Gateway   •   🖥️ Scanner Host   •   🟢 Audited / Trusted   •   🟡 Newly Spotted   •   🔴 High Risk / Untrusted",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 9),
        ).pack(side="left")

        self.topo_canvas = tk.Canvas(topo_tab, bg="#080d1a", highlightthickness=0)
        self.topo_canvas.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.topo_canvas.bind("<Configure>", lambda _e: self._draw_topology())

        # ===================================================================
        # TAB 6: 📊 Baseline Diff & Drift Tracker
        # ===================================================================
        diff_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(diff_tab, text="6. 📊 Baseline Diff")

        diff_bar = ttk.Frame(diff_tab, style="Panel.TFrame", padding=(8, 6))
        diff_bar.pack(fill="x")
        tk.Label(
            diff_bar,
            text="Compares current scan results against your pinned baseline JSON to highlight newly opened ports, closed ports, and banner changes.",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 9),
        ).pack(side="left")

        d_cols = ("change", "port", "baseline", "current")
        self.diff_tree = ttk.Treeview(diff_tab, columns=d_cols, show="headings")
        self.diff_tree.heading("change", text="CHANGE TYPE")
        self.diff_tree.heading("port", text="PORT / PROTO")
        self.diff_tree.heading("baseline", text="BASELINE STATE")
        self.diff_tree.heading("current", text="CURRENT SCAN STATE")
        self.diff_tree.column("change", width=155, anchor="center", stretch=False)
        self.diff_tree.column("port", width=115, anchor="center", stretch=False)
        self.diff_tree.column("baseline", width=360, anchor="w")
        self.diff_tree.column("current", width=360, anchor="w")
        self.diff_tree.tag_configure("NEW", foreground="#f87171")
        self.diff_tree.tag_configure("CLOSED", foreground="#4ade80")
        self.diff_tree.tag_configure("CHANGED", foreground="#facc15")
        self.diff_tree.pack(fill="both", expand=True)

        # Bottom Live Details & Remediation Inspector Drawer
        inspector_frame = ttk.Frame(right_pane, style="Panel.TFrame")
        right_pane.add(inspector_frame, minsize=185)

        insp_hdr = ttk.Frame(inspector_frame, style="Panel.TFrame")
        insp_hdr.pack(fill="x", padx=10, pady=(6, 2))
        tk.Label(
            insp_hdr,
            text="🔬 LIVE SERVICE, VULNERABILITY & REMEDIATION INSPECTOR",
            bg=self.panel,
            fg=self.accent,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        tk.Button(
            insp_hdr,
            text="Copy Details",
            command=self._copy_inspector,
            bg=self.card,
            fg=self.fg,
            relief="flat",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=2,
            cursor="hand2",
        ).pack(side="right")

        insp_body = ttk.Frame(inspector_frame, style="Panel.TFrame")
        insp_body.pack(fill="both", expand=True, padx=10, pady=(2, 8))

        self.inspector_text = tk.Text(
            insp_body,
            height=9,
            bg="#0d1526",
            fg=self.fg,
            font=("Consolas", self.font_size),
            wrap="word",
            padx=12,
            pady=10,
            relief="flat",
            state="disabled",
        )
        i_vsb = ttk.Scrollbar(insp_body, orient="vertical", command=self.inspector_text.yview)
        self.inspector_text.configure(yscrollcommand=i_vsb.set)
        i_vsb.pack(side="right", fill="y")
        self.inspector_text.pack(side="left", fill="both", expand=True)

        self.inspector_text.tag_configure("key", foreground="#38bdf8", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("crit", foreground="#f87171", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("warn", foreground="#facc15", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("good", foreground="#4ade80", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("dim", foreground="#94a3b8")

        # Bottom Progress & Status Bar
        bottom = ttk.Frame(self.root)
        bottom.pack(fill="x", padx=18, pady=(4, 12))

        self.progress = ttk.Progressbar(bottom, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(0, 4))

        self.status_var = tk.StringVar(value="Ready. Enter target IP(s)/hostname(s), choose a scan profile or custom Nmap flags, or run Omni Subnet Sweep.")
        ttk.Label(bottom, textvariable=self.status_var, style="Sub.TLabel").pack(side="left")

    def _on_tab_changed(self, _event=None):
        tab_idx = self.notebook.index(self.notebook.select())
        if tab_idx == 4:
            self.root.after(20, self._draw_topology)

    def _apply_nmap_preset(self, flag_preset: str):
        self.nmap_flags_var.set(flag_preset)
        for _, label in self.MODES:
            if label.startswith("10 -"):
                self.mode_var.set(label)
                break
        self.nmap_flags_entry.focus_set()
        self.status_var.set(f"Loaded Custom Nmap Profile: {flag_preset}")

    def _run_custom_nmap_profile(self):
        for _, label in self.MODES:
            if label.startswith("10 -"):
                self.mode_var.set(label)
                break
        self.start_scan()

    def _load_custom_cve_json(self):
        path = filedialog.askopenfilename(
            title="Load Offline CVE Signature JSON",
            filetypes=[("JSON Signature Files", "*.json"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                entries = json.load(f)
            if not isinstance(entries, list):
                raise ValueError("JSON root must be a list of signature objects.")
            loaded = []
            for entry in entries:
                pat = entry.get("pattern", "")
                sev = str(entry.get("severity", "MEDIUM")).upper()
                desc = entry.get("description", "")
                rem = entry.get("remediation", "")
                if pat and desc:
                    re.compile(pat)
                    loaded.append((pat, sev if sev in SEVERITY_WEIGHTS else "MEDIUM", desc, rem))
            CUSTOM_CVE_RULES.clear()
            CUSTOM_CVE_RULES.extend(loaded)
            self.custom_rules_lbl.config(
                text=f"Signatures: {len(CVE_RULES)} built-in + {len(CUSTOM_CVE_RULES)} custom",
                fg=self.green,
            )
            self.status_var.set(f"Loaded {len(loaded)} custom vulnerability signature(s) from {os.path.basename(path)}.")
        except Exception as exc:
            messagebox.showerror("Invalid CVE JSON", f"Could not load signature ruleset: {exc}")

    def _filter_ports_category(self, category: str):
        self.port_cat_var.set(category)
        host_ip = self.active_host_var.get().strip()
        sdata = self.sessions.get(host_ip, {})
        ports = sdata.get("ports", [])
        if not ports:
            return
        web_set = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443}
        admin_set = {22, 23, 135, 139, 389, 445, 636, 3389, 5900, 5985, 5986}
        data_set = {1433, 1521, 2375, 2376, 3306, 5432, 6379, 9200, 11211, 27017}
        iot_set = {502, 554, 1883, 1900, 3702, 5060, 5353, 5555, 8008, 8009, 8883, 37777, 62078}

        for r in self.ports_tree.get_children():
            self.ports_tree.delete(r)

        shown = 0
        for item in ports:
            p = int(item.get("port", 0))
            if category == "WEB" and p not in web_set:
                continue
            if category == "ADMIN" and p not in admin_set:
                continue
            if category == "DATA" and p not in data_set:
                continue
            if category == "IOT" and p not in iot_set:
                continue
            state = item.get("state", "open")
            risk = item.get("risk", "SAFE")
            tag = "FILTERED" if "filtered" in state else risk
            self.ports_tree.insert(
                "",
                "end",
                values=(
                    p,
                    item.get("proto", "tcp"),
                    state,
                    item.get("service", "-"),
                    item.get("detail", "-"),
                    item.get("latency", "-"),
                    risk,
                ),
                tags=(tag,),
            )
            shown += 1
        self.ports_summary_lbl.config(text=f"Showing {shown}/{len(ports)} ports [{category}]")

    def _current_session_host(self) -> str:
        """Resolve the currently active audited host IP without assuming a specific StringVar name."""
        for attr in ("active_host_var", "host_var", "selected_host_var"):
            v = getattr(self, attr, None)
            if v is not None:
                val = v.get().strip()
                if val in self.sessions:
                    return val
        combo = getattr(self, "host_combo", None)
        if combo is not None:
            val = combo.get().strip()
            if val in self.sessions:
                return val
        t_val = self.target_var.get().strip().split(",")[0].strip()
        if t_val in self.sessions:
            return t_val
        return next(iter(self.sessions), "")

    def _jump_from_global_finding(self, _event=None):
        sel = self.global_find_tree.selection()
        if not sel:
            return
        vals = self.global_find_tree.item(sel[0], "values")
        if not vals or len(vals) < 6:
            return
        sev_u, host_ip, port_val, svc, desc, rem = vals[:6]
        if host_ip in self.sessions:
            for attr in ("active_host_var", "host_var", "selected_host_var"):
                v = getattr(self, attr, None)
                if v is not None:
                    v.set(host_ip)
            combo = getattr(self, "host_combo", None)
            if combo is not None:
                combo.set(host_ip)
            for renderer in ("_display_host_session", "_render_host_session", "_on_host_combo_change"):
                fn = getattr(self, renderer, None)
                if callable(fn):
                    try:
                        fn(host_ip)
                    except TypeError:
                        fn()
                    break
            self.notebook.select(0)
            for iid in self.ports_tree.get_children():
                p_vals = self.ports_tree.item(iid, "values")
                if p_vals and str(p_vals[0]) == str(port_val):
                    self.ports_tree.selection_set(iid)
                    self.ports_tree.see(iid)
                    break
        self._set_inspector_lines([
            ("══════════════════════════════════════════════════════════════════════════════\n", "dim"),
            (f"🚨 [{sev_u}] {host_ip}:{port_val} ({svc})\n", "crit" if sev_u in ("CRITICAL", "HIGH") else "warn"),
            ("══════════════════════════════════════════════════════════════════════════════\n", "dim"),
            ("Finding    : ", "key"),
            (f"{desc}\n\n", None),
            ("Remediation: ", "key"),
            (f"{rem}\n", "good"),
        ])

    def _filter_ports_category(self, category: str):
        self.port_cat_var.set(category)
        host_ip = self._current_session_host()
        sdata = self.sessions.get(host_ip, {})
        ports = sdata.get("ports", [])
        if not ports:
            self.ports_summary_lbl.config(text=f"No scanned ports loaded yet [{category}]")
            return
        web_set = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443}
        admin_set = {22, 23, 135, 139, 389, 445, 636, 3389, 5900, 5985, 5986}
        data_set = {1433, 1521, 2375, 2376, 3306, 5432, 6379, 9200, 11211, 27017}
        iot_set = {502, 554, 1883, 1900, 3702, 5060, 5353, 5555, 8008, 8009, 8883, 37777, 62078}

        for r in self.ports_tree.get_children():
            self.ports_tree.delete(r)

        shown = 0
        for item in ports:
            p = int(item.get("port", 0))
            if category == "WEB" and p not in web_set:
                continue
            if category == "ADMIN" and p not in admin_set:
                continue
            if category == "DATA" and p not in data_set:
                continue
            if category == "IOT" and p not in iot_set:
                continue
            state = item.get("state", "open")
            risk = item.get("risk", "SAFE")
            tag = "FILTERED" if "filtered" in state else risk
            self.ports_tree.insert(
                "",
                "end",
                values=(
                    p,
                    item.get("proto", "tcp"),
                    state,
                    item.get("service", "-"),
                    item.get("detail", "-"),
                    item.get("latency", "-"),
                    risk,
                ),
                tags=(tag,),
            )
            shown += 1
        self.ports_summary_lbl.config(text=f"Host {host_ip}: showing {shown}/{len(ports)} ports [{category}]")

    def _filter_findings_tree(self, tree, sev_filter: str, is_global: bool = False):
        for r in tree.get_children():
            tree.delete(r)
        cur_host = self._current_session_host()
        hosts_to_iter = self.sessions.items() if is_global else [(cur_host, self.sessions.get(cur_host, {}))]
        for h_ip, sdata in hosts_to_iter:
            if not sdata:
                continue
            for item in sdata.get("ports", []):
                p = item.get("port", "-")
                svc = item.get("service", "-")
                for sev, desc in item.get("findings", []):
                    sev_u = sev.upper()
                    if sev_filter != "ALL" and sev_u != sev_filter:
                        continue
                    rem = lookup_remediation(desc)
                    vals = (sev_u, h_ip, p, svc, desc, rem) if is_global else (sev_u, p, desc, rem)
                    tree.insert("", "end", values=vals, tags=(sev_u,))

    def _sort_treeview(self, tv: ttk.Treeview, col: str, numeric: bool = False):
        key = (id(tv), col)
        reverse = not self.sort_state.get(key, False)
        self.sort_state[key] = reverse

        rows = [(tv.set(k, col), k) for k in tv.get_children("")]

        def sort_key(pair):
            val = pair[0]
            if numeric:
                m = re.match(r"(\d+)", val)
                return int(m.group(1)) if m else 0
            return val.lower()

        rows.sort(key=sort_key, reverse=reverse)
        for index, (_, k) in enumerate(rows):
            tv.move(k, "", index)

    def _show_port_context_menu(self, event):
        row_id = self.tree.identify_row(event.y)
        if not row_id:
            return
        self.tree.selection_set(row_id)
        vals = self.tree.item(row_id, "values")
        if not vals or not self.active_session_key:
            return

        port_num = int(vals[0].split("/")[0])
        rep = self.sessions[self.active_session_key]["report"]
        host = rep["target"]
        ip = rep["ip"]

        menu = tk.Menu(self.root, tearoff=0, bg=self.card, fg=self.fg, activebackground="#0284c7", activeforeground="#ffffff")
        menu.add_command(
            label=f"🌐 Open http://{host}:{port_num} in Browser",
            command=lambda: webbrowser.open(f"http://{host}:{port_num}"),
        )
        menu.add_command(
            label=f"🔒 Open https://{host}:{port_num} in Browser",
            command=lambda: webbrowser.open(f"https://{host}:{port_num}"),
        )
        menu.add_separator()
        menu.add_command(
            label=f"📋 Copy: curl -I -k http://{host}:{port_num}",
            command=lambda: self._copy_cmd(f"curl -I -k http://{host}:{port_num}"),
        )
        if port_num == 22:
            menu.add_command(
                label=f"📋 Copy: ssh user@{ip}",
                command=lambda: self._copy_cmd(f"ssh user@{ip}"),
            )
        menu.add_command(
            label=f"🔌 Test Live Connection & Send Probe ({ip}:{port_num})...",
            command=lambda: self._open_connection_tester(ip, port_num),
        )
        menu.add_separator()
        menu.add_command(
            label=f"📋 Copy: nmap -sV --script vuln -p {port_num} {ip}",
            command=lambda: self._copy_cmd(f"nmap -sV --script vuln -p {port_num} {ip}"),
        )
        menu.tk_popup(event.x_root, event.y_root)

    def _open_connection_tester(self, host_ip: str, port_num: int):
        """Interactive TCP/TLS socket & protocol probe tester for verifying live service communication."""
        win = tk.Toplevel(self.root)
        win.title(f"🔌 Live Service Communication Tester  •  {host_ip}:{port_num}")
        win.geometry("760x520")
        win.configure(bg=self.bg)

        top = tk.Frame(win, bg=self.panel, padx=12, pady=10)
        top.pack(fill="x", padx=12, pady=(12, 6))

        tk.Label(top, text="Target:", bg=self.panel, fg=self.muted, font=("Segoe UI", 9, "bold")).pack(side="left")
        ip_v = tk.StringVar(value=host_ip)
        tk.Entry(top, textvariable=ip_v, width=18, bg="#0d1526", fg=self.fg, insertbackground=self.fg, relief="flat").pack(side="left", padx=(4, 10), ipady=3)

        tk.Label(top, text="Port:", bg=self.panel, fg=self.muted, font=("Segoe UI", 9, "bold")).pack(side="left")
        port_v = tk.StringVar(value=str(port_num))
        tk.Entry(top, textvariable=port_v, width=7, bg="#0d1526", fg=self.fg, insertbackground=self.fg, relief="flat").pack(side="left", padx=(4, 10), ipady=3)

        tls_v = tk.BooleanVar(value=port_num in (443, 8443, 993, 995, 465, 636, 8883, 5986))
        tk.Checkbutton(
            top, text="Use TLS/SSL", variable=tls_v, bg=self.panel, fg=self.accent,
            selectcolor="#0d1526", activebackground=self.panel, font=("Segoe UI", 9, "bold")
        ).pack(side="left", padx=(0, 10))

        preset_v = tk.StringVar(value="Auto / Banner Grab")
        presets = {
            "Auto / Banner Grab": "",
            "HTTP GET /": f"GET / HTTP/1.1\\r\\nHost: {host_ip}\\r\\nUser-Agent: DeepPyMap/9.7\\r\\nConnection: close\\r\\n\\r\\n",
            "HTTP OPTIONS": f"OPTIONS / HTTP/1.1\\r\\nHost: {host_ip}\\r\\nConnection: close\\r\\n\\r\\n",
            "SMTP EHLO": "EHLO deeppymap.local\\r\\n",
            "RTSP OPTIONS": "OPTIONS * RTSP/1.0\\r\\nCSeq: 1\\r\\n\\r\\n",
            "Redis INFO": "INFO server\\r\\n",
            "Memcached VERSION": "version\\r\\n",
        }

        mid = tk.Frame(win, bg=self.panel, padx=12, pady=8)
        mid.pack(fill="x", padx=12, pady=4)
        tk.Label(mid, text="Payload:", bg=self.panel, fg=self.muted, font=("Segoe UI", 9, "bold")).pack(side="left")
        payload_v = tk.StringVar(value=presets["HTTP GET /"] if port_num in (80, 443, 8080, 8443) else "")
        p_entry = tk.Entry(mid, textvariable=payload_v, bg="#0d1526", fg=self.fg, insertbackground=self.fg, relief="flat", font=("Consolas", 9))
        p_entry.pack(side="left", fill="x", expand=True, padx=8, ipady=4)

        def on_preset(_e=None):
            payload_v.set(presets.get(preset_v.get(), ""))

        cb = ttk.Combobox(mid, textvariable=preset_v, values=list(presets.keys()), width=18, state="readonly")
        cb.pack(side="left", padx=(0, 6))
        cb.bind("<<ComboboxSelected>>", on_preset)

        out_box = tk.Text(win, bg="#0d1526", fg=self.fg, font=("Consolas", 10), wrap="word", padx=12, pady=10, relief="flat")
        out_box.pack(fill="both", expand=True, padx=12, pady=(4, 12))

        def run_probe():
            t_ip = ip_v.get().strip()
            try:
                t_port = int(port_v.get().strip())
            except ValueError:
                out_box.insert("end", "[ERROR] Invalid port number.\n")
                return
            use_tls = tls_v.get()
            raw_txt = payload_v.get().encode("utf-8").decode("unicode_escape").encode("latin1", "ignore")

            out_box.delete("1.0", "end")
            out_box.insert("end", f"[*] Connecting to {t_ip}:{t_port} ({'TLS/SSL' if use_tls else 'TCP'})...\n")

            def worker():
                t0 = time.monotonic()
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                        raw.settimeout(3.0)
                        raw.connect((t_ip, t_port))
                        conn_ms = int((time.monotonic() - t0) * 1000)
                        sock_obj = raw
                        tls_note = ""
                        if use_tls:
                            ctx = ssl.create_default_context()
                            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                            sock_obj = ctx.wrap_socket(raw, server_hostname=t_ip)
                            tls_note = f" | TLS: {sock_obj.version()} ({sock_obj.cipher()[0]})"
                        if raw_txt:
                            sock_obj.sendall(raw_txt)
                        sock_obj.settimeout(2.0)
                        data = b""
                        try:
                            data = sock_obj.recv(4096)
                        except socket.timeout:
                            pass
                        if use_tls:
                            sock_obj.close()
                        decoded = data.decode("utf-8", errors="replace") if data else "<No banner bytes returned — port accepted connection cleanly>"
                        hex_preview = data[:64].hex(" ") if data else "-"
                        msg = (
                            f"[+] Connected in {conn_ms}ms{tls_note}\n"
                            f"[+] Bytes received: {len(data)}\n"
                            f"[+] Hex head: {hex_preview}\n"
                            f"{'─' * 68}\n{decoded}\n"
                        )
                except Exception as exc:
                    msg = f"[!] Connection failed: {exc}\n"
                win.after(0, lambda: out_box.insert("end", msg))

            threading.Thread(target=worker, daemon=True).start()

        tk.Button(
            top, text="▶ Send & Test Connection", command=run_probe,
            bg="#0284c7", fg="#ffffff", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=4, cursor="hand2"
        ).pack(side="right")
        run_probe()

    def _copy_cmd(self, cmd: str):
        self.root.clipboard_clear()
        self.root.clipboard_append(cmd)
        self.status_var.set(f"Copied command: {cmd}")

    def _draw_topology(self):
        c = self.topo_canvas
        c.delete("all")
        self.root.update_idletasks()
        w = max(620, c.winfo_width())
        h = max(350, c.winfo_height())
        cx, cy = w // 2, h // 2

        nodes = {}
        for row in self.discovered_lan:
            status_badge, ip_f, dev_name, dev_type, vendor, mac, open_ports_str, method, details = row
            lbl = f"{dev_name} ({ip_f})" if dev_name and dev_name != "-" else ip_f
            sub = dev_type if dev_type and dev_type != "-" else (details if details != "-" else method)
            nodes[ip_f] = {
                "ip": ip_f,
                "label": lbl,
                "sub": sub,
                "ports": [],
                "risk": 0,
                "session_key": None,
            }

        for skey, sess in self.sessions.items():
            rep = sess["report"]
            ip = rep["ip"]
            r_score = rep.get("risk_score", 0)
            prev_lbl = nodes[ip]["label"] if ip in nodes else rep["target"]
            nodes[ip] = {
                "ip": ip,
                "label": prev_lbl if rep["target"] == ip else rep["target"],
                "sub": ip if prev_lbl != ip else rep["os_guess"],
                "ports": rep["ports"],
                "risk": r_score,
                "session_key": skey,
            }

        c.create_oval(cx - 48, cy - 48, cx + 48, cy + 48, fill="#0284c7", outline="#38bdf8", width=3)
        c.create_text(cx, cy - 9, text="LOCAL HOST", fill="#ffffff", font=("Segoe UI", 9, "bold"))
        c.create_text(cx, cy + 10, text=self.local_ip or "127.0.0.1", fill="#e0f2fe", font=("Consolas", 9))

        if not nodes:
            c.create_text(
                cx,
                cy + 88,
                text="Run Omni Subnet Sweep or any Target Scan to populate the live interactive network topology.",
                fill=self.muted,
                font=("Segoe UI", 10),
            )
            return

        node_list = list(nodes.values())
        count = len(node_list)
        rx = min(w * 0.37, 430)
        ry = min(h * 0.35, 255)

        for idx, nd in enumerate(node_list):
            angle = (2 * math.pi * idx / count) - (math.pi / 2)
            nx = cx + rx * math.cos(angle)
            ny = cy + ry * math.sin(angle)

            line_col = "#f87171" if nd["risk"] > 0 else ("#4ade80" if nd["ports"] else "#334155")
            c.create_line(cx, cy, nx, ny, fill=line_col, width=2, dash=(4, 3) if not nd["ports"] else None)

            fill_col = "#3b1822" if nd["risk"] > 0 else ("#1e3a5f" if nd["ports"] else self.card)
            out_col = "#f87171" if nd["risk"] > 0 else ("#4ade80" if nd["ports"] else "#64748b")

            tag_id = f"node_{idx}"
            c.create_rectangle(nx - 84, ny - 27, nx + 84, ny + 27, fill=fill_col, outline=out_col, width=2, tags=(tag_id,))
            c.create_text(nx, ny - 10, text=nd["label"][:21], fill="#ffffff", font=("Consolas", 9, "bold"), tags=(tag_id,))
            sub_txt = f"🟢 {len(nd['ports'])} • ⚡ Risk {nd['risk']}" if nd["ports"] else nd["sub"][:24]
            c.create_text(nx, ny + 10, text=sub_txt, fill="#cbd5e1", font=("Segoe UI", 8), tags=(tag_id,))

            if nd["ports"]:
                badges = ", ".join(f"{p['port']}/{p['service']}" for p in nd["ports"][:3])
                if len(nd["ports"]) > 3:
                    badges += f" +{len(nd['ports']) - 3}"
                c.create_text(nx, ny + 39, text=badges, fill="#38bdf8", font=("Consolas", 8))

            if nd["session_key"]:
                skey = nd["session_key"]
                c.tag_bind(tag_id, "<Button-1>", lambda _e, k=skey: self._jump_to_session(k))
            else:
                ip_target = nd["ip"]
                c.tag_bind(tag_id, "<Button-1>", lambda _e, t=ip_target: self._load_node_target(t))

    def _load_node_target(self, target_ip: str):
        self.target_var.set(target_ip)
        self.status_var.set(f"Topology node selected: {target_ip}. Click Start Scan to audit.")

    def _jump_to_session(self, key: str):
        if key in self.sessions:
            self.session_tree.selection_set(key)
            self.active_session_key = key
            self._render_session(key)
            self.notebook.select(0)

    def _set_inspector_lines(self, segments):
        self.inspector_text.config(state="normal")
        self.inspector_text.delete("1.0", "end")
        for text, tag in segments:
            if tag:
                self.inspector_text.insert("end", text, tag)
            else:
                self.inspector_text.insert("end", text)
        self.inspector_text.config(state="disabled")

    def _render_inspector_welcome(self):
        self._set_inspector_lines([
            ("Emoji Legend: ", "key"),
            ("🚨 CRITICAL  |  🔥 HIGH  |  ⚠️ MEDIUM  |  ℹ️ LOW  |  📝 INFO\n", "warn"),
            ("Categories  : ", "key"),
            ("💥 [CVE]  |  🔑 [EXPOSURE]  |  🔒 [TLS/CERT]  |  🌐 [WEB/API]  |  🧱 [FIREWALL]  |  🛡️ [SERVICE]\n", "dim"),
            ("Nmap Flags  : ", "key"),
            ("Use Mode 10 with flags like -sS, -sT, -sU, -sF, -sN, -sX, -sA, -Pn, -T0..-T5, -p 22,80,443, --script vuln\n\n", "good"),
            ("Click any row in ", "dim"),
            ("Open Ports", "key"),
            (", ", "dim"),
            ("Host Findings", "key"),
            (", or ", "dim"),
            ("All Findings (Global)", "key"),
            (" to inspect full banners and defensive remediation commands.", "dim"),
        ])

    def _copy_inspector(self):
        content = self.inspector_text.get("1.0", "end").strip()
        if content:
            self.root.clipboard_clear()
            self.root.clipboard_append(content)
            self.status_var.set("Copied inspector details to clipboard.")

    def _strip_finding_prefixes(self, text: str) -> str:
        return re.sub(r"^[^\w/]+\s*\[[A-Z/]+\]\s*", "", text).strip()

    def _render_port_in_inspector(self, item: dict, host_label: str = "", focus_finding: tuple[str, str] | None = None):
        segs = []
        if focus_finding:
            f_sev_raw, f_desc_raw = focus_finding
            clean_sev = f_sev_raw.split()[-1].upper()
            clean_desc = self._strip_finding_prefixes(f_desc_raw)
            custom_map = item.get("custom_remediations", {})
            rem_text = lookup_remediation(clean_desc, custom_map.get(clean_desc, ""))
            tag = "crit" if clean_sev in ("CRITICAL", "HIGH") else ("warn" if clean_sev == "MEDIUM" else "key")
            segs.extend([
                ("🎯 Selected Finding : ", "key"),
                (f"[{format_severity_badge(clean_sev)}] {format_finding_label(clean_desc)}\n", tag),
                ("🛠️ Remediation Step : ", "good"),
                (f"{rem_text}\n", None),
                ("-" * 70 + "\n", "dim"),
            ])

        if host_label:
            segs.extend([("🖥️ Target Host      : ", "key"), (f"{host_label}\n", "good")])
        st_lbl = item.get("state", "open").upper()
        segs.extend([
            ("🔌 Port / Protocol  : ", "key"),
            (f"{item['port']}/{item['proto'].upper()} (🟢 {st_lbl})\n", "good"),
            ("⚙️ Service          : ", "key"),
            (f"{item['service'] or 'unknown'}\n", None),
            ("📦 Product Version  : ", "key"),
            (f"{item['product'] or 'Not identified'}\n", None),
        ])
        if item.get("title"):
            segs.extend([("🌐 Web Page Title   : ", "key"), (f"{item['title']}\n", None)])
        if item.get("tls"):
            t = item["tls"]
            segs.extend([
                ("🔒 TLS Security     : ", "key"),
                (f"{t['tls_version']}  •  Cipher: {t['cipher']}\n", None),
                ("📜 Certificate CN   : ", "key"),
                (f"{t['cn'] or 'N/A'}  (Issuer: {t.get('issuer') or 'N/A'}  •  Expires: {t.get('not_after') or 'N/A'})\n", None),
            ])
        if item.get("findings"):
            segs.append(("\n🚨 All Security & CVE Findings on This Port:\n", "key"))
            custom_map = item.get("custom_remediations", {})
            for sev, desc in item["findings"]:
                tag = "crit" if sev in ("CRITICAL", "HIGH") else ("warn" if sev == "MEDIUM" else "key")
                segs.append((f"  [{format_severity_badge(sev)}] ", tag))
                segs.append((f"{format_finding_label(desc)}\n", None))
                segs.append(("     🛠️ Fix: ", "good"))
                segs.append((f"{lookup_remediation(desc, custom_map.get(desc, ''))}\n", "dim"))

        segs.append(("\n📄 Full Raw Banner / Headers:\n", "key"))
        segs.append(("-" * 70 + "\n", "dim"))
        segs.append((item.get("full_banner") or item.get("banner") or "(No banner data captured)", None))
        self._set_inspector_lines(segs)

    def _on_port_select(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        if not vals:
            return
        port_proto = vals[0]
        match = next(
            (r for r in self.live_items if f"{r['port']}/{r['proto'].upper()}" == port_proto),
            None,
        )
        if match:
            self._render_port_in_inspector(match, self.active_session_key or "")

    def _on_finding_select(self, _event=None):
        sel = self.find_tree.selection()
        if not sel:
            return
        vals = self.find_tree.item(sel[0], "values")
        if not vals:
            return
        f_sev, port_lbl, f_desc = vals[0], vals[1].upper(), vals[2]
        match = next(
            (r for r in self.live_items if f"{r['port']}/{r['proto'].upper()}" == port_lbl),
            None,
        )
        if match:
            self._render_port_in_inspector(match, self.active_session_key or "", focus_finding=(f_sev, f_desc))

    def _on_global_finding_select(self, _event=None):
        sel = self.global_tree.selection()
        if not sel:
            return
        vals = self.global_tree.item(sel[0], "values")
        if not vals:
            return
        f_sev, host_key, port_lbl, _, f_desc = vals[0], vals[1], vals[2].upper(), vals[3], vals[4]
        sess = self.sessions.get(host_key)
        if sess:
            match = next(
                (r for r in sess["full_items"] if f"{r['port']}/{r['proto'].upper()}" == port_lbl),
                None,
            )
            if match:
                self._render_port_in_inspector(match, host_key, focus_finding=(f_sev, f_desc))

    def _device_key(self, ip_addr: str, mac_addr: str) -> str:
        if mac_addr and mac_addr != "-" and "Randomized" not in lookup_vendor(mac_addr):
            return mac_addr.upper()
        return f"IP:{ip_addr}"

    def _set_device_alias(self, ip_addr: str, mac_addr: str, current_name: str):
        from tkinter import simpledialog

        new_alias = simpledialog.askstring(
            "Set Custom Device Nickname",
            f"Enter custom label for {ip_addr} ({mac_addr}):",
            initialvalue="" if current_name == "-" else current_name,
            parent=self.root,
        )
        if new_alias is None:
            return
        dkey = self._device_key(ip_addr, mac_addr)
        entry = self.inventory.setdefault("devices", {}).setdefault(dkey, {})
        if new_alias.strip():
            entry["alias"] = new_alias.strip()
        else:
            entry.pop("alias", None)
        save_device_inventory(self.inventory)
        self._reapply_inventory_labels()

    def _set_device_trust(self, ip_addr: str, mac_addr: str, trust_state: str):
        dkey = self._device_key(ip_addr, mac_addr)
        entry = self.inventory.setdefault("devices", {}).setdefault(dkey, {})
        entry["trust"] = trust_state
        save_device_inventory(self.inventory)
        self._reapply_inventory_labels()

    def _reapply_inventory_labels(self):
        updated = []
        for row in self.discovered_lan:
            status_badge, ip_f, dev_name, dev_type, vendor, mac, open_ports_str, method, details = row
            dkey = self._device_key(ip_f, mac)
            meta = self.inventory.get("devices", {}).get(dkey, {})
            alias = meta.get("alias")
            trust = meta.get("trust", "")
            is_new = "NEW" in status_badge
            if trust == "ROGUE":
                badge = "🚨 UNTRUSTED"
            elif trust == "TRUSTED":
                badge = "✅ TRUSTED"
            elif trust == "WATCH":
                badge = "⚠️ WATCH"
            else:
                badge = "🆕 NEW" if is_new else "🟢 ONLINE"
            updated.append((badge, ip_f, alias or dev_name, dev_type, vendor, mac, open_ports_str, method, details))
        self.discovered_lan = updated
        self._refresh_host_tree()
        self._draw_topology()

    def _refresh_host_tree(self):
        q = self.host_filter_var.get().strip().lower()
        for r in self.host_tree.get_children():
            self.host_tree.delete(r)
        shown = 0
        for row in self.discovered_lan:
            if q and not any(q in str(cell).lower() for cell in row):
                continue
            status_badge = row[0]
            tag = "ROGUE" if "UNTRUSTED" in status_badge else ("NEW" if "NEW" in status_badge or "WATCH" in status_badge else ("TRUSTED" if "TRUSTED" in status_badge else ""))
            self.host_tree.insert("", "end", values=row, tags=(tag,) if tag else ())
            shown += 1
        if self.discovered_lan:
            self.subnet_stats_lbl.config(
                text=f"Showing {shown}/{len(self.discovered_lan)} devices • Right-click any row to set Nickname/Trust or inspect."
            )

    def _export_subnet_inventory(self):
        if not self.discovered_lan:
            messagebox.showinfo("No Devices", "Run Omni Subnet Sweep first to populate Subnet Hosts.")
            return
        path_out = filedialog.asksaveasfilename(
            title="Export Discovered LAN Devices",
            defaultextension=".csv",
            filetypes=[("CSV Spreadsheet", "*.csv"), ("JSON Data", "*.json")],
        )
        if not path_out:
            return
        headers = ["status", "ip", "device_name", "device_type", "vendor", "mac", "open_ports", "discovery_layers", "details"]
        try:
            if path_out.lower().endswith(".json"):
                records = [dict(zip(headers, row)) for row in self.discovered_lan]
                with open(path_out, "w", encoding="utf-8") as f:
                    json.dump(records, f, indent=2)
            else:
                import csv
                with open(path_out, "w", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    w.writerow(headers)
                    w.writerows(self.discovered_lan)
            self.status_var.set(f"Exported {len(self.discovered_lan)} LAN device(s) to {path_out}")
        except Exception as exc:
            messagebox.showerror("Export Error", str(exc))

    def _show_host_context_menu(self, event):
        row_id = self.host_tree.identify_row(event.y)
        if not row_id:
            return
        self.host_tree.selection_set(row_id)
        vals = self.host_tree.item(row_id, "values")
        if not vals or len(vals) < 9:
            return
        ip_addr = vals[1]
        cur_name = vals[2]
        mac_addr = vals[5]

        menu = tk.Menu(self.root, tearoff=0, bg=self.card, fg=self.fg, activebackground="#0284c7", activeforeground="#ffffff")
        menu.add_command(
            label=f"🎯 Load {ip_addr} into Target Scanner",
            command=self._select_discovered_host,
        )
        menu.add_command(
            label=f"⚡ Deep Audit {ip_addr} (Top 1000 + Vuln Scripts)",
            command=lambda: (self.target_var.set(ip_addr), self.notebook.select(0), self.start_scan()),
        )
        menu.add_separator()
        menu.add_command(
            label="✏️ Set Custom Device Nickname...",
            command=lambda: self._set_device_alias(ip_addr, mac_addr, cur_name),
        )
        menu.add_command(
            label="✅ Mark Device as Trusted",
            command=lambda: self._set_device_trust(ip_addr, mac_addr, "TRUSTED"),
        )
        menu.add_command(
            label="⚠️ Mark Device as IoT / Watch",
            command=lambda: self._set_device_trust(ip_addr, mac_addr, "WATCH"),
        )
        menu.add_command(
            label="🚨 Flag Device as Untrusted / Rogue",
            command=lambda: self._set_device_trust(ip_addr, mac_addr, "ROGUE"),
        )
        menu.add_separator()
        menu.add_command(
            label=f"🌐 Open http://{ip_addr} in Browser",
            command=lambda: webbrowser.open(f"http://{ip_addr}"),
        )
        menu.add_command(
            label=f"🔒 Open https://{ip_addr} in Browser",
            command=lambda: webbrowser.open(f"https://{ip_addr}"),
        )
        menu.add_separator()
        menu.add_command(
            label=f"📋 Copy IP: {ip_addr}",
            command=lambda: self._copy_cmd(ip_addr),
        )
        if mac_addr and mac_addr != "-":
            menu.add_command(
                label=f"📋 Copy MAC: {mac_addr}",
                command=lambda: self._copy_cmd(mac_addr),
            )
        menu.add_command(
            label=f"📋 Copy: nmap -sV -O -Pn {ip_addr}",
            command=lambda: self._copy_cmd(f"nmap -sV -O -Pn {ip_addr}"),
        )
        menu.tk_popup(event.x_root, event.y_root)

    def _on_host_select(self, _event=None):
        sel = self.host_tree.selection()
        if not sel:
            return
        vals = self.host_tree.item(sel[0], "values")
        if vals and len(vals) >= 9:
            status_b, ip_addr, dev_name, dev_type, vendor, mac, open_ports_str, layers, details = vals[:9]
            st_tag = "crit" if "UNTRUSTED" in status_b else ("warn" if "NEW" in status_b or "WATCH" in status_b else "good")
            self._set_inspector_lines([
                ("══════════════════════════════════════════════════════════════════════════════\n", "dim"),
                ("📡 LAN DEVICE DOSSIER  •  ", "key"),
                (f"{ip_addr}  ({dev_type})  ", "good"),
                (f"[{status_b}]\n", st_tag),
                ("══════════════════════════════════════════════════════════════════════════════\n", "dim"),
                ("📛 Device Name / Alias: ", "key"),
                (f"{dev_name}\n", None),
                ("🏭 Hardware Vendor    : ", "key"),
                (f"{vendor}\n", None),
                ("🏷️ MAC Address        : ", "key"),
                (f"{mac}\n", None),
                ("🟢 Detected Open Ports: ", "key"),
                (f"{open_ports_str}\n", "warn" if open_ports_str != "-" else "dim"),
                ("🔎 Discovery Layers   : ", "key"),
                (f"{layers}\n", None),
                ("📋 Full Telemetry     : ", "key"),
                (f"{details}\n\n", None),
                ("💡 Right-click row to set a permanent nickname, mark Trusted/Rogue, or run a deep Nmap/CVE audit.", "dim"),
            ])

    def _fill_gateway(self):
        if self.gw:
            self.target_var.set(self.gw)
        elif self.auto_cidr:
            self.target_var.set(self.auto_cidr)
        else:
            self.target_var.set("127.0.0.1")

    def _on_mode_change(self, _event=None):
        code = self._selected_mode_code()
        if code == "9":
            self.ports_entry.focus_set()
        elif code == "10":
            if not self.nmap_flags_var.get().strip():
                self.nmap_flags_var.set("-sS -sV -T4 -p 21,22,80,443,445,3389,8080")
            self.nmap_flags_entry.focus_set()

    def _selected_mode_code(self) -> str:
        val = self.mode_var.get()
        for code, label in self.MODES:
            if label == val:
                return code.lower()
        return "2"

    def _select_discovered_host(self, _event=None):
        sel = self.host_tree.selection()
        if not sel:
            return
        vals = self.host_tree.item(sel[0], "values")
        if vals and len(vals) >= 2:
            self.target_var.set(vals[1])
            self.notebook.select(0)
            self.status_var.set(f"Selected target {vals[1]}. Choose a scan profile and click Start Scan.")

    def _scan_all_discovered(self):
        if self.scanning:
            return
        ips = [self.host_tree.item(row, "values")[1] for row in self.host_tree.get_children()]
        if not ips:
            messagebox.showinfo("No Hosts", "Run Omni Subnet Sweep first to discover LAN hosts.")
            return
        self.target_var.set(", ".join(ips))
        self.start_scan()

    def _on_session_select(self, _event=None):
        if self.scanning:
            return
        sel = self.session_tree.selection()
        if not sel:
            return
        key = sel[0]
        if key in self.sessions:
            self.active_session_key = key
            self._render_session(key)

    def _render_session(self, key: str):
        sess = self.sessions[key]
        rep = sess["report"]
        self.live_items = list(sess["full_items"])
        self.os_lbl.config(text=f"🖥️ OS: {rep['os_guess']} [{sess['os_conf']}]")
        self.risk_lbl.config(text=f"⚡ Risk: {rep.get('risk_score', 0)}")
        self.open_lbl.config(text=f"🟢 Open: {len(rep['ports'])}")
        self.time_lbl.config(text=f"⏱️ {rep['duration_seconds']:.2f}s")
        self._apply_filter()
        if self.live_items:
            self._render_port_in_inspector(self.live_items[0], key)
        has_ports = bool(rep["ports"])
        self.export_json_btn.config(state="normal" if has_ports else "disabled")
        self.export_html_btn.config(state="normal" if has_ports else "disabled")
        self.diff_btn.config(state="normal" if self.sessions else "disabled")
        self.export_all_btn.config(state="normal" if self.sessions else "disabled")

    def _refresh_global_findings(self, q: str = ""):
        for r in self.global_tree.get_children():
            self.global_tree.delete(r)

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        rows = []
        for host_key, sess in self.sessions.items():
            for item in sess["full_items"]:
                plbl = f"{item['port']}/{item['proto'].upper()}"
                svc = item["service"] or "unknown"
                for sev, desc in item.get("findings", []):
                    sev_disp = format_severity_badge(sev)
                    desc_disp = format_finding_label(desc)
                    blob = f"{sev_disp} {host_key} {plbl} {svc} {desc_disp}".lower()
                    if not q or q in blob:
                        rows.append((sev_order.get(sev, 9), sev, sev_disp, host_key, plbl, svc, desc_disp))

        rows.sort(key=lambda x: (x[0], x[3], x[4]))
        for _, raw_sev, sev_disp, host_key, plbl, svc, desc_disp in rows:
            self.global_tree.insert("", "end", values=(sev_disp, host_key, plbl, svc, desc_disp), tags=(raw_sev,))
        self.global_find_lbl.config(text=f"🚨 All Findings: {len(rows)}")

    def _apply_filter(self):
        q = self.filter_var.get().strip().lower()
        for r in self.tree.get_children():
            self.tree.delete(r)
        for r in self.find_tree.get_children():
            self.find_tree.delete(r)

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        all_f = []

        for idx, item in enumerate(self.live_items):
            blob = (
                f"{item['port']} {item['proto']} {item.get('state','open')} {item['service']} "
                f"{item['product']} {item['title']} {item['banner']}"
            ).lower()
            if not q or q in blob:
                self._insert_port_row(item, idx)
            for sev, desc in item.get("findings", []):
                sev_disp = format_severity_badge(sev)
                desc_disp = format_finding_label(desc)
                f_blob = f"{sev_disp} {item['port']}/{item['proto']} {desc_disp}".lower()
                if not q or q in f_blob:
                    all_f.append((sev_order.get(sev, 9), sev, sev_disp, f"{item['port']}/{item['proto'].upper()}", desc_disp))

        all_f.sort(key=lambda x: (x[0], x[3]))
        for _, raw_sev, sev_disp, plbl, desc_disp in all_f:
            self.find_tree.insert("", "end", values=(sev_disp, plbl, desc_disp), tags=(raw_sev,))
        self.find_lbl.config(text=f"⚠️ Host Findings: {len(all_f)}")
        self._refresh_global_findings(q)

        # Also filter Baseline Diff rows if populated
        if self.diff_rows_cache:
            for r in self.diff_tree.get_children():
                self.diff_tree.delete(r)
            for st_lbl, plbl, detail, tag in self.diff_rows_cache:
                if not q or q in f"{st_lbl} {plbl} {detail}".lower():
                    self.diff_tree.insert("", "end", values=(st_lbl, plbl, detail), tags=(tag,))

    def clear_results(self):
        if self.scanning:
            return
        for tv in (self.tree, self.find_tree, self.global_tree, self.diff_tree, self.session_tree, self.host_tree):
            for item in tv.get_children():
                tv.delete(item)
        self.sessions.clear()
        self.discovered_lan.clear()
        self.diff_rows_cache.clear()
        self.active_session_key = None
        self.live_items.clear()
        self.live_findings_count = 0
        self.progress["value"] = 0
        self.os_lbl.config(text="🖥️ OS: —")
        self.risk_lbl.config(text="⚡ Risk: 0")
        self.open_lbl.config(text="🟢 Open: 0")
        self.find_lbl.config(text="⚠️ Host Findings: 0")
        self.global_find_lbl.config(text="🚨 All Findings: 0")
        self.time_lbl.config(text="⏱️ 0.00s")
        self.export_json_btn.config(state="disabled")
        self.export_html_btn.config(state="disabled")
        self.export_all_btn.config(state="disabled")
        self.diff_btn.config(state="disabled")
        self._render_inspector_welcome()
        self._draw_topology()
        self.status_var.set("Cleared all sessions, subnet hosts, and findings.")

    def _set_running_state(self, running: bool):
        self.scanning = running
        self.start_btn.config(state="disabled" if running else "normal")
        self.sweep_btn.config(state="disabled" if running else "normal")
        self.stop_btn.config(state="normal" if running else "disabled")
        if running:
            self.export_json_btn.config(state="disabled")
            self.export_html_btn.config(state="disabled")
            self.export_all_btn.config(state="disabled")
            self.diff_btn.config(state="disabled")

    def stop_scan(self):
        if self.scanning:
            self.stop_event.set()
            self.stop_btn.config(state="disabled")
            self.status_var.set("Cancelling remaining tasks...")

    def _start_oui_sync(self):
        self.status_var.set("Syncing worldwide IEEE MA-L, MA-M & MA-S MAC vendor registries...")

        def worker():
            try:
                count, sync_time = sync_global_ieee_oui_database(
                    progress_cb=lambda msg: self.ui_queue.put(("progress", 50, msg))
                )
                self.ui_queue.put(("oui_synced", count, sync_time))
            except Exception as exc:
                self.ui_queue.put(("host_error", f"IEEE OUI sync failed: {exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def start_subnet_sweep(self):
        if self.scanning:
            return
        raw_t = self.target_var.get().strip()
        net = None
        if "/" in raw_t:
            try:
                net = ipaddress.ip_network(raw_t.split(",")[0].strip(), strict=False)
            except ValueError:
                net = None
        if net is None:
            if not self.auto_cidr:
                messagebox.showwarning("No Subnet", "Enter a CIDR subnet (e.g., 192.168.1.0/24 or 10.0.0.0/24) in Target.")
                return
            net = ipaddress.ip_network(self.auto_cidr, strict=False)

        if net.num_addresses > 4096:
            if not messagebox.askyesno("Large Subnet", f"{net} contains {net.num_addresses:,} addresses. Continue?"):
                return

        self.stop_event.clear()
        self._set_running_state(True)
        for r in self.host_tree.get_children():
            self.host_tree.delete(r)
        self.discovered_lan.clear()
        self.notebook.select(3)
        self.status_var.set(f"Running Global Omni Sweep on {net}...")
        threading.Thread(target=self._worker_subnet, args=(net,), daemon=True).start()

    def _run_deep_scan_all(self):
        """One-click full network & security audit: Omni LAN Sweep + Multicast/UPnP + Deep Audit on every live host."""
        if getattr(self, "scanning", False):
            self.status_var.set("A scan is already running — wait for completion or stop it first.")
            return

        deep_label = "🔥 Deep Scan All (Full Omni Audit)"
        for attr in ("mode_combo", "profile_combo", "scan_combo"):
            cb = getattr(self, attr, None)
            if cb is not None:
                vals = list(cb.cget("values") or [])
                if deep_label not in vals:
                    cb.configure(values=[deep_label] + vals)
                cb.set(deep_label)
                break
        for attr in ("profile_var", "mode_var", "scan_mode_var"):
            v = getattr(self, attr, None)
            if v is not None:
                v.set(deep_label)
                break

        self.status_var.set("🔥 Deep Scan All started: running Omni LAN + Multicast + UPnP discovery, then auditing all hosts...")
        self.notebook.select(3)

        def orchestrate():
            try:
                mcast_hosts = probe_multicast_discovery(timeout=1.1)
                upnp_info = query_upnp_igd_port_mappings(timeout=1.2)

                self.root.after(0, self.start_subnet_sweep)
                for _ in range(90):
                    time.sleep(0.25)
                    if not getattr(self, "scanning", False) and self.discovered_lan:
                        break

                ordered_ips: list[str] = []
                for row in list(self.discovered_lan):
                    if len(row) > 1 and row[1] and row[1] not in ordered_ips:
                        ordered_ips.append(str(row[1]))
                for mip in mcast_hosts:
                    if mip not in ordered_ips:
                        ordered_ips.append(mip)
                if getattr(self, "gw", "") and self.gw not in ordered_ips:
                    ordered_ips.append(self.gw)
                raw_t = self.target_var.get().strip()
                if raw_t and "/" not in raw_t and "-" not in raw_t:
                    for part in raw_t.split(","):
                        p_clean = part.strip()
                        if p_clean and p_clean not in ordered_ips:
                            ordered_ips.append(p_clean)

                if not ordered_ips:
                    self.root.after(0, lambda: self.status_var.set("Deep Scan All: no live targets resolved."))
                    return

                all_targets_csv = ", ".join(ordered_ips)
                upnp_count = len(upnp_info.get("mappings", []))

                def launch_full_audit():
                    self.target_var.set(all_targets_csv)
                    self.notebook.select(0)
                    self.status_var.set(
                        f"🔥 Deep Auditing {len(ordered_ips)} host(s) + {upnp_count} UPnP forward(s)..."
                    )
                    for start_fn in ("start_scan", "_start_scan", "run_scan"):
                        fn = getattr(self, start_fn, None)
                        if callable(fn):
                            fn()
                            break

                self.root.after(0, launch_full_audit)
            except Exception as exc:
                self.root.after(0, lambda: self.status_var.set(f"Deep Scan All error: {exc}"))

        threading.Thread(target=orchestrate, daemon=True).start()

    def _show_upnp_port_map_dialog(self):
        win = tk.Toplevel(self.root)
        win.title("🔌 UPnP IGD Router Port-Forwarding & WAN Exposure Audit")
        win.geometry("780x440")
        win.configure(bg=self.bg)

        box = tk.Text(win, bg="#0d1526", fg=self.fg, font=("Consolas", 10), wrap="word", padx=12, pady=10, relief="flat")
        box.pack(fill="both", expand=True, padx=12, pady=12)
        box.insert("end", "[*] Broadcasting SSDP M-SEARCH for UPnP Internet Gateway Device (IGD)...\n")

        def worker():
            res = query_upnp_igd_port_mappings(timeout=1.6)
            lines = [
                f"Gateway IGD URL : {res['gateway_url'] or 'Not Found'}",
                f"External WAN IP : {res['external_ip']}",
                "─" * 74,
            ]
            if res["error"]:
                lines.append(f"[INFO] {res['error']}")
            elif not res["mappings"]:
                lines.append("[GOOD] UPnP IGD responded, and 0 external port forwards are currently active.")
            else:
                lines.append(f"[WARN] {len(res['mappings'])} Active UPnP External Port Forward(s) Found:\n")
                for m in res["mappings"]:
                    lines.append(
                        f"  • WAN :{m['ext_port']}/{m['proto']}  ──▶  LAN {m['int_client']}:{m['int_port']}  "
                        f"[{m['desc'] or 'No Description'}] (Lease: {m['lease']}s)"
                    )
            win.after(0, lambda: (box.delete("1.0", "end"), box.insert("end", "\n".join(lines) + "\n")))

        threading.Thread(target=worker, daemon=True).start()

    def _toggle_offline_history(self):
        if not self.show_offline_var.get():
            self._refresh_host_tree()
            return
        # Load saved inventory devices not currently online
        inv_path = os.path.join(os.path.expanduser("~"), ".deeppymap", "device_inventory.json")
        if not os.path.exists(inv_path):
            self.status_var.set("No historical device_inventory.json saved yet.")
            return
        try:
            with open(inv_path, "r", encoding="utf-8") as f:
                inv = json.load(f)
            online_macs = {str(r[5]).upper() for r in self.discovered_lan if len(r) > 5 and r[5] != "-"}
            online_ips = {str(r[1]) for r in self.discovered_lan if len(r) > 1}
            added = 0
            for key, meta in inv.items():
                mac_u = str(meta.get("mac", key)).upper()
                last_ip = str(meta.get("last_ip", meta.get("ip", "-")))
                if mac_u in online_macs or last_ip in online_ips:
                    continue
                self.host_tree.insert(
                    "",
                    "end",
                    values=(
                        "👻 OFFLINE",
                        last_ip,
                        meta.get("nickname") or meta.get("hostname") or "Historical Device",
                        meta.get("device_type", "Saved Host"),
                        meta.get("vendor", "-"),
                        mac_u,
                        "-",
                        "History",
                        f"Last seen: {meta.get('last_seen', 'Unknown')}",
                    ),
                )
                added += 1
            self.status_var.set(f"Loaded {added} offline/historical device(s) from inventory.")
        except Exception as exc:
            self.status_var.set(f"History load error: {exc}")

    def _toggle_autosweep(self):
        self.autosweep_active = not self.autosweep_active
        if self.autosweep_active:
            self.autosweep_btn.config(text="⏱️ Auto-Sweep: 5m ON", fg="#ffffff", bg="#0369a1")
            self.status_var.set("Scheduled Auto-Sweep enabled: re-sweeping subnet every 5 minutes.")
            self._autosweep_tick()
        else:
            self.autosweep_btn.config(text="⏱️ Auto-Sweep: OFF", fg=self.accent, bg=self.card)
            self.status_var.set("Scheduled Auto-Sweep disabled.")

    def _autosweep_tick(self):
        if not self.autosweep_active:
            return
        if not self.scanning:
            self.start_subnet_sweep()
        self.root.after(300_000, self._autosweep_tick)

    def _run_traceroute_dialog(self):
        target = self.target_var.get().strip() or (self.gw or "8.8.8.8")
        win = tk.Toplevel(self.root)
        win.title(f"🛣️ Network Path Traceroute  •  {target}")
        win.geometry("740x430")
        win.configure(bg=self.bg)

        box = tk.Text(win, bg="#0d1526", fg=self.fg, font=("Consolas", 10), wrap="none", padx=12, pady=10, relief="flat")
        box.pack(fill="both", expand=True, padx=12, pady=12)
        box.insert("end", f"[*] Tracing route to {target} (up to 15 hops)...\n")

        def worker():
            res_txt = run_fast_traceroute(target)
            win.after(0, lambda: (box.delete("1.0", "end"), box.insert("end", res_txt + "\n")))

        threading.Thread(target=worker, daemon=True).start()

    def _export_html_report(self):
        if not self.sessions and not self.discovered_lan:
            messagebox.showinfo("Nothing to Export", "Run a Port Scan or Omni Subnet Sweep first.")
            return
        out_path = filedialog.asksaveasfilename(
            title="Save Executive HTML Security Report",
            defaultextension=".html",
            filetypes=[("HTML Audit Report", "*.html")],
        )
        if not out_path:
            return
        try:
            html_doc = build_executive_html_report(self.sessions, self.discovered_lan)
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(html_doc)
            self.status_var.set(f"Executive HTML report saved to {out_path}")
            if messagebox.askyesno("Open Report", "HTML Security Report saved! Open it in your browser now?"):
                webbrowser.open(f"file://{os.path.abspath(out_path)}")
        except Exception as exc:
            messagebox.showerror("Report Export Error", str(exc))

    def _toggle_watchdog(self):
        if self.watchdog_active:
            self.watchdog_active = False
            self.watchdog_stop.set()
            self.watchdog_btn.config(text="👁️ Live Watchdog: OFF", fg=self.yellow, bg=self.card)
            self.status_var.set("Live Passive Watchdog stopped.")
            return

        self.watchdog_active = True
        self.watchdog_stop.clear()
        self.watchdog_btn.config(text="👁️ Live Watchdog: ON", fg="#ffffff", bg="#b45309")
        self.status_var.set("Live Watchdog active: passively monitoring ARP, DHCP hostnames & mDNS broadcasts...")
        threading.Thread(target=self._worker_watchdog, daemon=True).start()

    def _worker_watchdog(self):
        """Passively listen for ARP, DHCP (Option 12 Hostname), and mDNS announcements to catch waking devices."""
        def handle_packet(ip_s: str, mac_s: str, hostname_hint: str, proto_tag: str):
            if not ip_s or ip_s == "0.0.0.0":
                return
            self.ui_queue.put(("watchdog_hit", ip_s, mac_s.upper() if mac_s else "-", hostname_hint, proto_tag))

        if HAS_SCAPY:
            try:
                from scapy.all import sniff, DHCP, BOOTP, IP, UDP, DNS, DNSQR, DNSRR  # type: ignore

                def _pkt_cb(pkt):
                    if self.watchdog_stop.is_set():
                        return
                    try:
                        if pkt.haslayer(ARP):
                            src_ip = pkt[ARP].psrc
                            src_mac = pkt[ARP].hwsrc
                            handle_packet(src_ip, src_mac, "", "ARP-Watch")
                        elif pkt.haslayer(DHCP) and pkt.haslayer(BOOTP):
                            chaddr = ":".join(f"{b:02X}" for b in pkt[BOOTP].chaddr[:6])
                            req_ip = pkt[IP].src if pkt.haslayer(IP) and pkt[IP].src != "0.0.0.0" else ""
                            hname = ""
                            for opt in pkt[DHCP].options:
                                if isinstance(opt, tuple):
                                    if opt[0] == "hostname":
                                        hname = opt[1].decode("utf-8", "ignore") if isinstance(opt[1], bytes) else str(opt[1])
                                    elif opt[0] == "requested_addr" and not req_ip:
                                        req_ip = str(opt[1])
                            if req_ip:
                                handle_packet(req_ip, chaddr, hname, "DHCP-Watch")
                    except Exception:
                        pass

                sniff(
                    filter="arp or (udp and (port 67 or port 68))",
                    prn=_pkt_cb,
                    store=False,
                    stop_filter=lambda _p: self.watchdog_stop.is_set(),
                )
                return
            except Exception:
                pass

        # Fallback non-root passive mDNS multicast listener
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("", 5353))
                mreq = struct.pack("4s4s", socket.inet_aton("224.0.0.251"), socket.inet_aton("0.0.0.0"))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                s.settimeout(1.0)
                while not self.watchdog_stop.is_set():
                    try:
                        data, addr = s.recvfrom(4096)
                        parsed = _parse_mdns_packet(data)
                        hname = parsed.get("hostname", "").removesuffix(".local")
                        handle_packet(addr[0], "-", hname, "mDNS-Watch")
                    except socket.timeout:
                        continue
        except Exception:
            pass

    def _worker_subnet(self, net):
        t0 = datetime.now()
        hosts = [str(ip) for ip in net.hosts()]
        probes = [
            (80, "HTTP"), (443, "HTTPS"), (22, "SSH"), (445, "SMB"), (139, "NetBIOS"),
            (135, "RPC"), (3389, "RDP"), (8080, "HTTP-Alt"), (8443, "HTTPS-Alt"),
            (53, "DNS"), (554, "RTSP"), (9100, "JetDirect"), (631, "IPP"),
            (1883, "MQTT"), (5000, "UPnP/Web"), (5357, "WSDAPI"),
            (8008, "Cast"), (8009, "Cast-TLS"), (62078, "iOS-Sync"),
        ]
        tcp_icmp_hits = {}
        checked = 0

        mcast_ex = ThreadPoolExecutor(max_workers=5)
        f_arp = mcast_ex.submit(arp_broadcast_sweep, str(net), 1.8)
        f_ssdp = mcast_ex.submit(ssdp_multicast_discover, 1.8)
        f_mdns = mcast_ex.submit(mdns_multicast_discover, 1.8)
        f_wsd = mcast_ex.submit(ws_discovery_cameras, 1.8)
        f_v6 = mcast_ex.submit(ipv6_multicast_ndp_discover, 1.2)

        def chk(ip_s):
            if self.stop_event.is_set():
                return None
            open_p = []
            open_labels = []
            for p, svc in probes:
                if self.stop_event.is_set():
                    return None
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.20)
                        if s.connect_ex((ip_s, p)) == 0:
                            open_p.append(p)
                            open_labels.append(f"{p}/{svc}")
                            if len(open_p) >= 5:
                                break
                except OSError:
                    pass
            if open_p:
                return ip_s, open_p, open_labels, "TCP"
            if icmp_ping(ip_s, 0.35):
                return ip_s, [], [], "ICMP"
            return None

        ex = ThreadPoolExecutor(max_workers=safe_workers(200, min_floor=32))
        try:
            futs = [ex.submit(chk, h) for h in hosts]
            for f in as_completed(futs):
                if self.stop_event.is_set():
                    for pending in futs:
                        pending.cancel()
                    break
                checked += 1
                r = f.result()
                if r:
                    tcp_icmp_hits[r[0]] = (r[1], r[2], r[3])
                if checked % 16 == 0 or checked == len(hosts):
                    pct = (checked / max(1, len(hosts))) * 76
                    self.ui_queue.put(("progress", pct, f"Omni Sweep {net}: {checked}/{len(hosts)} probed • Active: {len(tcp_icmp_hits)}"))
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

        arp_map = f_arp.result()
        ssdp_map = f_ssdp.result()
        mdns_map = f_mdns.result()
        wsd_map = f_wsd.result()
        v6_map = f_v6.result()
        mcast_ex.shutdown(wait=False)

        candidate_ips = set(tcp_icmp_hits) | set(ssdp_map) | set(mdns_map) | set(wsd_map)
        for ip_a in arp_map:
            try:
                addr_obj = ipaddress.ip_address(ip_a)
                if addr_obj.version == 4 and addr_obj in net:
                    candidate_ips.add(ip_a)
            except ValueError:
                pass

        sorted_ips = sorted(candidate_ips, key=lambda x: ipaddress.ip_address(x))
        self.ui_queue.put(("progress", 82, f"Deep-profiling {len(sorted_ips)} host(s) via SNMP, Favicon Hash, NBNS, TLS & IPv6 NDP..."))

        prev_ips = set(self.inventory.get("last_sweep_ips", []))
        inv_devices = self.inventory.get("devices", {})

        def profile_host(ip_f: str):
            t_host_start = time.monotonic()
            seen_at = datetime.now().strftime("%H:%M:%S")
            layers = []
            open_ports, open_labels, hit_lbl = tcp_icmp_hits.get(ip_f, ([], [], ""))
            if hit_lbl:
                layers.append(hit_lbl)
            if ip_f in arp_map:
                layers.append("ARP")

            nbns = query_netbios_name(ip_f, 0.40)
            if nbns:
                layers.append("NBNS")

            snmp_desc = query_snmp_sysdescr(ip_f, "public", 0.35)
            if snmp_desc:
                layers.append("SNMP")

            ssdp_info = ssdp_map.get(ip_f, {})
            if ssdp_info:
                layers.append("SSDP")

            mdns_info = mdns_map.get(ip_f, {})
            if mdns_info:
                layers.append("mDNS")

            wsd_txt = wsd_map.get(ip_f, "")
            if wsd_txt:
                layers.append("WSD")

            rdns = fast_rdns(ip_f, 0.25)
            if rdns != "-":
                layers.append("rDNS")

            banner = grab_quick_device_banner(ip_f, 0.45)
            fav_hash, fav_product = (None, "")
            if any(p in open_ports for p in (80, 443, 8080, 8443)):
                fav_hash, fav_product = probe_http_favicon_hash(ip_f, 0.40)
            if banner or fav_product:
                layers.append("Banner")

            mac = arp_map.get(ip_f) or nbns.get("mac") or "-"
            v6_addr = v6_map.get(mac.upper(), "") if mac != "-" else ""
            if v6_addr:
                layers.append("IPv6-NDP")

            vendor = lookup_vendor(mac)
            if vendor in ("-", "Unknown", "Unknown Vendor", "Randomized / Private MAC (iOS/Android/Win11)"):
                mfg = (
                    ssdp_info.get("manufacturer")
                    or mdns_info.get("txt", {}).get("usb_mfg")
                    or banner.get("auth_realm")
                    or fav_product
                )
                if mfg:
                    vendor = f"{mfg} (Private MAC)" if "Randomized" in vendor else mfg

            mdns_txt = mdns_info.get("txt", {})
            mdns_host = mdns_info.get("hostname", "")
            if mdns_host.endswith(".local"):
                mdns_host = mdns_host[:-6]

            dkey = self._device_key(ip_f, mac)
            saved_meta = inv_devices.get(dkey, {})
            custom_alias = saved_meta.get("alias", "")
            trust_tag = saved_meta.get("trust", "")

            auto_name = (
                ssdp_info.get("friendly_name")
                or mdns_txt.get("fn")
                or nbns.get("name")
                or mdns_host
                or (rdns if rdns != "-" else "")
                or banner.get("http_title")
                or banner.get("tls_cn")
                or fav_product
                or ("Local Gateway" if self.gw and ip_f == self.gw else "")
                or ("This Scanner Host" if self.local_ip and ip_f == self.local_ip else "")
                or "-"
            )
            display_name = custom_alias or auto_name

            is_new = bool(prev_ips) and (ip_f not in prev_ips) and (dkey not in inv_devices)
            if trust_tag == "ROGUE":
                status_badge = "🚨 UNTRUSTED"
            elif trust_tag == "TRUSTED":
                status_badge = "✅ TRUSTED"
            elif trust_tag == "WATCH":
                status_badge = "⚠️ WATCH"
            else:
                status_badge = "🆕 NEW" if is_new else "🟢 ONLINE"

            model_bits = []
            for m_val in (
                ssdp_info.get("model_name"),
                ssdp_info.get("model_number"),
                mdns_txt.get("md"),
                mdns_txt.get("model"),
                mdns_txt.get("ty"),
                mdns_txt.get("usb_mdl"),
                fav_product,
            ):
                if m_val and m_val not in model_bits:
                    model_bits.append(m_val)

            rtt_ms = int((time.monotonic() - t_host_start) * 1000)
            detail_bits = [f"Seen: {seen_at} ({rtt_ms}ms)"]
            if model_bits:
                detail_bits.append("Model: " + " ".join(model_bits))
            if snmp_desc:
                detail_bits.append(f"SNMP: {snmp_desc}")
            if v6_addr:
                detail_bits.append(f"IPv6: {v6_addr}")
            if fav_hash is not None:
                detail_bits.append(f"FaviconMMH3: {fav_hash}")
            if rdns != "-" and rdns != display_name:
                detail_bits.append(f"rDNS: {rdns}")
            if nbns.get("group"):
                detail_bits.append(f"Workgroup: {nbns['group']}")
            if banner.get("http_title") and banner["http_title"] != display_name:
                detail_bits.append(f"Title: {banner['http_title']}")
            if banner.get("auth_realm"):
                detail_bits.append(f"Realm: {banner['auth_realm']}")
            if banner.get("tls_cn") and banner["tls_cn"] != display_name:
                detail_bits.append(f"TLS-CN: {banner['tls_cn']}")
            if banner.get("http_server"):
                detail_bits.append(f"HTTP: {banner['http_server']}")
            if banner.get("ssh_banner"):
                detail_bits.append(banner["ssh_banner"])
            if ssdp_info.get("server") and not model_bits:
                detail_bits.append(f"UPnP: {ssdp_info['server']}")
            if wsd_txt:
                detail_bits.append(f"WSD: {wsd_txt}")
            if mdns_info.get("services"):
                svcs = sorted(mdns_info["services"])[:4]
                detail_bits.append("mDNS: " + ", ".join(svcs))

            details_str = " | ".join(detail_bits)
            open_ports_str = ", ".join(open_labels) if open_labels else "-"
            dev_type = classify_device_type(
                ip=ip_f,
                gw=self.gw,
                vendor=vendor,
                device_name=display_name,
                model_info=f"{details_str} {open_ports_str}",
                layers=layers,
                open_ports=open_ports,
            )
            return (
                status_badge,
                ip_f,
                display_name,
                dev_type,
                vendor,
                mac,
                open_ports_str,
                " + ".join(layers) or "ARP",
                details_str,
            )

        live = []
        if sorted_ips:
            with ThreadPoolExecutor(max_workers=min(32, len(sorted_ips))) as prof_ex:
                live = list(prof_ex.map(profile_host, sorted_ips))

        # Persist current sweep baseline to ~/.deeppymap/device_inventory.json
        self.inventory["last_sweep_ips"] = sorted_ips
        for row in live:
            dkey = self._device_key(row[1], row[5])
            dev_rec = self.inventory.setdefault("devices", {}).setdefault(dkey, {})
            dev_rec["last_ip"] = row[1]
            dev_rec["last_seen"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            dev_rec["vendor"] = row[4]
        save_device_inventory(self.inventory)

        el = (datetime.now() - t0).total_seconds()
        self.ui_queue.put(("subnet_done", live, arp_map, el))

    def start_scan(self):
        if self.scanning:
            return

        raw_targets = self.target_var.get().strip()
        if not raw_targets:
            messagebox.showwarning("Target Required", "Enter one or more target IPs/hostnames (comma-separated) or a CIDR block.")
            return
        if "/" in raw_targets and "," not in raw_targets:
            self.start_subnet_sweep()
            return

        targets = [t.strip() for t in raw_targets.split(",") if t.strip() and "/" not in t]
        if not targets:
            messagebox.showwarning("Invalid Target", "Provide valid hostnames or IP addresses.")
            return

        mode_ch = self._selected_mode_code()
        custom_ports = None
        custom_nmap_cfg = None

        if mode_ch == "9":
            custom_ports = parse_ports(self.ports_var.get())
            if not custom_ports:
                messagebox.showwarning("Custom Ports", "Enter valid ports or ranges (e.g., 22,80,443,8000-8100).")
                return
        elif mode_ch == "10":
            flag_txt = self.nmap_flags_var.get().strip()
            if not flag_txt:
                messagebox.showwarning(
                    "Custom Nmap Flags",
                    "Enter Nmap-style flags (e.g., -sS -sV -T4 -p 22,80,443,8080) or click a preset button.",
                )
                return
            custom_nmap_cfg = parse_custom_nmap_command(flag_txt)

        if mode_ch in ("s", "f", "k") and not IS_ROOT:
            messagebox.showinfo(
                "Root Privileges Note",
                "Raw TCP flag scans (-sS / -sF / -sN / -sX / -sA) require root privileges.\n"
                "Run with `sudo python3 deeppymap_gui.py` for raw packets, or DeepPyMap will fall back to TCP Connect.",
            )

        override_threads = None
        if self.threads_var.get().strip():
            try:
                override_threads = max(1, int(self.threads_var.get().strip()))
            except ValueError:
                messagebox.showerror("Invalid Threads", "Threads must be a positive integer.")
                return

        override_timeout = None
        if self.timeout_var.get().strip():
            try:
                override_timeout = max(0.05, float(self.timeout_var.get().strip()))
            except ValueError:
                messagebox.showerror("Invalid Timeout", "Timeout must be a positive number.")
                return

        enable_nvd = bool(self.nvd_var.get()) or (custom_nmap_cfg["enable_nvd"] if custom_nmap_cfg else False)
        nvd_key = self.nvd_key_var.get().strip()

        self.notebook.select(0)
        self.stop_event.clear()
        self._set_running_state(True)

        threading.Thread(
            target=self._worker_multi_scan,
            args=(targets, mode_ch, custom_ports, custom_nmap_cfg, override_threads, override_timeout, enable_nvd, nvd_key),
            daemon=True,
        ).start()

    def _run_udp_pool(self, tip, fam, timeout, found_items, prefix_lbl):
        ex = ThreadPoolExecutor(max_workers=len(UDP_PROBES))
        try:
            futs = [
                ex.submit(_probe_single_udp, tip, fam, p, pay, timeout, self.stop_event)
                for p, pay in UDP_PROBES.items()
            ]
            done = 0
            for f in as_completed(futs):
                if self.stop_event.is_set():
                    for pending in futs:
                        pending.cancel()
                    break
                done += 1
                item = f.result()
                if item:
                    found_items.append(item)
                    self.ui_queue.put(("port_found", item))
                self.ui_queue.put(("progress", (done / len(UDP_PROBES)) * 100, f"{prefix_lbl} UDP probe: {done}/{len(UDP_PROBES)}"))
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    def _worker_multi_scan(
        self,
        targets,
        mode_ch,
        custom_ports,
        custom_nmap_cfg,
        override_threads,
        override_timeout,
        enable_nvd,
        nvd_key,
    ):
        total_targets = len(targets)
        for idx, target in enumerate(targets, 1):
            if self.stop_event.is_set():
                break

            prefix_lbl = f"[{idx}/{total_targets}] {target}:" if total_targets > 1 else f"{target}:"
            self.ui_queue.put(("host_start", target, prefix_lbl))

            try:
                tip, fam = resolve_target(target)
            except Exception as exc:
                self.ui_queue.put(("host_error", f"Could not resolve '{target}': {exc}"))
                continue

            t0 = datetime.now()
            found_items = []
            scan_tech = "connect"

            if mode_ch == "6":
                scan_tech = "udp"
                self.ui_queue.put(("progress", 5, f"{prefix_lbl} Probing 10 UDP services on {tip}..."))
                self._run_udp_pool(tip, fam, override_timeout or 1.2, found_items, prefix_lbl)
                os_g, os_conf = "UDP Probe Only", "N/A"
            else:
                deep, jitter, include_udp = True, 0.0, False
                if mode_ch == "a":
                    ports, threads, to, include_udp = list(range(1, 65536)), 450, 0.5, True
                elif mode_ch == "1":
                    ports, threads, to, deep = QUICK_PORTS, 50, 0.5, False
                elif mode_ch == "2":
                    ports, threads, to = list(range(1, 1025)), 200, 0.5
                elif mode_ch == "3":
                    ports, threads, to = list(range(1, 65536)), 400, 0.5
                elif mode_ch == "4":
                    ports, threads, to = WEB_PORTS, 35, 0.8
                elif mode_ch == "5":
                    ports, threads, to = DB_PORTS, 40, 0.8
                elif mode_ch == "i":
                    ports, threads, to = IOT_PORTS, 45, 0.75
                elif mode_ch == "c":
                    ports, threads, to = CLOUD_PORTS, 45, 0.75
                elif mode_ch == "s":
                    ports, threads, to = list(range(1, 1025)), 220, 0.55
                    scan_tech = "syn" if IS_ROOT else "connect"
                elif mode_ch == "f":
                    ports, threads, to, deep = QUICK_PORTS, 40, 0.85, False
                    scan_tech = "fin" if IS_ROOT else "connect"
                elif mode_ch == "k":
                    ports, threads, to, deep = QUICK_PORTS, 60, 0.65, False
                    scan_tech = "ack" if IS_ROOT else "connect"
                elif mode_ch == "7":
                    ports = list(QUICK_PORTS)
                    random.shuffle(ports)
                    threads, to, jitter = 5, 1.5, 0.4
                elif mode_ch == "9":
                    ports, threads, to = custom_ports, 200, 0.6
                elif mode_ch == "10" and custom_nmap_cfg:
                    ports = list(custom_nmap_cfg["ports"])
                    if custom_nmap_cfg["shuffle"]:
                        random.shuffle(ports)
                    threads = custom_nmap_cfg["threads"]
                    to = custom_nmap_cfg["timeout"]
                    jitter = custom_nmap_cfg["jitter"]
                    deep = custom_nmap_cfg["deep"]
                    include_udp = custom_nmap_cfg["include_udp"]
                    req_tech = custom_nmap_cfg["scan_tech"]
                    scan_tech = req_tech if (req_tech == "connect" or IS_ROOT) else "connect"
                else:
                    ports, threads, to = QUICK_PORTS, 50, 0.5

                if override_threads:
                    threads = override_threads
                if override_timeout:
                    to = override_timeout

                tot = len(ports)
                done = 0
                self.ui_queue.put(
                    ("progress", 0, f"{prefix_lbl} [{scan_tech.upper()}] Scanning {tot} TCP ports ({tip})...")
                )

                ex = ThreadPoolExecutor(max_workers=safe_workers(threads))
                try:
                    futs = [
                        ex.submit(
                            scan_port,
                            tip,
                            fam,
                            target,
                            p,
                            to,
                            jitter,
                            deep,
                            self.stop_event,
                            enable_nvd,
                            nvd_key,
                            scan_tech,
                        )
                        for p in ports
                    ]
                    for f in as_completed(futs):
                        if self.stop_event.is_set():
                            for pending in futs:
                                pending.cancel()
                            break
                        done += 1
                        item = f.result()
                        if item:
                            found_items.append(item)
                            self.ui_queue.put(("port_found", item))
                        if done % 50 == 0 or done == tot:
                            el_now = max(0.01, (datetime.now() - t0).total_seconds())
                            rate = int(done / el_now)
                            pct = (done / tot) * 100
                            self.ui_queue.put(
                                (
                                    "progress",
                                    pct,
                                    f"{prefix_lbl} [{scan_tech.upper()}] {done}/{tot} ({pct:.1f}%) • {rate} p/s • Found: {len(found_items)}",
                                )
                            )
                finally:
                    ex.shutdown(wait=False, cancel_futures=True)

                if include_udp and not self.stop_event.is_set():
                    self.ui_queue.put(("progress", 99, f"{prefix_lbl} Running UDP probes on {tip}..."))
                    self._run_udp_pool(tip, fam, 1.2, found_items, prefix_lbl)

                found_items.sort(key=lambda x: (x["proto"], x["port"]))
                os_g, os_conf = guess_os(
                    [x["banner"] for x in found_items],
                    [x["port"] for x in found_items if x["proto"] == "tcp"],
                )

            el = (datetime.now() - t0).total_seconds()
            risk_score = compute_risk_score(found_items)
            export_ports = [
                {k: v for k, v in item.items() if k not in ("full_banner", "custom_remediations")}
                for item in found_items
            ]
            rep = {
                "target": target,
                "ip": tip,
                "mode": mode_ch,
                "technique": scan_tech,
                "os_guess": os_g,
                "risk_score": risk_score,
                "duration_seconds": round(el, 2),
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "ports": export_ports,
            }
            self.ui_queue.put(("host_done", rep, os_conf, found_items))

        self.ui_queue.put(("batch_done", total_targets))

    def _refresh_session_sidebar(self):
        for r in self.session_tree.get_children():
            self.session_tree.delete(r)
        ordered = sorted(
            self.sessions.items(),
            key=lambda kv: kv[1]["report"].get("risk_score", 0),
            reverse=True,
        )
        for key, sess in ordered:
            rep = sess["report"]
            self.session_tree.insert(
                "",
                "end",
                iid=key,
                values=(rep["target"], len(rep["ports"]), rep.get("risk_score", 0)),
            )
        if self.active_session_key and self.session_tree.exists(self.active_session_key):
            self.session_tree.selection_set(self.active_session_key)

    def _poll_queue(self):
        try:
            while True:
                msg = self.ui_queue.get_nowait()
                kind = msg[0]

                if kind == "progress":
                    _, pct, text = msg
                    self.progress["value"] = pct
                    self.status_var.set(text)

                elif kind == "host_start":
                    _, target, prefix_lbl = msg
                    for r in self.tree.get_children():
                        self.tree.delete(r)
                    for r in self.find_tree.get_children():
                        self.find_tree.delete(r)
                    self.live_items.clear()
                    self.live_findings_count = 0
                    self.os_lbl.config(text=f"🖥️ OS: Scanning {target}...")
                    self.risk_lbl.config(text="⚡ Risk: 0")
                    self.open_lbl.config(text="🟢 Open: 0")
                    self.find_lbl.config(text="⚠️ Host Findings: 0")
                    self.status_var.set(f"{prefix_lbl} Resolving...")

                elif kind == "port_found":
                    item = msg[1]
                    idx = len(self.live_items)
                    self.live_items.append(item)
                    self._insert_port_row(item, idx)
                    if idx == 0:
                        self._render_port_in_inspector(item)
                    self.open_lbl.config(text=f"🟢 Open: {len(self.live_items)}")
                    self.risk_lbl.config(text=f"⚡ Risk: {compute_risk_score(self.live_items)}")
                    for sev, desc in item.get("findings", []):
                        self.live_findings_count += 1
                        plbl = f"{item['port']}/{item['proto'].upper()}"
                        self.find_tree.insert(
                            "",
                            "end",
                            values=(format_severity_badge(sev), plbl, format_finding_label(desc)),
                            tags=(sev,),
                        )
                    self.find_lbl.config(text=f"⚠️ Host Findings: {self.live_findings_count}")

                elif kind == "host_done":
                    _, rep, os_conf, full_items = msg
                    key = f"{rep['target']} ({rep['ip']})"
                    self.sessions[key] = {
                        "report": rep,
                        "os_conf": os_conf,
                        "full_items": full_items,
                    }
                    self.active_session_key = key
                    self._refresh_session_sidebar()
                    self._render_session(key)
                    self._draw_topology()

                elif kind == "host_error":
                    self.status_var.set(msg[1])

                elif kind == "batch_done":
                    _, count = msg
                    self._set_running_state(False)
                    self.export_all_btn.config(state="normal" if self.sessions else "disabled")
                    self.diff_btn.config(state="normal" if self.sessions else "disabled")
                    self.progress["value"] = 100
                    state_txt = "Stopped early" if self.stop_event.is_set() else "Completed"
                    total_all = len(self.global_tree.get_children())
                    self.status_var.set(f"{state_txt}: Scanned {count} target(s) • {total_all} total finding(s) across all hosts.")

                elif kind == "oui_synced":
                    _, count, sync_time = msg
                    self.progress["value"] = 100
                    self.oui_db_lbl.config(text=f"  OUI DB: {count:,} prefixes ({sync_time})")
                    self.status_var.set(f"Worldwide IEEE OUI database synced at {sync_time} ({count:,} total vendor prefixes cached).")

                elif kind == "watchdog_hit":
                    _, ip_w, mac_w, hname_w, proto_w = msg
                    known_ips = {r[1] for r in self.discovered_lan}
                    if ip_w not in known_ips:
                        now_t = datetime.now().strftime("%H:%M:%S")
                        vend_w = lookup_vendor(mac_w)
                        dkey = self._device_key(ip_w, mac_w)
                        meta = self.inventory.get("devices", {}).get(dkey, {})
                        disp_w = meta.get("alias") or hname_w or "-"
                        trust_w = meta.get("trust", "")
                        badge_w = "🚨 UNTRUSTED" if trust_w == "ROGUE" else ("✅ TRUSTED" if trust_w == "TRUSTED" else "🆕 NEW (LIVE)")
                        dtype_w = classify_device_type(ip_w, self.gw, vend_w, disp_w, proto_w, [proto_w], [])
                        new_row = (badge_w, ip_w, disp_w, dtype_w, vend_w, mac_w, "-", proto_w, f"Seen: {now_t} | Live Watchdog Capture")
                        self.discovered_lan.append(new_row)
                        self._refresh_host_tree()
                        self._draw_topology()
                        self.status_var.set(f"👁️ Watchdog spotted device: {ip_w} ({disp_w} • {vend_w}) via {proto_w}")

                elif kind == "subnet_done":
                    _, live, _arp_map, el = msg
                    self.discovered_lan = list(live)
                    self._set_running_state(False)
                    self.export_all_btn.config(state="normal" if self.sessions else "disabled")
                    self.progress["value"] = 100
                    self._refresh_host_tree()
                    self._draw_topology()
                    new_cnt = sum(1 for r in live if "NEW" in r[0])
                    extra = f" ({new_cnt} NEW since last sweep!)" if new_cnt else ""
                    self.status_var.set(f"Omni sweep complete: {len(live)} live device(s) profiled in {el:.2f}s{extra}.")

        except queue.Empty:
            pass
        if self.root.winfo_exists():
            self.root.after(80, self._poll_queue)

    def _insert_port_row(self, item, idx: int = 0):
        extra = []
        if item.get("tls"):
            t = item["tls"]
            cn = f" ({t['cn']})" if t.get("cn") else ""
            extra.append(f"🔒 {t['tls_version']}{cn}")
        if item.get("title"):
            extra.append(f"🌐 {item['title']}")

        st = item.get("state", "open").upper()
        st_badge = f"🧱 {st}" if st in ("UNFILTERED", "OPEN|FILTERED") else f"🟢 {st}"

        has_high = any(s in ("CRITICAL", "HIGH") for s, _ in item.get("findings", []))
        if has_high:
            tag = "alert"
        elif st in ("UNFILTERED", "OPEN|FILTERED"):
            tag = "fw"
        elif item["proto"] == "udp":
            tag = "udp"
        else:
            tag = "odd" if idx % 2 else "even"

        self.tree.insert(
            "",
            "end",
            values=(
                f"{item['port']}/{item['proto'].upper()}",
                st_badge,
                item["service"] or "unknown",
                item["product"] or "-",
                " | ".join(extra) or "-",
                item["banner"] or "-",
            ),
            tags=(tag,),
        )

    def _populate_diff_from_maps(self, base_map: dict, cur_map: dict, label_desc: str):
        self.diff_rows_cache.clear()
        for r in self.diff_tree.get_children():
            self.diff_tree.delete(r)

        all_keys = sorted(set(base_map.keys()) | set(cur_map.keys()), key=lambda x: (x[1], x[0]))
        changes = 0
        for port, proto in all_keys:
            plbl = f"{port}/{proto.upper()}"
            if (port, proto) not in base_map:
                cur_p = cur_map[(port, proto)]
                row = ("🚨 NEW PORT", plbl, f"{cur_p['service']} ({cur_p.get('product') or 'no version'})", "NEW")
                self.diff_rows_cache.append(row)
                changes += 1
            elif (port, proto) not in cur_map:
                old_p = base_map[(port, proto)]
                row = ("✅ CLOSED", plbl, f"Was {old_p['service']} ({old_p.get('product') or 'no version'})", "CLOSED")
                self.diff_rows_cache.append(row)
                changes += 1
            else:
                old_p = base_map[(port, proto)]
                cur_p = cur_map[(port, proto)]
                if old_p.get("product") != cur_p.get("product") or old_p.get("service") != cur_p.get("service"):
                    row = (
                        "⚠️ CHANGED",
                        plbl,
                        f"{old_p['service']} [{old_p.get('product') or '-'}]  ->  {cur_p['service']} [{cur_p.get('product') or '-'}]",
                        "CHANGED",
                    )
                    self.diff_rows_cache.append(row)
                    changes += 1
                else:
                    row = ("➖ UNCHANGED", plbl, f"{cur_p['service']} ({cur_p.get('product') or '-'})", "UNCHANGED")
                    self.diff_rows_cache.append(row)

        for st_lbl, plbl, detail, tag in self.diff_rows_cache:
            self.diff_tree.insert("", "end", values=(st_lbl, plbl, detail), tags=(tag,))

        self.notebook.select(5)
        self.diff_summary_lbl.config(text=f"{label_desc} • {changes} change(s) detected", fg=self.yellow if changes else self.green)
        self.status_var.set(f"Baseline diff complete ({label_desc}): {changes} change(s) detected.")

    def compare_baseline(self):
        if not self.active_session_key or self.active_session_key not in self.sessions:
            messagebox.showinfo("Select Host", "Scan or select a host in the sidebar first.")
            return
        path = filedialog.askopenfilename(
            title="Select Baseline JSON Scan Report",
            filetypes=[("JSON Scan Reports", "*.json"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                base_rep = json.load(f)
        except Exception as exc:
            messagebox.showerror("Load Error", f"Could not read JSON baseline: {exc}")
            return

        cur_rep = self.sessions[self.active_session_key]["report"]
        base_map = {(p["port"], p["proto"]): p for p in base_rep.get("ports", [])}
        cur_map = {(p["port"], p["proto"]): p for p in cur_rep.get("ports", [])}
        self._populate_diff_from_maps(base_map, cur_map, f"{cur_rep['target']} vs {os.path.basename(path)}")

    def compare_two_sessions(self):
        if len(self.sessions) < 2:
            messagebox.showinfo("Need Two Hosts", "Scan at least two hosts in the current session to compare them side by side.")
            return
        keys = list(self.sessions.keys())
        cur_key = self.active_session_key if self.active_session_key in keys else keys[-1]
        other_key = next(k for k in keys if k != cur_key)

        base_rep = self.sessions[other_key]["report"]
        cur_rep = self.sessions[cur_key]["report"]
        base_map = {(p["port"], p["proto"]): p for p in base_rep.get("ports", [])}
        cur_map = {(p["port"], p["proto"]): p for p in cur_rep.get("ports", [])}
        self._populate_diff_from_maps(base_map, cur_map, f"{cur_rep['target']} vs {base_rep['target']}")

    def export_report(self, fmt: str):
        if not self.active_session_key or self.active_session_key not in self.sessions:
            return
        rep = self.sessions[self.active_session_key]["report"]
        ip_slug = rep["ip"].replace(".", "_").replace(":", "_")
        default_name = f"scan_{ip_slug}_{rep['mode']}.{fmt}"
        path = filedialog.asksaveasfilename(
            defaultextension=f".{fmt}",
            initialfile=default_name,
            filetypes=[(f"{fmt.upper()} Files", f"*.{fmt}"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            if fmt == "json":
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(rep, f, indent=2)
            else:
                export_html(path, [rep], title=f"DeepPyMap Report - {rep['target']} ({rep['ip']})")
            self.status_var.set(f"Report saved to {path}")
        except Exception as exc:
            messagebox.showerror("Export Failed", str(exc))

    def export_all_html(self):
        if not self.sessions:
            return
        all_reps = [s["report"] for s in self.sessions.values()]
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            initialfile=f"deeppymap_consolidated_{stamp}.html",
            filetypes=[("HTML Files", "*.html"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            export_html(path, all_reps, title="DeepPyMap Consolidated Multi-Host Security Report")
            self.status_var.set(f"Consolidated report ({len(all_reps)} hosts) saved to {path}")
        except Exception as exc:
            messagebox.showerror("Export Failed", str(exc))


if __name__ == "__main__":
    root = tk.Tk()
    app = DeepPyMapGUI(root)
    root.mainloop()

