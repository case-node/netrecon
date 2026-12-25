#!/usr/bin/env python3
"""
netrecon.py - Cross-platform local network reconnaissance tool.

Designed to run cleanly on Windows, Linux, and Android Termux without
requiring root/administrator privileges for standard discovery, fingerprinting,
port scanning, banner grabbing, history diffing, and web dashboard viewing.
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import errno
import html
import http.server
import io
import ipaddress
import json
import math
import os
import platform
import re
import select
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

try:
    from rich import box
    from rich.console import Console
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

VERSION = "1.1.0"

DEFAULT_PORTS: List[int] = [
    21,
    22,
    23,
    53,
    80,
    139,
    443,
    445,
    554,
    3389,
    5000,
    8080,
    8443,
]

# Top ~100 common LAN/service ports for on-demand single-host Deep Port Scans
TOP_100_PORTS: List[int] = [
    21, 22, 23, 25, 53, 67, 68, 80, 81, 88, 110, 111, 119, 123, 135, 137, 138, 139,
    143, 161, 389, 443, 445, 465, 500, 514, 515, 548, 554, 587, 631, 636, 873, 902,
    993, 995, 1080, 1194, 1433, 1521, 1723, 1883, 1900, 2049, 2181, 2375, 2376, 3000,
    3128, 3260, 3306, 3389, 3478, 3690, 4000, 4443, 4500, 5000, 5001, 5060, 5222,
    5353, 5357, 5432, 5555, 5601, 5672, 5800, 5900, 5901, 5985, 5986, 6000, 6379,
    6443, 6667, 7000, 7001, 7070, 7100, 7443, 8000, 8001, 8008, 8009, 8080, 8081,
    8088, 8090, 8096, 8123, 8200, 8443, 8883, 8888, 9000, 9090, 9100, 9200, 9443,
    10000, 27017, 32400, 49152, 62078,
]

# Fast TCP probe subset used during host discovery when ICMP ping is filtered.
DISCOVERY_TCP_PORTS: List[int] = [80, 443, 22, 445, 139, 8080, 53, 3389, 554, 62078]

SERVICE_NAMES: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    81: "HTTP-Alt",
    88: "Kerberos",
    110: "POP3",
    111: "RPC",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    548: "AFP",
    554: "RTSP",
    587: "Submission",
    631: "IPP",
    636: "LDAPS",
    873: "Rsync",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS",
    1433: "MSSQL",
    1521: "Oracle",
    1883: "MQTT",
    1900: "UPnP",
    2049: "NFS",
    2375: "Docker",
    2376: "Docker-TLS",
    3000: "HTTP-Dev",
    3128: "Proxy",
    3306: "MySQL",
    3389: "RDP",
    4443: "HTTPS-Alt",
    5000: "UPnP/HTTP",
    5001: "Synology-HTTPS",
    5060: "SIP",
    5353: "mDNS",
    5357: "WSDAPI",
    5432: "PostgreSQL",
    5555: "ADB",
    5601: "Kibana",
    5672: "AMQP",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM-TLS",
    6379: "Redis",
    6443: "Kubernetes",
    7000: "AirPlay",
    7100: "AirPlay",
    8000: "HTTP-Alt",
    8008: "GoogleCast",
    8009: "GoogleCast-TLS",
    8080: "HTTP-Alt",
    8081: "HTTP-Alt",
    8096: "Jellyfin",
    8123: "HomeAssistant",
    8200: "DLNA",
    8443: "HTTPS-Alt",
    8883: "MQTTS",
    8888: "HTTP-Alt",
    9000: "HTTP-Admin",
    9090: "Prometheus/Web",
    9100: "JetDirect",
    9200: "Elasticsearch",
    9443: "HTTPS-Alt",
    10000: "Webmin",
    27017: "MongoDB",
    32400: "Plex",
    49152: "UPnP",
    62078: "Apple-Lockdown",
}

HTTP_PORTS: Set[int] = {80, 81, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8088, 8090, 8096, 8123, 8200, 8888, 9000, 9090, 32400}
HTTPS_PORTS: Set[int] = {443, 4443, 5001, 5986, 6443, 7443, 8009, 8443, 9443}

# Curated lightweight OUI (first 3 octets, uppercase XX:XX:XX) vendor dictionary.
BUILTIN_OUI: Dict[str, str] = {
    # Virtualization / Hypervisors / Containers
    "00:05:69": "VMware",
    "00:0C:29": "VMware",
    "00:1C:14": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "0A:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU / KVM",
    "00:15:5D": "Microsoft Hyper-V",
    "00:16:3E": "Xen / Xensource",
    "00:1C:42": "Parallels",
    "02:42:AC": "Docker Container",
    "BC:24:11": "Proxmox",
    # Raspberry Pi / SBC / Microcontrollers / IoT
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading",
    "D8:3A:DD": "Raspberry Pi Trading",
    "28:CD:C1": "Raspberry Pi Trading",
    "2C:CF:67": "Raspberry Pi Trading",
    "18:FE:34": "Espressif (ESP8266/ESP32)",
    "24:0A:C4": "Espressif (ESP32)",
    "24:6F:28": "Espressif (ESP32)",
    "30:AE:A4": "Espressif (ESP32)",
    "3C:61:05": "Espressif (ESP32)",
    "3C:71:BF": "Espressif (ESP32)",
    "40:F5:20": "Espressif (ESP32)",
    "48:3F:DA": "Espressif (ESP32)",
    "5C:CF:7F": "Espressif (ESP8266/ESP32)",
    "60:01:94": "Espressif (ESP8266/ESP32)",
    "7C:9E:BD": "Espressif (ESP32)",
    "80:7D:3A": "Espressif (ESP32)",
    "84:0D:8E": "Espressif (ESP32)",
    "84:CC:A8": "Espressif (ESP32)",
    "84:F3:EB": "Espressif (ESP32)",
    "94:B9:7E": "Espressif (ESP32)",
    "A4:CF:12": "Espressif (ESP32)",
    "AC:67:B2": "Espressif (ESP32)",
    "B4:E6:2D": "Espressif (ESP32)",
    "BC:DD:C2": "Espressif (ESP32)",
    "C4:4F:33": "Espressif (ESP32)",
    "CC:50:E3": "Espressif (ESP32)",
    "D8:A0:1D": "Espressif (ESP32)",
    "EC:FA:BC": "Espressif (ESP32)",
    "F4:CF:A2": "Espressif (ESP32)",
    # Apple
    "00:03:93": "Apple",
    "00:0A:95": "Apple",
    "00:11:24": "Apple",
    "00:14:51": "Apple",
    "00:16:CB": "Apple",
    "00:17:F2": "Apple",
    "00:1B:63": "Apple",
    "00:1D:4F": "Apple",
    "00:1E:52": "Apple",
    "00:1F:5B": "Apple",
    "00:21:E9": "Apple",
    "00:23:12": "Apple",
    "00:23:DF": "Apple",
    "00:25:00": "Apple",
    "00:25:BC": "Apple",
    "00:26:08": "Apple",
    "00:26:B0": "Apple",
    "14:10:9F": "Apple",
    "18:E7:F4": "Apple",
    "24:A0:74": "Apple",
    "28:CF:DA": "Apple",
    "34:36:3B": "Apple",
    "3C:15:C2": "Apple",
    "40:6C:8F": "Apple",
    "48:D7:05": "Apple",
    "54:26:96": "Apple",
    "5C:F9:38": "Apple",
    "60:03:08": "Apple",
    "68:5B:35": "Apple",
    "70:56:81": "Apple",
    "78:31:C1": "Apple",
    "7C:D1:C3": "Apple",
    "80:E6:50": "Apple",
    "88:63:DF": "Apple",
    "90:72:40": "Apple",
    "98:01:A7": "Apple",
    "A4:5E:60": "Apple",
    "A8:20:66": "Apple",
    "AC:BC:32": "Apple",
    "B8:E8:56": "Apple",
    "BC:52:B7": "Apple",
    "C8:2A:14": "Apple",
    "D0:23:DB": "Apple",
    "DC:2B:2A": "Apple",
    "E0:AC:CB": "Apple",
    "F0:18:98": "Apple",
    "F4:5C:89": "Apple",
    "F8:1E:DF": "Apple",
    # Samsung
    "00:07:AB": "Samsung",
    "00:12:47": "Samsung",
    "00:15:99": "Samsung",
    "00:1A:8A": "Samsung",
    "00:21:19": "Samsung",
    "00:24:54": "Samsung",
    "00:26:37": "Samsung",
    "10:1D:C0": "Samsung",
    "18:3A:2D": "Samsung",
    "24:4B:81": "Samsung",
    "34:23:BA": "Samsung",
    "38:01:97": "Samsung",
    "48:44:F7": "Samsung",
    "50:01:BB": "Samsung",
    "5C:0A:5B": "Samsung",
    "60:6B:BD": "Samsung",
    "78:47:1D": "Samsung",
    "84:25:DB": "Samsung",
    "8C:77:12": "Samsung",
    "94:35:0A": "Samsung",
    "A0:CC:2B": "Samsung",
    "B4:3A:28": "Samsung",
    "BC:14:85": "Samsung",
    "CC:07:AB": "Samsung",
    "D0:22:BE": "Samsung",
    "E4:92:FB": "Samsung",
    "F0:25:B7": "Samsung",
    "FC:A1:3E": "Samsung",
    # Google / Nest / Chromecast
    "00:1A:11": "Google",
    "18:B4:30": "Google Nest",
    "1C:F2:9A": "Google",
    "30:FD:38": "Google",
    "3C:5A:B4": "Google",
    "44:07:0B": "Google",
    "48:D6:D5": "Google",
    "54:60:09": "Google",
    "64:16:66": "Google Nest",
    "6C:AD:F8": "Google",
    "7C:D9:5C": "Google",
    "94:EB:2C": "Google",
    "A4:77:33": "Google",
    "D8:6C:63": "Google",
    "E4:F0:42": "Google",
    "F4:F5:D8": "Google",
    "F4:F5:E8": "Google",
    # Amazon / Echo / Ring / Fire
    "00:FC:8B": "Amazon",
    "0C:47:C9": "Amazon",
    "18:74:2E": "Amazon",
    "34:D2:70": "Amazon",
    "38:F7:3D": "Amazon",
    "40:B4:CD": "Amazon",
    "44:65:0D": "Amazon",
    "50:DC:E7": "Amazon",
    "68:37:E9": "Amazon",
    "68:54:FD": "Amazon",
    "74:75:48": "Amazon",
    "74:C2:46": "Amazon",
    "84:D6:D0": "Amazon",
    "A0:02:DC": "Amazon",
    "AC:63:BE": "Amazon",
    "B4:7C:9C": "Amazon",
    "CC:9E:A2": "Amazon",
    "F0:27:2D": "Amazon",
    "F0:81:73": "Amazon",
    "FC:65:DE": "Amazon",
    "FC:A6:67": "Amazon",
    # Intel
    "00:02:B3": "Intel",
    "00:0E:0C": "Intel",
    "00:13:02": "Intel",
    "00:15:17": "Intel",
    "00:1B:21": "Intel",
    "00:1E:64": "Intel",
    "00:1F:3B": "Intel",
    "00:21:6A": "Intel",
    "00:24:D7": "Intel",
    "00:27:10": "Intel",
    "18:5E:0F": "Intel",
    "24:77:03": "Intel",
    "34:02:86": "Intel",
    "3C:A9:F4": "Intel",
    "48:51:B7": "Intel",
    "5C:51:4F": "Intel",
    "60:57:18": "Intel",
    "68:05:CA": "Intel",
    "7C:7A:91": "Intel",
    "80:86:F2": "Intel",
    "8C:8D:28": "Intel",
    "94:65:9C": "Intel",
    "A0:36:9F": "Intel",
    "A4:C4:94": "Intel",
    "B4:B6:76": "Intel",
    "C8:5B:76": "Intel",
    "D4:3D:7E": "Intel",
    "DC:53:60": "Intel",
    "E8:B1:FC": "Intel",
    "F4:8C:50": "Intel",
    # Realtek
    "00:E0:4C": "Realtek",
    "00:0A:CD": "Realtek",
    "1C:BF:CE": "Realtek",
    "4C:ED:FB": "ASUS / Realtek",
    "52:54:4C": "Realtek",
    "74:DA:38": "Edimax / Realtek",
    "80:1F:02": "Edimax / Realtek",
    "9C:EB:E8": "Realtek",
    # Routers / Networking Gear
    "00:0F:66": "Cisco-Linksys",
    "00:14:BF": "Cisco-Linksys",
    "00:18:39": "Cisco-Linksys",
    "00:1A:70": "Cisco-Linksys",
    "00:1C:10": "Cisco-Linksys",
    "00:1E:E5": "Cisco-Linksys",
    "00:21:29": "Cisco-Linksys",
    "00:23:69": "Cisco-Linksys",
    "00:25:9C": "Cisco-Linksys",
    "00:00:0C": "Cisco",
    "00:01:42": "Cisco",
    "00:1B:D5": "Cisco",
    "00:24:14": "Cisco",
    "C8:9C:1D": "Cisco",
    "00:09:5B": "Netgear",
    "00:0F:B5": "Netgear",
    "00:14:6C": "Netgear",
    "00:18:4D": "Netgear",
    "00:1B:2F": "Netgear",
    "00:1E:2A": "Netgear",
    "00:1F:33": "Netgear",
    "00:22:3F": "Netgear",
    "00:24:B2": "Netgear",
    "00:26:F2": "Netgear",
    "20:4E:7F": "Netgear",
    "28:C6:8E": "Netgear",
    "44:94:FC": "Netgear",
    "6C:B0:CE": "Netgear",
    "84:1B:5E": "Netgear",
    "A0:21:B7": "Netgear",
    "A4:2B:8C": "Netgear",
    "C0:3F:0E": "Netgear",
    "E0:46:9A": "Netgear",
    "E0:91:F5": "Netgear",
    # TP-Link
    "00:27:19": "TP-Link",
    "14:CC:20": "TP-Link",
    "14:CF:92": "TP-Link",
    "1C:3B:F3": "TP-Link",
    "30:B5:C2": "TP-Link",
    "50:C7:BF": "TP-Link",
    "54:AF:97": "TP-Link",
    "60:E3:27": "TP-Link",
    "64:70:02": "TP-Link",
    "74:DA:88": "TP-Link",
    "84:16:F9": "TP-Link",
    "90:F6:52": "TP-Link",
    "98:DA:C4": "TP-Link",
    "A0:F3:C1": "TP-Link",
    "AC:84:C6": "TP-Link",
    "B0:4E:26": "TP-Link",
    "B0:95:75": "TP-Link",
    "C0:25:E9": "TP-Link",
    "C4:6E:1F": "TP-Link",
    "D8:07:B6": "TP-Link",
    "E4:C3:2A": "TP-Link",
    "E8:DE:27": "TP-Link",
    "EC:08:6B": "TP-Link",
    "F4:EC:38": "TP-Link",
    "F8:1A:67": "TP-Link",
    # Ubiquiti / MikroTik / ASUS / D-Link / Arris
    "00:15:6D": "Ubiquiti",
    "00:27:22": "Ubiquiti",
    "04:18:D6": "Ubiquiti",
    "18:E8:29": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",
    "24:A4:3C": "Ubiquiti",
    "44:D9:E7": "Ubiquiti",
    "68:72:51": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "80:2A:A8": "Ubiquiti",
    "B4:FB:E4": "Ubiquiti",
    "DC:9F:DB": "Ubiquiti",
    "E0:63:DA": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    "00:0C:42": "MikroTik",
    "2C:C8:1B": "MikroTik",
    "48:8F:5A": "MikroTik",
    "4C:5E:0C": "MikroTik",
    "64:D1:54": "MikroTik",
    "6C:3B:6B": "MikroTik",
    "74:4D:28": "MikroTik",
    "B8:69:F4": "MikroTik",
    "CC:2D:E0": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "E4:8D:8C": "MikroTik",
    "00:0C:6E": "ASUS",
    "00:11:D8": "ASUS",
    "00:15:F2": "ASUS",
    "00:1D:60": "ASUS",
    "00:22:15": "ASUS",
    "04:92:26": "ASUS",
    "08:60:6E": "ASUS",
    "10:BF:48": "ASUS",
    "14:DA:E9": "ASUS",
    "1C:87:2C": "ASUS",
    "2C:56:DC": "ASUS",
    "30:85:A9": "ASUS",
    "38:D5:47": "ASUS",
    "50:46:5D": "ASUS",
    "60:45:CB": "ASUS",
    "70:8B:CD": "ASUS",
    "74:D0:2B": "ASUS",
    "AC:22:0B": "ASUS",
    "B0:6E:BF": "ASUS",
    "BC:EE:7B": "ASUS",
    "D8:50:E6": "ASUS",
    "F4:6D:04": "ASUS",
    "00:05:5D": "D-Link",
    "00:17:9A": "D-Link",
    "00:1B:11": "D-Link",
    "00:22:B0": "D-Link",
    "14:D6:4D": "D-Link",
    "1C:7E:E5": "D-Link",
    "28:10:7B": "D-Link",
    "C8:BE:19": "D-Link",
    "00:1D:D1": "ARRIS",
    "00:1E:46": "ARRIS",
    "14:CF:E2": "ARRIS",
    "20:3D:66": "ARRIS",
    "5C:57:1A": "ARRIS",
    "88:F7:C7": "ARRIS",
    "E8:6D:52": "ARRIS",
    # PCs / Servers / Workstations
    "00:06:5B": "Dell",
    "00:08:74": "Dell",
    "00:0B:DB": "Dell",
    "00:11:43": "Dell",
    "00:14:22": "Dell",
    "00:18:8B": "Dell",
    "00:1D:09": "Dell",
    "00:21:9B": "Dell",
    "00:24:E8": "Dell",
    "14:FE:B5": "Dell",
    "18:03:73": "Dell",
    "24:B6:FD": "Dell",
    "34:17:EB": "Dell",
    "5C:26:0A": "Dell",
    "74:86:7A": "Dell",
    "84:2B:2B": "Dell",
    "90:B1:1C": "Dell",
    "B8:AC:6F": "Dell",
    "D4:BE:D9": "Dell",
    "F0:1F:AF": "Dell",
    "00:04:EA": "HP",
    "00:0B:CD": "HP",
    "00:11:0A": "HP",
    "00:14:C2": "HP",
    "00:17:A4": "HP",
    "00:1B:78": "HP",
    "00:21:5A": "HP",
    "00:23:7D": "HP",
    "00:25:B3": "HP",
    "10:1F:74": "HP",
    "2C:41:38": "HP",
    "3C:D9:2B": "HP",
    "40:A8:F0": "HP",
    "6C:3B:E5": "HP",
    "9C:8E:99": "HP",
    "B4:99:BA": "HP",
    "D8:D3:85": "HP",
    "EC:B1:D7": "HP",
    "00:09:6B": "IBM / Lenovo",
    "00:11:25": "IBM / Lenovo",
    "00:16:41": "Lenovo",
    "00:21:CC": "Lenovo",
    "28:D2:44": "Lenovo",
    "54:EE:75": "Lenovo",
    "60:D9:C7": "Lenovo",
    "70:72:0D": "Lenovo",
    "8C:16:45": "Lenovo",
    "98:FA:9B": "Lenovo",
    "C8:DD:C9": "Lenovo",
    "F0:DE:F1": "Lenovo",
    # Microsoft / Gaming / Media / Smart TV / Audio
    "00:03:FF": "Microsoft",
    "00:0D:3A": "Microsoft",
    "00:12:5A": "Microsoft Xbox",
    "00:17:FA": "Microsoft",
    "00:22:48": "Microsoft",
    "28:18:78": "Microsoft",
    "30:59:B7": "Microsoft",
    "50:1A:C5": "Microsoft",
    "58:82:A8": "Microsoft",
    "7C:1E:52": "Microsoft",
    "7C:ED:8D": "Microsoft Xbox",
    "98:5F:D3": "Microsoft",
    "C8:3F:26": "Microsoft",
    "00:04:1F": "Sony PlayStation",
    "00:13:15": "Sony",
    "00:19:C5": "Sony",
    "00:1D:BA": "Sony",
    "00:24:8D": "Sony",
    "28:0D:FC": "Sony Interactive",
    "70:9E:29": "Sony Interactive",
    "A8:E3:EE": "Sony",
    "BC:60:A7": "Sony Interactive",
    "F8:46:1C": "Sony Interactive",
    "00:09:BF": "Nintendo",
    "00:17:AB": "Nintendo",
    "00:1B:7A": "Nintendo",
    "00:1F:32": "Nintendo",
    "00:22:AA": "Nintendo",
    "34:AF:2C": "Nintendo",
    "40:F4:07": "Nintendo",
    "58:BD:A3": "Nintendo",
    "7C:BB:8A": "Nintendo",
    "98:B6:E9": "Nintendo",
    "B8:AE:6E": "Nintendo",
    "E0:0C:7F": "Nintendo",
    "00:0D:4B": "Roku",
    "08:05:81": "Roku",
    "20:EF:BD": "Roku",
    "84:EA:ED": "Roku",
    "AC:3A:7A": "Roku",
    "B0:A7:37": "Roku",
    "B8:3E:59": "Roku",
    "C8:3A:6B": "Roku",
    "CC:6D:A0": "Roku",
    "D8:31:34": "Roku",
    "00:0E:58": "Sonos",
    "34:7E:5C": "Sonos",
    "48:A6:B8": "Sonos",
    "5C:AA:FD": "Sonos",
    "78:28:CA": "Sonos",
    "94:9F:3E": "Sonos",
    "B8:E9:37": "Sonos",
    "00:1C:62": "LG Electronics",
    "00:1E:75": "LG Electronics",
    "00:22:A9": "LG Electronics",
    "10:68:3F": "LG Electronics",
    "20:3D:BD": "LG Electronics",
    "38:8C:50": "LG Electronics",
    "64:99:5D": "LG Electronics",
    "78:5D:C8": "LG Electronics",
    "A8:23:FE": "LG Electronics",
    "B4:E6:2A": "LG Electronics",
    "C4:36:6C": "LG Electronics",
    # NAS / Storage / Cameras / Smart Home
    "00:11:32": "Synology",
    "90:09:D0": "Synology",
    "00:08:9B": "QNAP",
    "24:5E:BE": "QNAP",
    "00:90:A9": "Western Digital",
    "00:14:EE": "Western Digital",
    "00:17:88": "Philips Hue (Signify)",
    "EC:B5:FA": "Philips Hue (Signify)",
    "2C:AA:8E": "Wyze Labs",
    "D0:3F:27": "Wyze Labs",
    "7C:78:B2": "Wyze Labs",
    "18:68:CB": "Hikvision",
    "28:57:BE": "Hikvision",
    "44:19:B6": "Hikvision",
    "4C:BD:8F": "Hikvision",
    "54:C4:15": "Hikvision",
    "A4:14:37": "Hikvision",
    "BC:AD:28": "Hikvision",
    "C0:56:E3": "Hikvision",
    "00:12:12": "Dahua",
    "3C:EF:8C": "Dahua",
    "4C:11:BF": "Dahua",
    "90:02:A9": "Dahua",
    "A0:BD:1D": "Dahua",
    "EC:71:DB": "Reolink",
    "9C:8E:CD": "Amcrest",
    # Phones / Mobile / OEMs / Printers
    "00:1E:10": "Huawei",
    "00:25:9E": "Huawei",
    "20:F3:A3": "Huawei",
    "28:31:52": "Huawei",
    "48:46:FB": "Huawei",
    "70:72:3C": "Huawei",
    "88:E3:AB": "Huawei",
    "AC:E2:15": "Huawei",
    "0C:1D:AF": "Xiaomi",
    "14:F6:5A": "Xiaomi",
    "28:6C:07": "Xiaomi",
    "34:CE:00": "Xiaomi",
    "50:64:2B": "Xiaomi",
    "64:09:80": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "8C:BE:BE": "Xiaomi",
    "98:FA:E3": "Xiaomi",
    "F0:B4:29": "Xiaomi",
    "C0:EE:FB": "OnePlus",
    "94:65:2D": "OnePlus",
    "64:A2:F9": "OnePlus",
    "00:00:48": "Epson",
    "00:26:AB": "Epson",
    "44:D2:44": "Epson",
    "00:00:85": "Canon",
    "00:1E:8F": "Canon",
    "18:0C:AC": "Canon",
    "00:1B:A9": "Brother",
    "00:80:77": "Brother",
    "30:05:5C": "Brother",
    "B4:22:00": "Brother",
    "00:04:4B": "NVIDIA",
    "48:B0:2D": "NVIDIA",
    "00:24:D6": "Intel",
    "98:03:9B": "Mellanox / NVIDIA",
    "00:17:C8": "Kyocera",
    "00:0E:C6": "ASIX USB-Ethernet",
    "00:50:B6": "Good Way / USB-Ethernet",
    # Mesh Wi-Fi / Consumer Routers / IoT / Modern PCs
    "D4:3F:32": "eero inc.",
    "FC:3F:A6": "eero inc.",
    "48:DD:0C": "eero inc.",
    "34:13:43": "GE Lighting",
    "20:1B:A5": "Vizio, Inc",
    "44:1D:64": "Espressif Inc.",
    "40:44:F7": "Nintendo Co.,Ltd",
    "B0:0C:9D": "Quectel Wireless Solutions",
    "9C:B6:D0": "Rivet Networks",
    "C8:58:C0": "Intel Corporate",
    "14:C1:4E": "Google, Inc.",
    "CC:F4:11": "Google, Inc.",
    "24:E5:0F": "Google, Inc.",
}


# ---------------------------------------------------------------------------
# Platform & Utility Helpers
# ---------------------------------------------------------------------------


def is_windows() -> bool:
    return platform.system().lower() == "windows"


def is_termux() -> bool:
    prefix = os.environ.get("PREFIX", "")
    return "com.termux" in prefix or os.path.isdir("/data/data/com.termux")


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    """Normalize any valid MAC string (aa-bb-cc-dd-ee-ff or a:b:c:d:e:f) to AA:BB:CC:DD:EE:FF."""
    if not mac:
        return None
    cleaned = mac.strip().replace("-", ":").replace(".", ":")
    parts = cleaned.split(":")
    if len(parts) != 6:
        return None
    try:
        octets = [f"{int(p, 16):02X}" for p in parts]
    except ValueError:
        return None
    formatted = ":".join(octets)
    if formatted in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return None
    return formatted


def is_locally_administered_mac(mac: str) -> bool:
    """Return True if the IEEE locally-administered bit (bit 1 of octet 0) is set."""
    try:
        first_octet = int(mac.split(":")[0], 16)
        return bool(first_octet & 0x02)
    except (ValueError, IndexError):
        return False


def sanitize_text(value: str, max_len: int = 120) -> str:
    """Strip control characters and collapse whitespace for safe display/export."""
    if not value:
        return ""
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", value)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def run_cmd(cmd: List[str], timeout: float = 3.0) -> Tuple[int, str, str]:
    """Run an external command safely across Windows, Linux, and Termux."""
    kwargs: Dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "timeout": timeout,
    }
    if is_windows() and hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        proc = subprocess.run(cmd, **kwargs)
        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        return proc.returncode, stdout, stderr
    except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired):
        return -1, "", ""


def parse_ports_arg(ports_str: str) -> List[int]:
    """Parse comma-separated ports and ranges like '22,80,443,8000-8005'."""
    ports: Set[int] = set()
    for part in ports_str.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start_p = int(start_s.strip())
            end_p = int(end_s.strip())
            if not (1 <= start_p <= 65535 and 1 <= end_p <= 65535 and start_p <= end_p):
                raise ValueError(f"Invalid port range: {token}")
            for p in range(start_p, end_p + 1):
                ports.add(p)
        else:
            p = int(token)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port number: {token}")
            ports.add(p)
    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


# ---------------------------------------------------------------------------
# OUI Vendor Database
# ---------------------------------------------------------------------------


OUI_DOWNLOAD_SOURCES: List[Tuple[str, str]] = [
    ("Wireshark manuf", "https://www.wireshark.org/download/automated/data/manuf"),
    ("IEEE oui.txt", "https://standards-oui.ieee.org/oui/oui.txt"),
]


def download_oui_database(dest_path: Optional[Path] = None) -> Tuple[Path, int]:
    """Download the full Wireshark manuf (or IEEE oui.txt) vendor database locally."""
    script_dir = Path(__file__).resolve().parent
    last_err: Optional[Exception] = None

    for label, url in OUI_DOWNLOAD_SOURCES:
        target = dest_path if dest_path is not None else (
            script_dir / ("manuf" if url.endswith("manuf") else "oui.txt")
        )
        req = urllib.request.Request(
            url,
            headers={"User-Agent": f"netrecon/{VERSION} (OUI database updater)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                raw = resp.read()
            if len(raw) < 50_000:
                raise ValueError(f"Downloaded {label} looks unexpectedly small ({len(raw)} bytes).")
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".oui_", dir=str(target.parent))
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(raw)
                os.replace(tmp_name, target)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
            db = OUIDatabase(extra_file=str(target))
            if db.entry_count < 1000:
                raise ValueError(f"Parsed too few OUI entries from {label} ({db.entry_count}).")
            return target, db.entry_count
        except Exception as exc:
            last_err = exc
            continue

    raise RuntimeError(f"Failed to download OUI database: {last_err}")


class OUIDatabase:
    """Resolves MAC addresses to hardware vendors using bundled + optional local OUI files."""

    def __init__(self, extra_file: Optional[str] = None) -> None:
        self._table_24: Dict[str, str] = {
            k.replace(":", "").upper(): v for k, v in BUILTIN_OUI.items()
        }
        self._table_28: Dict[str, str] = {}
        self._table_36: Dict[str, str] = {}
        self.loaded_files: List[str] = []

        candidates: List[Path] = []
        if extra_file:
            candidates.append(Path(extra_file))
        else:
            script_dir = Path(__file__).resolve().parent
            candidates.extend(
                [
                    Path("manuf"),
                    script_dir / "manuf",
                    Path("oui.txt"),
                    script_dir / "oui.txt",
                    Path("/usr/share/wireshark/manuf"),
                    Path("/usr/share/ieee-data/oui.txt"),
                    Path("/usr/share/misc/oui.txt"),
                    Path("/usr/share/nmap/nmap-mac-prefixes"),
                ]
            )

        for path in candidates:
            if path.is_file():
                if self._load_file(path):
                    self.loaded_files.append(str(path))
                    break

    @property
    def entry_count(self) -> int:
        return len(self._table_24) + len(self._table_28) + len(self._table_36)

    @property
    def source_label(self) -> str:
        if self.loaded_files:
            name = Path(self.loaded_files[0]).name
            return f"{name} ({self.entry_count:,} entries)"
        return f"built-in ({self.entry_count:,} entries)"

    def _load_file(self, path: Path) -> bool:
        """Load Wireshark manuf (/24, /28, /36), IEEE oui.txt, or nmap-mac-prefixes."""
        loaded = 0
        ieee_re = re.compile(
            r"^\s*([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$"
        )
        nmap_re = re.compile(r"^\s*([0-9A-Fa-f]{6})\s+(.+)$")
        manuf_re = re.compile(
            r"^\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){2,5})(?:/(\d+))?\s+([^\t\r\n]+?)(?:\t+([^\r\n]+))?\s*$"
        )
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line or line.startswith("#"):
                        continue
                    m = ieee_re.match(line)
                    if m:
                        hex_prefix = f"{m.group(1)}{m.group(2)}{m.group(3)}".upper()
                        self._table_24[hex_prefix] = sanitize_text(m.group(4), 64)
                        loaded += 1
                        continue
                    m = manuf_re.match(line)
                    if m:
                        raw_hex = m.group(1).replace(":", "").upper()
                        mask = int(m.group(2)) if m.group(2) else (len(raw_hex) * 4)
                        # Prefer long descriptive vendor name (col 3) over short name (col 2)
                        short_col = m.group(3).strip()
                        long_col = m.group(4).strip() if m.group(4) else ""
                        if not long_col and " " in short_col:
                            parts = short_col.split(None, 1)
                            long_col = parts[1].strip()
                        vendor = sanitize_text(long_col or short_col, 64)
                        if mask == 36 and len(raw_hex) >= 9:
                            self._table_36[raw_hex[:9]] = vendor
                            loaded += 1
                        elif mask == 28 and len(raw_hex) >= 7:
                            self._table_28[raw_hex[:7]] = vendor
                            loaded += 1
                        elif mask == 24 and len(raw_hex) >= 6:
                            self._table_24[raw_hex[:6]] = vendor
                            loaded += 1
                        continue
                    m = nmap_re.match(line)
                    if m:
                        self._table_24[m.group(1).upper()] = sanitize_text(m.group(2), 64)
                        loaded += 1
        except OSError:
            return False
        return loaded > 0

    def lookup(self, mac: Optional[str]) -> str:
        norm = normalize_mac(mac)
        if not norm:
            return "Unknown"
        hex_mac = norm.replace(":", "")
        vendor = (
            self._table_36.get(hex_mac[:9])
            or self._table_28.get(hex_mac[:7])
            or self._table_24.get(hex_mac[:6])
        )
        if vendor:
            return vendor
        if is_locally_administered_mac(norm):
            return "Private / Randomized MAC"
        return "Unknown"


# ---------------------------------------------------------------------------
# Auto-Subnet, Local IP, and Gateway Detection
# ---------------------------------------------------------------------------


def get_active_local_ip() -> Optional[str]:
    """Detect the active outbound local IPv4 address without sending packets or needing root."""
    for target in (("8.8.8.8", 80), ("1.1.1.1", 80), ("192.0.2.1", 80)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.5)
            sock.connect(target)
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127.") and ip != "0.0.0.0":
                return ip
        except OSError:
            continue
        finally:
            sock.close()

    # Offline fallback via hostname resolution
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and ip != "0.0.0.0":
                return ip
    except OSError:
        pass
    return None


def _is_valid_netmask(mask: str) -> bool:
    try:
        net = ipaddress.IPv4Network(f"0.0.0.0/{mask}", strict=False)
        return 0 < net.prefixlen <= 32
    except ValueError:
        return False


def _detect_windows_netinfo(local_ip: Optional[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Parse Windows `ipconfig` to find (local_ip, cidr_subnet, gateway)."""
    rc, out, _ = run_cmd(["ipconfig"], timeout=4.0)
    if rc != 0 or not out:
        return local_ip, None, None

    # Split into adapter blocks (lines that start without leading whitespace and end with ':')
    blocks: List[List[str]] = []
    current: List[str] = []
    for line in out.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            if current:
                blocks.append(current)
            current = [line]
        else:
            current.append(line)
    if current:
        blocks.append(current)

    ipv4_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

    best_ip: Optional[str] = local_ip
    best_mask: Optional[str] = None
    best_gw: Optional[str] = None

    for block in blocks:
        block_text = "\n".join(block)
        if local_ip and local_ip not in block_text:
            continue

        found_ip: Optional[str] = None
        found_mask: Optional[str] = None
        found_gw: Optional[str] = None

        for idx, line in enumerate(block):
            ips = ipv4_re.findall(line)
            if not ips:
                continue
            cand = ips[-1]
            # Validate IPv4 octets
            try:
                ipaddress.IPv4Address(cand)
            except ValueError:
                continue

            lower = line.lower()
            if found_ip is None:
                if (local_ip and cand == local_ip) or ("ipv4" in lower or "ip address" in lower):
                    found_ip = cand
                    continue
            if found_ip is not None and found_mask is None:
                if _is_valid_netmask(cand) and cand.startswith(("255.", "254.", "252.", "248.", "240.", "224.", "192.", "128.")):
                    found_mask = cand
                    continue
            if found_ip is not None and found_mask is not None and found_gw is None:
                if cand != found_ip and cand != found_mask and not cand.startswith("0."):
                    found_gw = cand
                    break

        if found_ip:
            best_ip = found_ip
            best_mask = found_mask
            best_gw = found_gw
            if local_ip and found_ip == local_ip:
                break

    # Fallback gateway check via `route print 0.0.0.0`
    if not best_gw:
        rc_r, out_r, _ = run_cmd(["route", "print", "0.0.0.0"], timeout=3.0)
        if rc_r == 0 and out_r:
            for line in out_r.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    try:
                        ipaddress.IPv4Address(parts[2])
                        best_gw = parts[2]
                        break
                    except ValueError:
                        pass

    cidr: Optional[str] = None
    if best_ip and best_mask:
        try:
            cidr = str(ipaddress.IPv4Network(f"{best_ip}/{best_mask}", strict=False))
        except ValueError:
            cidr = None

    return best_ip, cidr, best_gw


def _detect_linux_netinfo(local_ip: Optional[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Detect (local_ip, cidr_subnet, gateway) on Linux and Android Termux without root."""
    detected_ip = local_ip
    cidr: Optional[str] = None
    gateway: Optional[str] = None
    iface: Optional[str] = None

    # 1. Try `ip -4 route show default`
    rc, out, _ = run_cmd(["ip", "-4", "route", "show", "default"], timeout=3.0)
    if rc == 0 and out:
        for line in out.splitlines():
            m_gw = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", line)
            m_dev = re.search(r"\bdev\s+(\S+)", line)
            m_src = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", line)
            if m_gw and not gateway:
                gateway = m_gw.group(1)
            if m_dev and not iface:
                iface = m_dev.group(1)
            if m_src and not detected_ip:
                detected_ip = m_src.group(1)
            if gateway:
                break

    # 2. Try `ip -4 addr show` to get exact CIDR prefix length
    cmd_addr = ["ip", "-4", "addr", "show"]
    if iface:
        cmd_addr.extend(["dev", iface])
    rc, out, _ = run_cmd(cmd_addr, timeout=3.0)
    if rc != 0 and iface:
        rc, out, _ = run_cmd(["ip", "-4", "addr", "show"], timeout=3.0)
    if rc == 0 and out:
        for m in re.finditer(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/(\d{1,2})\b", out):
            ip_s, prefix_s = m.group(1), m.group(2)
            if ip_s.startswith("127."):
                continue
            if detected_ip is None or ip_s == detected_ip:
                detected_ip = ip_s
                try:
                    cidr = str(ipaddress.IPv4Network(f"{ip_s}/{prefix_s}", strict=False))
                except ValueError:
                    pass
                break

    # 3. Fallback to `ifconfig` (common on Termux / minimal Linux)
    if not cidr:
        rc, out, _ = run_cmd(["ifconfig"], timeout=3.0)
        if rc == 0 and out:
            for line in out.splitlines():
                m = re.search(
                    r"inet\s+(?:addr:)?(\d+\.\d+\.\d+\.\d+)\s+.*?(?:netmask|Mask:?)\s*(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)",
                    line,
                )
                if not m:
                    continue
                ip_s, mask_s = m.group(1), m.group(2)
                if ip_s.startswith("127."):
                    continue
                if detected_ip and ip_s != detected_ip:
                    continue
                if mask_s.lower().startswith("0x"):
                    mask_int = int(mask_s, 16)
                    mask_s = str(ipaddress.IPv4Address(mask_int))
                try:
                    cidr = str(ipaddress.IPv4Network(f"{ip_s}/{mask_s}", strict=False))
                    detected_ip = ip_s
                    break
                except ValueError:
                    pass

    # 4. Fallback gateway via /proc/net/route (Linux; may be blocked on Android 11+ Termux)
    if not gateway:
        try:
            with open("/proc/net/route", "r", encoding="utf-8", errors="replace") as fh:
                next(fh, None)
                for line in fh:
                    cols = line.strip().split()
                    if len(cols) >= 3 and cols[1] == "00000000":
                        gw_hex = cols[2]
                        gw_ip = socket.inet_ntoa(struct.pack("<L", int(gw_hex, 16)))
                        if gw_ip != "0.0.0.0":
                            gateway = gw_ip
                            break
        except OSError:
            pass

    return detected_ip, cidr, gateway


def detect_network_context(
    subnet_override: Optional[str] = None,
    allow_large: bool = False,
) -> Dict[str, Any]:
    """Return local IP, default gateway, target CIDR network, and any warnings."""
    warnings: List[str] = []
    local_ip = get_active_local_ip()

    if is_windows():
        local_ip, detected_cidr, gateway = _detect_windows_netinfo(local_ip)
    else:
        local_ip, detected_cidr, gateway = _detect_linux_netinfo(local_ip)

    if subnet_override:
        try:
            network = ipaddress.IPv4Network(subnet_override.strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid --subnet CIDR '{subnet_override}': {exc}") from exc
        subnet_source = "cli_override"
    else:
        if detected_cidr:
            network = ipaddress.IPv4Network(detected_cidr, strict=False)
            subnet_source = "auto_detected"
        elif local_ip:
            network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
            subnet_source = "inferred_slash24"
            warnings.append(
                "Could not read OS interface netmask (common on Android 11+ Termux without root); defaulting to /24."
            )
        else:
            raise RuntimeError(
                "Unable to auto-detect local IP/subnet. Ensure you are connected to a network or pass --subnet (e.g., --subnet 192.168.1.0/24)."
            )

        # Safety guard against scanning massive /16 or /8 corporate subnets automatically
        if network.prefixlen < 22 and not allow_large and local_ip:
            narrowed = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
            warnings.append(
                f"Detected large subnet {network} ({network.num_addresses} addresses); "
                f"narrowed to {narrowed} for fast local recon. Pass --allow-large or --subnet to override."
            )
            network = narrowed

    gateway_inferred = False
    if not gateway and network.prefixlen <= 30:
        # Infer standard .1 gateway if OS routing table was restricted (e.g., Android 11+)
        first_host = str(next(network.hosts()))
        gateway = first_host
        gateway_inferred = True

    return {
        "local_ip": local_ip or "Unknown",
        "gateway": gateway or "Unknown",
        "gateway_inferred": gateway_inferred,
        "subnet": str(network),
        "network": network,
        "subnet_source": subnet_source,
        "platform": "Termux (Android)" if is_termux() else platform.system(),
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# ARP Table & Local MAC Lookup
# ---------------------------------------------------------------------------


def get_local_mac(local_ip: Optional[str]) -> Optional[str]:
    """Determine the local machine's MAC address for the active interface."""
    if is_windows() and local_ip:
        rc, out, _ = run_cmd(["ipconfig", "/all"], timeout=4.0)
        if rc == 0 and out:
            blocks = re.split(r"\r?\n(?=\S.*:)", out)
            for block in blocks:
                if local_ip in block:
                    m = re.search(
                        r"([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})",
                        block,
                    )
                    if m:
                        mac = normalize_mac(m.group(1))
                        if mac:
                            return mac
    elif not is_windows() and local_ip:
        rc, out, _ = run_cmd(["ip", "addr", "show"], timeout=3.0)
        if rc == 0 and out:
            blocks = re.split(r"\n(?=\d+:\s)", out)
            for block in blocks:
                if f"inet {local_ip}/" in block:
                    m = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", block)
                    if m:
                        mac = normalize_mac(m.group(1))
                        if mac:
                            return mac

    # Universal stdlib fallback via uuid.getnode()
    node = uuid.getnode()
    # Reject random fallback MACs generated by uuid.getnode() (multicast bit set)
    if (node >> 40) & 0x01 == 0:
        mac_str = ":".join(f"{(node >> shift) & 0xFF:02X}" for shift in range(40, -1, -8))
        return normalize_mac(mac_str)
    return None


def read_arp_table() -> Tuple[Dict[str, str], bool]:
    """
    Read the OS ARP/neighbor cache into {ip: AA:BB:CC:DD:EE:FF}.
    Returns (arp_map, restricted_flag).
    """
    arp_map: Dict[str, str] = {}
    any_source_succeeded = False
    entry_re = re.compile(
        r"(\d{1,3}(?:\.\d{1,3}){3})\b.*?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})"
    )

    if is_windows():
        rc, out, _ = run_cmd(["arp", "-a"], timeout=4.0)
        if rc == 0 and out:
            any_source_succeeded = True
            for line in out.splitlines():
                m = entry_re.search(line)
                if not m:
                    continue
                ip_s, raw_mac = m.group(1), m.group(2)
                mac = normalize_mac(raw_mac)
                if mac:
                    try:
                        ip_obj = ipaddress.IPv4Address(ip_s)
                        if not ip_obj.is_multicast:
                            arp_map[ip_s] = mac
                    except ValueError:
                        pass
        return arp_map, (not any_source_succeeded)

    # Linux / Termux: 1) `ip neigh show`
    rc, out, _ = run_cmd(["ip", "-4", "neigh", "show"], timeout=3.0)
    if rc == 0 and out.strip():
        any_source_succeeded = True
        for line in out.splitlines():
            upper = line.upper()
            if "FAILED" in upper or "INCOMPLETE" in upper:
                continue
            m = re.search(
                r"^(\d{1,3}(?:\.\d{1,3}){3})\s+.*\blladdr\s+([0-9a-fA-F:]{11,17})",
                line.strip(),
            )
            if m:
                mac = normalize_mac(m.group(2))
                if mac:
                    arp_map[m.group(1)] = mac

    # 2) `/proc/net/arp`
    if not arp_map:
        try:
            with open("/proc/net/arp", "r", encoding="utf-8", errors="replace") as fh:
                any_source_succeeded = True
                next(fh, None)
                for line in fh:
                    cols = line.split()
                    if len(cols) >= 4 and cols[2] != "0x0":
                        mac = normalize_mac(cols[3])
                        if mac:
                            arp_map[cols[0]] = mac
        except OSError:
            pass

    # 3) `arp -an` / `arp -a` fallback
    if not arp_map:
        for cmd in (["arp", "-an"], ["arp", "-a"]):
            rc, out, _ = run_cmd(cmd, timeout=3.0)
            if rc == 0 and out.strip():
                any_source_succeeded = True
                for line in out.splitlines():
                    if "incomplete" in line.lower():
                        continue
                    m = entry_re.search(line)
                    if m:
                        mac = normalize_mac(m.group(2))
                        if mac:
                            arp_map[m.group(1)] = mac
                if arp_map:
                    break

    return arp_map, (not any_source_succeeded)


# ---------------------------------------------------------------------------
# Hostname Resolution (Reverse DNS + Unicast mDNS + NetBIOS NBSTAT)
# ---------------------------------------------------------------------------


def _decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    """Decode a DNS wire-format name with RFC 1035 compression support."""
    labels: List[str] = []
    jumped = False
    original_offset = offset
    seen_offsets: Set[int] = set()

    while offset < len(packet):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                original_offset = offset + 2
                jumped = True
            offset = pointer
            continue
        offset += 1
        end = offset + length
        if end > len(packet):
            break
        labels.append(packet[offset:end].decode("utf-8", errors="replace"))
        offset = end

    final_offset = original_offset if jumped else offset
    return ".".join(labels), final_offset


def resolve_mdns_ptr(ip: str, timeout: float = 0.6) -> Optional[str]:
    """Send a unicast mDNS reverse PTR query directly to (ip, 5353) — no root needed."""
    try:
        octets = ip.split(".")
        if len(octets) != 4:
            return None
        qname_parts = list(reversed(octets)) + ["in-addr", "arpa"]
        qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname_parts) + b"\x00"
        # Header: ID=0, Flags=0, QD=1, AN=0, NS=0, AR=0; QTYPE=PTR(12), QCLASS=IN|QU(0x8001)
        query = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + qname + struct.pack("!HH", 12, 0x8001)

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(query, (ip, 5353))
            data, _ = sock.recvfrom(2048)
        finally:
            sock.close()

        if len(data) < 12:
            return None
        _, _, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
        if ancount < 1:
            return None
        offset = 12
        for _ in range(qdcount):
            _, offset = _decode_dns_name(data, offset)
            offset += 4  # QTYPE + QCLASS
        for _ in range(ancount):
            if offset >= len(data):
                break
            _, offset = _decode_dns_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
            offset += 10
            if rtype == 12:  # PTR
                target, _ = _decode_dns_name(data, offset)
                target = sanitize_text(target.rstrip("."), 80)
                if target:
                    return target
            offset += rdlength
    except OSError:
        return None
    return None


def resolve_netbios_name(ip: str, timeout: float = 0.5) -> Optional[str]:
    """Query NetBIOS Node Status (UDP 137) to recover Windows/Samba hostnames."""
    try:
        # Standard NBSTAT '*' query
        packet = (
            b"\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
            b"\x00\x21\x00\x01"
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(packet, (ip, 137))
            data, _ = sock.recvfrom(1024)
        finally:
            sock.close()

        if len(data) < 57:
            return None
        # Skip 12-byte header and answer name
        offset = 12
        while offset < len(data):
            b = data[offset]
            if b == 0:
                offset += 1
                break
            if (b & 0xC0) == 0xC0:
                offset += 2
                break
            offset += 1 + b
        # Skip Type(2), Class(2), TTL(4), RDLength(2)
        offset += 10
        if offset >= len(data):
            return None
        num_names = data[offset]
        offset += 1
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            raw_name = data[offset : offset + 15]
            suffix = data[offset + 15]
            flags = struct.unpack("!H", data[offset + 16 : offset + 18])[0]
            offset += 18
            is_group = bool(flags & 0x8000)
            if not is_group and suffix in (0x00, 0x20):
                name = sanitize_text(raw_name.decode("ascii", errors="ignore").strip(), 60)
                if name and not name.startswith("__"):
                    return name
    except OSError:
        return None
    return None


def resolve_hostname(ip: str, timeout: float = 0.8) -> str:
    """Resolve local hostname via reverse DNS, unicast mDNS (.local), and NetBIOS."""
    # 1. Reverse DNS (can be slow if DNS server doesn't answer PTR; run briefly)
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        host = sanitize_text(host.rstrip("."), 80)
        if host and host != ip:
            return host
    except (socket.herror, socket.gaierror, OSError):
        pass

    # 2. Unicast mDNS reverse PTR
    mdns_name = resolve_mdns_ptr(ip, timeout=min(timeout, 0.6))
    if mdns_name:
        return mdns_name

    # 3. NetBIOS Node Status
    nb_name = resolve_netbios_name(ip, timeout=min(timeout, 0.5))
    if nb_name:
        return nb_name

    return ""


# ---------------------------------------------------------------------------
# SSDP / UPnP, mDNS Service Browsing & Device Classification
# ---------------------------------------------------------------------------


def _fetch_upnp_description(url: str, timeout: float = 1.0) -> Dict[str, str]:
    """Fetch a local LAN UPnP XML descriptor and extract friendlyName / model / manufacturer."""
    info: Dict[str, str] = {}
    try:
        m_host = re.match(r"^https?://(\d+\.\d+\.\d+\.\d+)(?::\d+)?(/.*)?$", url, re.IGNORECASE)
        if not m_host:
            return info
        ip_obj = ipaddress.IPv4Address(m_host.group(1))
        if not (ip_obj.is_private or ip_obj.is_link_local):
            return info

        req = urllib.request.Request(url, headers={"User-Agent": f"netrecon/{VERSION}"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(32768).decode("utf-8", errors="replace")

        for xml_tag, key in (
            ("friendlyName", "friendly_name"),
            ("modelName", "model"),
            ("manufacturer", "manufacturer"),
            ("modelDescription", "description"),
        ):
            m = re.search(rf"<(?:\w+:)?{xml_tag}\b[^>]*>(.*?)</(?:\w+:)?{xml_tag}>", raw, re.IGNORECASE | re.DOTALL)
            if m:
                val = sanitize_text(html.unescape(m.group(1)), 80)
                if val:
                    info[key] = val
    except Exception:
        return info
    return info


def discover_ssdp(timeout: float = 1.3) -> Dict[str, Dict[str, Any]]:
    """Send an unprivileged SSDP M-SEARCH multicast probe to identify smart TVs, routers, and UPnP gear."""
    results: Dict[str, Dict[str, Any]] = {}
    locations: Dict[str, str] = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(0.25)
        sock.sendto(msg, ("239.255.255.250", 1900))
        deadline = time.perf_counter() + max(0.4, timeout)
        while time.perf_counter() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            src_ip = addr[0]
            text = data.decode("utf-8", errors="replace")
            entry = results.setdefault(src_ip, {"services": []})
            m_srv = re.search(r"^SERVER:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
            if m_srv and not entry.get("server"):
                entry["server"] = sanitize_text(m_srv.group(1), 80)
            m_loc = re.search(r"^LOCATION:\s*(https?://\S+)", text, re.IGNORECASE | re.MULTILINE)
            if m_loc and src_ip not in locations:
                locations[src_ip] = m_loc.group(1).strip()
            if "UPnP" not in entry["services"]:
                entry["services"].append("UPnP")
    except OSError:
        return results
    finally:
        sock.close()

    if locations:
        with ThreadPoolExecutor(max_workers=min(16, len(locations))) as pool:
            futs = {pool.submit(_fetch_upnp_description, url, 1.0): ip for ip, url in locations.items()}
            for fut in as_completed(futs):
                ip = futs[fut]
                try:
                    desc = fut.result()
                except Exception:
                    desc = {}
                if desc:
                    results[ip].update(desc)
    return results


MDNS_SERVICE_QUERIES: List[Tuple[str, str]] = [
    ("_googlecast._tcp.local", "Google Cast"),
    ("_airplay._tcp.local", "AirPlay"),
    ("_raop._tcp.local", "AirPlay Audio"),
    ("_ipp._tcp.local", "IPP Printer"),
    ("_hap._tcp.local", "HomeKit"),
    ("_spotify-connect._tcp.local", "Spotify Connect"),
    ("_smb._tcp.local", "SMB"),
    ("_ssh._tcp.local", "SSH"),
    ("_http._tcp.local", "HTTP"),
]


def _encode_dns_name(name: str) -> bytes:
    parts = [p.encode("utf-8", errors="ignore")[:63] for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _parse_mdns_txt(raw: bytes) -> Dict[str, str]:
    kv: Dict[str, str] = {}
    pos = 0
    n = len(raw)
    while pos < n:
        ln = raw[pos]
        pos += 1
        if ln == 0 or pos + ln > n:
            break
        item = raw[pos : pos + ln].decode("utf-8", errors="replace")
        pos += ln
        if "=" in item:
            k, v = item.split("=", 1)
            kv[k.strip().lower()] = sanitize_text(v.strip(), 80)
    return kv


def discover_mdns_services(timeout: float = 1.2) -> Dict[str, Dict[str, Any]]:
    """Query multicast mDNS (224.0.0.251:5353) for common DNS-SD services (Cast, AirPlay, IPP, HomeKit)."""
    results: Dict[str, Dict[str, Any]] = {}

    # Build a single multi-question mDNS PTR query packet
    q_payload = b"".join(
        _encode_dns_name(svc) + struct.pack("!HH", 12, 0x8001)  # PTR, IN + QU bit
        for svc, _ in MDNS_SERVICE_QUERIES
    )
    query = struct.pack("!HHHHHH", 0, 0, len(MDNS_SERVICE_QUERIES), 0, 0, 0) + q_payload
    svc_label_map = {svc.lower(): label for svc, label in MDNS_SERVICE_QUERIES}

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(0.25)
        sock.sendto(query, ("224.0.0.251", 5353))
        deadline = time.perf_counter() + max(0.4, timeout)

        while time.perf_counter() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue

            src_ip = addr[0]
            _, _, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
            offset = 12
            try:
                for _ in range(qdcount):
                    _, offset = _decode_dns_name(data, offset)
                    offset += 4
            except Exception:
                continue

            total_rr = ancount + nscount + arcount
            pkt_ips: List[str] = []
            pkt_hostname = ""
            pkt_friendly = ""
            pkt_model = ""
            pkt_services: List[str] = []

            for _ in range(total_rr):
                if offset >= len(data):
                    break
                try:
                    rr_name, offset = _decode_dns_name(data, offset)
                except Exception:
                    break
                if offset + 10 > len(data):
                    break
                rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
                offset += 10
                rdata_start = offset
                rdata_end = offset + rdlen
                if rdata_end > len(data):
                    break

                rr_low = rr_name.rstrip(".").lower()
                for svc_key, label in svc_label_map.items():
                    if svc_key in rr_low and label not in pkt_services:
                        pkt_services.append(label)

                if rtype == 1 and rdlen == 4:  # A record
                    ip_s = socket.inet_ntoa(data[rdata_start:rdata_end])
                    if ip_s not in pkt_ips:
                        pkt_ips.append(ip_s)
                    if rr_low.endswith(".local") and not pkt_hostname:
                        pkt_hostname = sanitize_text(rr_name.rstrip("."), 80)
                elif rtype == 12:  # PTR
                    try:
                        ptr_target, _ = _decode_dns_name(data, rdata_start)
                        # Extract instance display name before ._service
                        inst = ptr_target.split("._", 1)[0].strip(".")
                        if inst and not pkt_friendly and not inst.startswith("_"):
                            pkt_friendly = sanitize_text(inst, 80)
                    except Exception:
                        pass
                elif rtype == 33 and rdlen > 6:  # SRV
                    try:
                        srv_target, _ = _decode_dns_name(data, rdata_start + 6)
                        srv_clean = sanitize_text(srv_target.rstrip("."), 80)
                        if srv_clean and not pkt_hostname:
                            pkt_hostname = srv_clean
                    except Exception:
                        pass
                elif rtype == 16:  # TXT
                    kv = _parse_mdns_txt(data[rdata_start:rdata_end])
                    if kv.get("fn"):
                        pkt_friendly = kv["fn"]
                    elif kv.get("ty") and not pkt_friendly:
                        pkt_friendly = kv["ty"]
                    if kv.get("md"):
                        pkt_model = kv["md"]
                    elif kv.get("model") and not pkt_model:
                        pkt_model = kv["model"]

                offset = rdata_end

            target_ips = pkt_ips or [src_ip]
            for tip in target_ips:
                entry = results.setdefault(tip, {"services": []})
                if pkt_friendly and (not entry.get("friendly_name") or len(pkt_friendly) > len(entry["friendly_name"])):
                    entry["friendly_name"] = pkt_friendly
                if pkt_model and not entry.get("model"):
                    entry["model"] = pkt_model
                if pkt_hostname and not entry.get("hostname"):
                    entry["hostname"] = pkt_hostname
                for s in pkt_services:
                    if s not in entry["services"]:
                        entry["services"].append(s)
    except OSError:
        return results
    finally:
        sock.close()

    return results


def classify_device(host: Dict[str, Any]) -> str:
    """Classify a discovered host into a semantic device category based on passive + active signals."""
    if host.get("is_gateway"):
        return "router"

    blob = " ".join(
        [
            str(host.get("hostname", "")),
            str(host.get("friendly_name", "")),
            str(host.get("model", "")),
            str(host.get("vendor", "")),
            " ".join(host.get("services", [])),
            " ".join(str(p.get("banner", "")) for p in host.get("ports", [])),
        ]
    ).lower()
    ports = {int(p["port"]) for p in host.get("ports", []) if isinstance(p, dict) and "port" in p}

    if any(k in blob for k in ("eero", "ubiquiti", "unifi", "netgear", "tp-link", "mikrotik", "linksys", "arris", "router", "gateway", "access point")):
        return "router"
    if any(k in blob for k in ("steamdeck", "steam deck", "nintendo", "playstation", "xbox", "switch")):
        return "console"
    if any(k in blob for k in ("vizio", "roku", "smart tv", "bravia", "webos", "fire tv", "apple tv", "chromecast", "shield tv", "android tv", "tizen")):
        return "tv"
    if any(k in blob for k in ("nest mini", "nest hub", "nest audio", "google home", "homepod", "sonos", "echo", "speaker", "soundbar")):
        return "speaker"
    if any(k in blob for k in ("printer", "ipp printer", "brother", "epson", "canon", "kyocera", "laserjet", "officejet")) or (ports & {631, 9100}):
        return "printer"
    if any(k in blob for k in ("espressif", "ge lighting", "tuya", "shelly", "philips hue", "wyze", "ring", "wemo", "kasa", "ecobee", "homekit", "nest", "thermostat", "bulb", "plug", "camera", "hikvision", "dahua", "reolink", "amcrest", "gaoshengda", "smart")):
        return "iot"
    if "google cast" in blob or (8008 in ports or 8009 in ports):
        return "speaker"
    if any(k in blob for k in ("android", "iphone", "ipad", "pixel", "galaxy", "oneplus", "xiaomi", "huawei")) or 62078 in ports:
        return "mobile"
    if any(k in blob for k in ("synology", "qnap", "proxmox", "vmware", "esxi", "raspberry", "ubuntu", "debian", "truenas", "unraid")):
        return "server"
    if host.get("is_local") or (ports & {139, 445, 3389, 5985}) or any(k in blob for k in ("intel", "rivet", "realtek", "dell", "lenovo", "microsoft", "gigabyte", "msi", "asustek", "macbook", "imac", "desktop", "laptop", "windows")):
        return "pc"
    if "private / randomized mac" in blob:
        return "mobile"
    return "unknown"


# ---------------------------------------------------------------------------
# Persistent Device Metadata (Labels, Trusted Tags, Notes) & Deep Host Scan
# ---------------------------------------------------------------------------


def get_device_key(mac: Optional[str], ip: Optional[str]) -> str:
    norm = normalize_mac(mac)
    if norm:
        return norm
    return f"ip:{ip or 'unknown'}"


def load_device_metadata(devices_path: Path) -> Dict[str, Dict[str, Any]]:
    if not devices_path.is_file():
        return {}
    try:
        with devices_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return {str(k): v for k, v in data.items() if isinstance(v, dict)}
    except (OSError, json.JSONDecodeError):
        return {}
    return {}


def save_device_metadata(devices_path: Path, metadata: Dict[str, Dict[str, Any]]) -> None:
    devices_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".netrecon_dev_", suffix=".tmp", dir=str(devices_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(metadata, fh, indent=2, sort_keys=True)
        os.replace(tmp_path, devices_path)
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def deep_scan_host(
    ip: str,
    ports: Optional[List[int]] = None,
    timeout: float = 0.65,
    workers: int = 48,
) -> List[Dict[str, Any]]:
    """Run an on-demand concurrent Top-100 port & banner scan against a single LAN host."""
    target_ports = sorted(set(ports if ports is not None else TOP_100_PORTS))
    found: List[Dict[str, Any]] = []
    lock = threading.Lock()

    def _probe(port: int) -> None:
        res = grab_service_banner(ip, port, timeout=timeout)
        if res is not None:
            with lock:
                found.append(res)

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(target_ports)))) as pool:
        futs = [pool.submit(_probe, p) for p in target_ports]
        for f in as_completed(futs):
            f.result()

    found.sort(key=lambda p: int(p["port"]))
    return found


# ---------------------------------------------------------------------------
# Fast Concurrent Host Discovery (No Root Required)
# ---------------------------------------------------------------------------


_WIN_ICMP_LOCK = threading.Lock()
_WIN_ICMP_FUNCS: Optional[Tuple[Any, Any, Any]] = None
_WIN_ICMP_INIT = False


def _get_windows_icmp_funcs() -> Optional[Tuple[Any, Any, Any]]:
    """Lazily bind unprivileged Windows iphlpapi.dll IcmpSendEcho functions."""
    global _WIN_ICMP_FUNCS, _WIN_ICMP_INIT
    if _WIN_ICMP_INIT:
        return _WIN_ICMP_FUNCS
    with _WIN_ICMP_LOCK:
        if _WIN_ICMP_INIT:
            return _WIN_ICMP_FUNCS
        _WIN_ICMP_INIT = True
        if not is_windows():
            return None
        try:
            iphlpapi = ctypes.windll.iphlpapi  # type: ignore[attr-defined]
            icmp_create = iphlpapi.IcmpCreateFile
            icmp_create.argtypes = []
            icmp_create.restype = ctypes.c_void_p

            icmp_close = iphlpapi.IcmpCloseHandle
            icmp_close.argtypes = [ctypes.c_void_p]
            icmp_close.restype = ctypes.c_bool

            icmp_send = iphlpapi.IcmpSendEcho
            icmp_send.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.c_uint16,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
            ]
            icmp_send.restype = ctypes.c_uint32

            # Smoke test opening & closing a handle
            test_h = icmp_create()
            if test_h and test_h != ctypes.c_void_p(-1).value:
                icmp_close(test_h)
                _WIN_ICMP_FUNCS = (icmp_create, icmp_close, icmp_send)
        except Exception:
            _WIN_ICMP_FUNCS = None
        return _WIN_ICMP_FUNCS


def _ping_windows_icmp(ip: str, timeout: float = 1.0) -> Optional[Tuple[bool, Optional[float]]]:
    """Fast zero-subprocess Windows ICMP echo via iphlpapi.IcmpSendEcho (no admin required)."""
    funcs = _get_windows_icmp_funcs()
    if funcs is None:
        return None
    icmp_create, icmp_close, icmp_send = funcs
    try:
        dest_addr = struct.unpack("<I", socket.inet_aton(ip))[0]
    except OSError:
        return (False, None)

    handle = icmp_create()
    if not handle or handle == ctypes.c_void_p(-1).value:
        return None

    payload = b"netrecon_ping_01"
    reply_buf = ctypes.create_string_buffer(1024)
    timeout_ms = max(150, int(timeout * 1000))
    start = time.perf_counter()
    try:
        count = icmp_send(
            handle,
            dest_addr,
            payload,
            len(payload),
            None,
            reply_buf,
            len(reply_buf),
            timeout_ms,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if count > 0:
            reply_addr, status, rtt_ms = struct.unpack_from("<III", reply_buf.raw, 0)
            if status == 0 and reply_addr == dest_addr:
                rtt = float(rtt_ms) if rtt_ms > 0 else round(elapsed_ms, 1)
                return (True, round(rtt, 1))
        return (False, None)
    except Exception:
        return None
    finally:
        try:
            icmp_close(handle)
        except Exception:
            pass


def ping_host(ip: str, timeout: float = 1.0) -> Tuple[bool, Optional[float]]:
    """Ping a host without requiring root privileges (native Win32 ICMP or OS ping)."""
    if is_windows():
        native = _ping_windows_icmp(ip, timeout=timeout)
        if native is not None:
            return native

    start = time.perf_counter()
    if is_windows():
        timeout_ms = max(200, int(timeout * 1000))
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        timeout_s = max(1, int(math.ceil(timeout)))
        cmd = ["ping", "-c", "1", "-W", str(timeout_s), ip]

    rc, out, _ = run_cmd(cmd, timeout=max(2.0, timeout + 1.5))
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    if rc != 0 or not out:
        return False, None

    # Critical Windows check: Windows `ping` exits 0 on "Destination host unreachable"!
    # Require a valid TTL token in the reply output.
    if not re.search(r"\bTTL\s*=\s*\d+", out, re.IGNORECASE):
        return False, None

    # Extract reported RTT if present for higher accuracy
    m_rtt = re.search(r"time\s*[=<]\s*([\d.]+)\s*ms", out, re.IGNORECASE)
    if m_rtt:
        try:
            return True, round(float(m_rtt.group(1)), 1)
        except ValueError:
            pass
    return True, round(elapsed_ms, 1)


def tcp_probe_host(
    ip: str,
    probe_ports: List[int] = DISCOVERY_TCP_PORTS,
    timeout: float = 0.28,
) -> Tuple[bool, Optional[float]]:
    """
    Probe a host concurrently across multiple TCP ports using non-blocking sockets + select().
    Both a successful handshake AND an active TCP RST (ECONNREFUSED) confirm the host is live.
    """
    refused_errnos = {errno.ECONNREFUSED, 10061}  # 10061 = WSAECONNREFUSED on Windows
    in_progress_errnos = {
        errno.EINPROGRESS,
        errno.EWOULDBLOCK,
        errno.EALREADY,
        10035,  # WSAEWOULDBLOCK
        10036,  # WSAEINPROGRESS
        10022,  # WSAEINVAL
    }

    pending: List[socket.socket] = []
    start = time.perf_counter()
    try:
        for port in probe_ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setblocking(False)
            try:
                err = sock.connect_ex((ip, port))
            except OSError:
                sock.close()
                continue
            if err == 0 or err in refused_errnos:
                sock.close()
                elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
                return True, elapsed_ms
            if err in in_progress_errnos:
                pending.append(sock)
            else:
                sock.close()

        deadline = start + max(0.12, timeout)
        while pending:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            try:
                _, writable, exceptional = select.select([], pending, pending, remaining)
            except (OSError, ValueError):
                break
            ready = set(writable) | set(exceptional)
            if not ready:
                break
            for sock in ready:
                try:
                    so_err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                except OSError:
                    so_err = -1
                if so_err == 0 or so_err in refused_errnos:
                    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
                    return True, elapsed_ms
                pending.remove(sock)
                sock.close()
        return False, None
    finally:
        for sock in pending:
            try:
                sock.close()
            except OSError:
                pass


def discover_hosts(
    network: ipaddress.IPv4Network,
    local_ip: str,
    timeout: float = 1.0,
    workers: int = 64,
    progress_cb: Optional[Callable[[int, int, str, Optional[Dict[str, Any]]], None]] = None,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, str], bool]:
    """
    Fast two-stage host discovery:
    1. High-concurrency ICMP sweep (triggers kernel L2 ARP resolution for every host on local LAN).
    2. OS ARP/neighbor cache harvest + parallel non-blocking TCP probes where needed.
    Returns (discovered_map, arp_table, arp_restricted).
    """
    targets = [str(ip) for ip in network.hosts()]
    if not targets:
        targets = [str(network.network_address)]

    native_win_icmp = is_windows() and (_get_windows_icmp_funcs() is not None)
    has_icmp = native_win_icmp or (shutil.which("ping") is not None)
    total = len(targets)

    # For large subnets (/22 etc.), use crisp LAN-tuned timeouts & higher ICMP concurrency
    icmp_timeout = min(timeout, 0.65) if total > 256 else timeout
    tcp_timeout = min(0.28, max(0.15, timeout * 0.35))

    try:
        local_in_net = (
            local_ip != "Unknown" and ipaddress.IPv4Address(local_ip) in network
        )
    except ValueError:
        local_in_net = False

    discovered: Dict[str, Dict[str, Any]] = {}
    lock = threading.Lock()
    completed = 0

    # Stage 1: ICMP Sweep (populates OS ARP cache on directly-attached LANs)
    if has_icmp:
        if native_win_icmp:
            icmp_workers = max(workers, min(256, total))
        else:
            icmp_workers = min(max(workers, 96 if total > 256 else workers), 128, total)

        def _icmp_one(ip: str) -> Optional[Tuple[str, float, str]]:
            if ip == local_ip:
                return (ip, 0.1, "LOCAL")
            alive, rtt = ping_host(ip, timeout=icmp_timeout)
            if alive:
                return (ip, rtt if rtt is not None else 0.0, "ICMP")
            return None

        with ThreadPoolExecutor(max_workers=max(1, icmp_workers)) as pool:
            future_map = {pool.submit(_icmp_one, ip): ip for ip in targets}
            for fut in as_completed(future_map):
                ip = future_map[fut]
                try:
                    res = fut.result()
                except Exception:
                    res = None
                with lock:
                    completed += 1
                    new_entry: Optional[Dict[str, Any]] = None
                    if res:
                        r_ip, rtt_ms, method = res
                        new_entry = {
                            "ip": r_ip,
                            "latency_ms": rtt_ms,
                            "discovery": method,
                        }
                        discovered[r_ip] = new_entry
                    if progress_cb:
                        progress_cb(completed, total, ip, new_entry)

    # Stage 2: Read OS ARP/neighbor cache right after ICMP sweep
    arp_table, arp_restricted = read_arp_table()

    arp_only_ips: List[str] = []
    for arp_ip in arp_table:
        try:
            ip_obj = ipaddress.IPv4Address(arp_ip)
        except ValueError:
            continue
        if ip_obj in network and ip_obj != network.network_address and ip_obj != network.broadcast_address:
            if arp_ip not in discovered:
                arp_only_ips.append(arp_ip)

    # Stage 3: Fast parallel non-blocking TCP probes
    # - Small subnets (<=256), restricted ARP (Android 11+ Termux), routed subnets, or no ICMP:
    #   probe all remaining IPs (~1s for /24).
    # - Large local L2 subnets (>256, e.g. /22) with readable ARP:
    #   ICMP already triggered L2 ARP for every live host, so only TCP-probe ARP-only hosts
    #   (catching RTT / verifying firewalled hosts without wasting time on ~1,000 dead IPs).
    if (not has_icmp) or arp_restricted or (not local_in_net) or (total <= 256):
        tcp_targets = [ip for ip in targets if ip not in discovered and ip != local_ip]
    else:
        tcp_targets = arp_only_ips

    if tcp_targets:
        tcp_workers = max(1, min(workers, 64, len(tcp_targets)))
        tcp_done = 0
        tcp_total = len(tcp_targets)

        def _tcp_one(ip: str) -> Optional[Tuple[str, float, str]]:
            alive, rtt = tcp_probe_host(ip, timeout=tcp_timeout)
            if alive:
                return (ip, rtt if rtt is not None else 0.0, "TCP")
            return None

        with ThreadPoolExecutor(max_workers=tcp_workers) as pool:
            future_map = {pool.submit(_tcp_one, ip): ip for ip in tcp_targets}
            for fut in as_completed(future_map):
                ip = future_map[fut]
                try:
                    res = fut.result()
                except Exception:
                    res = None
                with lock:
                    tcp_done += 1
                    new_entry = None
                    if res:
                        r_ip, rtt_ms, method = res
                        new_entry = {
                            "ip": r_ip,
                            "latency_ms": rtt_ms,
                            "discovery": method,
                        }
                        discovered[r_ip] = new_entry
                    if progress_cb and (not has_icmp or new_entry is not None or tcp_done == tcp_total):
                        progress_cb(
                            tcp_done if not has_icmp else total,
                            tcp_total if not has_icmp else total,
                            ip,
                            new_entry,
                        )

        # Re-read ARP table if TCP probes discovered extra hosts
        if not arp_restricted:
            fresh_arp, _ = read_arp_table()
            arp_table.update(fresh_arp)

    return discovered, arp_table, arp_restricted


# ---------------------------------------------------------------------------
# Targeted Port Scanner & Banner / HTTP Title Grabber
# ---------------------------------------------------------------------------


def _read_der_tlv(data: bytes, pos: int) -> Optional[Tuple[int, int, int, int]]:
    """Parse a single ASN.1 DER TLV at pos -> (tag, val_start, val_end, next_pos)."""
    n = len(data)
    if pos >= n:
        return None
    tag = data[pos]
    pos += 1
    if pos >= n:
        return None
    length = data[pos]
    pos += 1
    if length & 0x80:
        num_bytes = length & 0x7F
        if num_bytes == 0 or num_bytes > 4 or pos + num_bytes > n:
            return None
        length = int.from_bytes(data[pos : pos + num_bytes], "big")
        pos += num_bytes
    val_start = pos
    val_end = pos + length
    if val_end > n:
        return None
    return tag, val_start, val_end, val_end


def _parse_der_cert_info(der_bytes: Optional[bytes]) -> str:
    """
    Pure-Python X.509 DER certificate inspector (zero external dependencies).
    Extracts Subject CN, Organization (O), and SubjectAltName DNS names even under CERT_NONE.
    """
    if not der_bytes or len(der_bytes) < 32:
        return ""
    try:
        # Walk DER tree collecting OID -> string values for CN (2.5.4.3), O (2.5.4.10), and SAN (2.5.29.17)
        cns: List[str] = []
        orgs: List[str] = []
        sans: List[str] = []

        oid_cn = b"\x55\x04\x03"
        oid_org = b"\x55\x04\x0a"
        oid_san = b"\x55\x1d\x11"
        string_tags = {0x0C, 0x13, 0x16, 0x14, 0x1E}  # UTF8, Printable, IA5, T61, BMP

        def _decode_str(tag: int, raw: bytes) -> str:
            if tag == 0x1E:
                return sanitize_text(raw.decode("utf-16-be", errors="replace"), 80)
            return sanitize_text(raw.decode("utf-8", errors="replace"), 80)

        def _walk(buf: bytes, start: int, end: int, depth: int = 0) -> None:
            if depth > 14:
                return
            pos = start
            while pos < end:
                tlv = _read_der_tlv(buf, pos)
                if tlv is None:
                    break
                tag, vs, ve, next_pos = tlv
                # SEQUENCE: check for (OID, value) pair
                if tag == 0x30:
                    first = _read_der_tlv(buf, vs)
                    if first and first[0] == 0x06:
                        oid_val = buf[first[1] : first[2]]
                        second = _read_der_tlv(buf, first[3])
                        if second:
                            s_tag, s_vs, s_ve, _ = second
                            if oid_val == oid_cn and s_tag in string_tags:
                                val = _decode_str(s_tag, buf[s_vs:s_ve])
                                if val and val not in cns:
                                    cns.append(val)
                            elif oid_val == oid_org and s_tag in string_tags:
                                val = _decode_str(s_tag, buf[s_vs:s_ve])
                                if val and val not in orgs:
                                    orgs.append(val)
                            elif oid_val == oid_san:
                                # Extension value may be preceded by critical BOOLEAN
                                ext_tlv = second
                                if s_tag == 0x01:
                                    ext_tlv = _read_der_tlv(buf, second[3])
                                if ext_tlv and ext_tlv[0] == 0x04:
                                    # OCTET STRING wrapping GeneralNames SEQUENCE
                                    gn_seq = _read_der_tlv(buf, ext_tlv[1])
                                    if gn_seq and gn_seq[0] == 0x30:
                                        gpos = gn_seq[1]
                                        while gpos < gn_seq[2]:
                                            gtlv = _read_der_tlv(buf, gpos)
                                            if not gtlv:
                                                break
                                            if gtlv[0] == 0x82:  # dNSName
                                                dns = sanitize_text(
                                                    buf[gtlv[1] : gtlv[2]].decode("ascii", errors="replace"),
                                                    70,
                                                )
                                                if dns and dns not in sans:
                                                    sans.append(dns)
                                            gpos = gtlv[3]
                    _walk(buf, vs, ve, depth + 1)
                elif (tag & 0x20) != 0:  # Constructed (SET, explicit context tags [0]..[3])
                    _walk(buf, vs, ve, depth + 1)
                pos = next_pos

        _walk(der_bytes, 0, len(der_bytes), 0)

        # In X.509 TBSCertificate, Issuer DN comes before Subject DN, so the LAST CN/O is Subject
        subj_cn = cns[-1] if cns else ""
        subj_org = orgs[-1] if orgs else ""

        parts: List[str] = []
        if sans:
            parts.append("SAN=" + ", ".join(sans[:2]))
        if subj_cn and subj_cn not in sans[:2]:
            parts.append(f"CN={subj_cn}")
        if subj_org and subj_org.lower() not in (subj_cn.lower() if subj_cn else ""):
            parts.append(f"O={subj_org}")

        if parts:
            return sanitize_text("TLS: " + " | ".join(parts), 110)
    except Exception:
        return ""
    return ""


def _extract_http_info(raw_bytes: bytes) -> str:
    """Extract HTML <title>, HTTP Server header, or status line from an HTTP response."""
    text = raw_bytes.decode("utf-8", errors="replace")
    header_part, _, body_part = text.partition("\r\n\r\n")
    if not body_part:
        header_part, _, body_part = text.partition("\n\n")

    title = ""
    m_title = re.search(r"<title[^>]*>(.*?)</title>", body_part, re.IGNORECASE | re.DOTALL)
    if m_title:
        title = sanitize_text(html.unescape(m_title.group(1)), 80)

    server = ""
    m_srv = re.search(r"^Server:\s*(.+)$", header_part, re.IGNORECASE | re.MULTILINE)
    if m_srv:
        server = sanitize_text(m_srv.group(1), 50)

    status = ""
    first_line = header_part.splitlines()[0] if header_part.splitlines() else ""
    if first_line.upper().startswith("HTTP/"):
        status = sanitize_text(first_line, 40)

    parts: List[str] = []
    if title:
        parts.append(f'"{title}"')
    if server:
        parts.append(server)
    if not parts and status:
        parts.append(status)
    return " | ".join(parts)


def _strip_telnet_iac(data: bytes) -> bytes:
    """Remove Telnet IAC negotiation bytes (0xFF ...) from initial greeting."""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        if data[i] == 0xFF:
            if i + 1 < n and data[i + 1] in (0xFB, 0xFC, 0xFD, 0xFE):
                i += 3
                continue
            i += 2
            continue
        out.append(data[i])
        i += 1
    return bytes(out)


def _recv_some(sock: socket.socket, max_bytes: int = 4096) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while total < max_bytes:
        try:
            chunk = sock.recv(min(2048, max_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total >= 512 and b"</title>" in b"".join(chunks).lower():
                break
        except socket.timeout:
            break
        except OSError:
            break
    return b"".join(chunks)


def grab_service_banner(ip: str, port: int, timeout: float = 1.2) -> Optional[Dict[str, Any]]:
    """
    Connect to (ip, port) and grab HTTP title, TLS cert CN, SSH/FTP/RTSP/Telnet banner.
    Returns None if port is closed/filtered, or a dict describing the open service.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if sock.connect_ex((ip, port)) != 0:
            return None

        banner = ""
        service = SERVICE_NAMES.get(port, "TCP")

        if port in HTTPS_PORTS:
            cert_info = ""
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=ip) as tls_sock:
                    tls_sock.settimeout(timeout)
                    try:
                        der_cert = tls_sock.getpeercert(binary_form=True)
                        cert_info = _parse_der_cert_info(der_cert)
                    except Exception:
                        cert_info = ""
                    req = (
                        f"GET / HTTP/1.0\r\nHost: {ip}\r\n"
                        f"User-Agent: netrecon/{VERSION}\r\nConnection: close\r\n\r\n"
                    ).encode("ascii")
                    tls_sock.sendall(req)
                    raw = _recv_some(tls_sock, 8192)
                    http_info = _extract_http_info(raw)
                    if http_info and cert_info:
                        banner = sanitize_text(f"{http_info} | {cert_info}", 120)
                    else:
                        banner = http_info or cert_info or "TLS/SSL active"
            except (ssl.SSLError, OSError):
                banner = cert_info or "TLS/SSL active"

        elif port in HTTP_PORTS:
            try:
                req = (
                    f"GET / HTTP/1.0\r\nHost: {ip}\r\n"
                    f"User-Agent: netrecon/{VERSION}\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                sock.sendall(req)
                raw = _recv_some(sock, 8192)
                banner = _extract_http_info(raw)
            except OSError:
                pass

        elif port == 554:  # RTSP
            try:
                req = f"OPTIONS rtsp://{ip}:554/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode("ascii")
                sock.sendall(req)
                raw = _recv_some(sock, 1024)
                text = raw.decode("utf-8", errors="replace")
                m_srv = re.search(r"^Server:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
                if m_srv:
                    banner = sanitize_text(m_srv.group(1), 80)
                elif text.splitlines():
                    banner = sanitize_text(text.splitlines()[0], 80)
            except OSError:
                pass

        elif port in (21, 22, 23, 25, 110, 143, 5900):
            try:
                sock.settimeout(min(timeout, 1.0))
                raw = sock.recv(512)
                if port == 23:
                    raw = _strip_telnet_iac(raw)
                text = raw.decode("utf-8", errors="replace")
                first_line = next((ln for ln in text.splitlines() if ln.strip()), "")
                banner = sanitize_text(first_line, 100)
            except OSError:
                pass

        elif port not in (53, 139, 445, 3389):
            # Brief passive banner read for custom ports
            try:
                sock.settimeout(min(timeout, 0.5))
                raw = sock.recv(256)
                if raw:
                    banner = sanitize_text(raw.decode("utf-8", errors="replace"), 100)
            except OSError:
                pass

        return {
            "port": port,
            "service": service,
            "banner": banner,
            "is_new": False,
        }
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# History Persistence & Diff Engine
# ---------------------------------------------------------------------------


def load_history(history_path: Path) -> List[Dict[str, Any]]:
    """Load previous scan records from scan_history.json."""
    if not history_path.is_file():
        return []
    try:
        with history_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("scans"), list):
            return data["scans"]
    except (OSError, json.JSONDecodeError):
        return []
    return []


def save_history(history_path: Path, scan_record: Dict[str, Any], max_entries: int = 25) -> None:
    """Atomically append the latest scan record to scan_history.json."""
    scans = load_history(history_path)
    scans.append(scan_record)
    if len(scans) > max_entries:
        scans = scans[-max_entries:]

    payload = {
        "schema_version": 1,
        "updated_at": scan_record["timestamp"],
        "scans": scans,
    }
    history_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=".netrecon_hist_",
        suffix=".tmp",
        dir=str(history_path.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        os.replace(tmp_path, history_path)
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def compute_diff(
    current_hosts: List[Dict[str, Any]],
    previous_scans: List[Dict[str, Any]],
    subnet: str,
) -> Dict[str, Any]:
    """
    Compare current scan hosts against the most recent prior scan (matching subnet if available).
    Marks host['is_new_mac'], host['is_new_host'], host['new_ports'], and port['is_new'].
    """
    prev_scan: Optional[Dict[str, Any]] = None
    for rec in reversed(previous_scans):
        if rec.get("subnet") == subnet:
            prev_scan = rec
            break
    if prev_scan is None and previous_scans:
        prev_scan = previous_scans[-1]

    if not prev_scan:
        return {
            "has_baseline": False,
            "previous_timestamp": None,
            "new_macs": [],
            "new_hosts": [],
            "new_ports": [],
            "offline_hosts": [],
        }

    prev_hosts = prev_scan.get("hosts", [])
    prev_by_mac: Dict[str, Dict[str, Any]] = {}
    prev_by_ip: Dict[str, Dict[str, Any]] = {}
    prev_macs: Set[str] = set()

    for ph in prev_hosts:
        pmac = normalize_mac(ph.get("mac"))
        pip = ph.get("ip")
        if pmac:
            prev_macs.add(pmac)
            prev_by_mac[pmac] = ph
        if pip:
            prev_by_ip[pip] = ph

    new_macs: List[Dict[str, Any]] = []
    new_hosts: List[Dict[str, Any]] = []
    new_ports_summary: List[Dict[str, Any]] = []

    current_macs: Set[str] = set()
    current_ips: Set[str] = set()

    for host in current_hosts:
        ip = host["ip"]
        mac = normalize_mac(host.get("mac"))
        current_ips.add(ip)
        if mac:
            current_macs.add(mac)

        matched_prev: Optional[Dict[str, Any]] = None
        if mac and mac in prev_by_mac:
            matched_prev = prev_by_mac[mac]
        elif not mac and ip in prev_by_ip:
            matched_prev = prev_by_ip[ip]

        if mac and mac not in prev_macs:
            host["is_new_mac"] = True
            new_macs.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "vendor": host.get("vendor", "Unknown"),
                    "hostname": host.get("hostname", ""),
                }
            )
        elif not mac and ip not in prev_by_ip:
            host["is_new_host"] = True
            new_hosts.append(
                {
                    "ip": ip,
                    "hostname": host.get("hostname", ""),
                }
            )

        if matched_prev is not None:
            prev_port_nums = {
                int(p["port"])
                for p in matched_prev.get("ports", [])
                if isinstance(p, dict) and "port" in p
            }
            host_new_ports: List[int] = []
            for p_obj in host.get("ports", []):
                pnum = int(p_obj["port"])
                if pnum not in prev_port_nums:
                    p_obj["is_new"] = True
                    host_new_ports.append(pnum)
                    new_ports_summary.append(
                        {
                            "ip": ip,
                            "mac": mac or "N/A",
                            "hostname": host.get("hostname", ""),
                            "port": pnum,
                            "service": p_obj.get("service", "TCP"),
                            "banner": p_obj.get("banner", ""),
                        }
                    )
            host["new_ports"] = host_new_ports

    offline_hosts: List[Dict[str, Any]] = []
    for ph in prev_hosts:
        pmac = normalize_mac(ph.get("mac"))
        pip = ph.get("ip")
        still_here = (pmac in current_macs) if pmac else (pip in current_ips)
        if not still_here:
            offline_hosts.append(
                {
                    "ip": pip,
                    "mac": pmac or "N/A",
                    "hostname": ph.get("hostname", ""),
                    "vendor": ph.get("vendor", "Unknown"),
                }
            )

    return {
        "has_baseline": True,
        "previous_timestamp": prev_scan.get("timestamp"),
        "new_macs": new_macs,
        "new_hosts": new_hosts,
        "new_ports": new_ports_summary,
        "offline_hosts": offline_hosts,
    }


# ---------------------------------------------------------------------------
# Full Scan Orchestrator
# ---------------------------------------------------------------------------


def run_scan(
    subnet_override: Optional[str] = None,
    ports: Optional[List[int]] = None,
    skip_ports: bool = False,
    timeout: float = 1.0,
    workers: int = 64,
    history_path: Path = Path("scan_history.json"),
    devices_path: Optional[Path] = None,
    oui_file: Optional[str] = None,
    allow_large: bool = False,
    status_cb: Optional[Callable[[str, int, int, str], None]] = None,
    live_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Execute end-to-end discovery, fingerprinting, port/banner scanning, and history diffing."""
    t_start = time.perf_counter()
    target_ports = [] if skip_ports else (ports if ports is not None else list(DEFAULT_PORTS))
    dev_meta_path = devices_path if devices_path is not None else history_path.parent / "devices.json"
    device_meta = load_device_metadata(dev_meta_path)

    if status_cb:
        status_cb("detect", 0, 1, "Detecting active interface and subnet...")

    ctx = detect_network_context(subnet_override=subnet_override, allow_large=allow_large)
    network: ipaddress.IPv4Network = ctx["network"]
    local_ip: str = ctx["local_ip"]
    gateway: str = ctx["gateway"]
    warnings: List[str] = list(ctx["warnings"])

    oui_db = OUIDatabase(extra_file=oui_file)

    live_preview: Dict[str, Dict[str, Any]] = {}

    def _emit_live(phase: str, done: int, total: int, msg: str, hosts_list: Optional[List[Dict[str, Any]]] = None) -> None:
        if status_cb:
            status_cb(phase, done, total, msg)
        if live_cb:
            snapshot_hosts = (
                hosts_list
                if hosts_list is not None
                else sorted(live_preview.values(), key=lambda x: ipaddress.IPv4Address(x["ip"]))
            )
            live_cb(
                {
                    "phase": phase,
                    "done": done,
                    "total": total,
                    "message": msg,
                    "subnet": ctx["subnet"],
                    "local_ip": local_ip,
                    "gateway": gateway,
                    "hosts": snapshot_hosts,
                }
            )

    # Phase 1: Fast Concurrent Host Discovery
    def _disc_cb(done: int, total: int, cur_ip: str, new_entry: Optional[Dict[str, Any]]) -> None:
        if new_entry is not None:
            ip = new_entry["ip"]
            live_preview[ip] = {
                "ip": ip,
                "hostname": "",
                "mac": "",
                "vendor": "...",
                "latency_ms": new_entry.get("latency_ms"),
                "discovery": new_entry.get("discovery", "PROBE"),
                "is_local": ip == local_ip,
                "is_gateway": ip == gateway,
                "ports": [],
                "is_new_mac": False,
                "is_new_host": False,
                "new_ports": [],
            }
        if new_entry is not None or done % 8 == 0 or done == total:
            _emit_live("discover", done, total, f"Probing {cur_ip}")

    live_map, arp_table, arp_restricted = discover_hosts(
        network=network,
        local_ip=local_ip,
        timeout=timeout,
        workers=workers,
        progress_cb=_disc_cb,
    )

    # Phase 2: Harvest Any Extra L2 Neighbors in Subnet from ARP Cache
    _emit_live("arp", 0, 1, "Mapping local ARP/neighbor cache...")

    if arp_restricted:
        warnings.append(
            "OS ARP/neighbor cache was unreadable (normal on Android 11+ Termux without root); MAC/vendor info may be unavailable."
        )

    for arp_ip, arp_mac in arp_table.items():
        try:
            ip_obj = ipaddress.IPv4Address(arp_ip)
        except ValueError:
            continue
        if ip_obj in network and ip_obj != network.network_address and ip_obj != network.broadcast_address:
            if arp_ip not in live_map:
                live_map[arp_ip] = {
                    "ip": arp_ip,
                    "latency_ms": None,
                    "discovery": "ARP",
                }

    # Ensure our own host is included if inside target subnet
    try:
        if local_ip != "Unknown" and ipaddress.IPv4Address(local_ip) in network:
            if local_ip not in live_map:
                live_map[local_ip] = {
                    "ip": local_ip,
                    "latency_ms": 0.1,
                    "discovery": "LOCAL",
                }
    except ValueError:
        pass

    local_mac = get_local_mac(local_ip if local_ip != "Unknown" else None)

    sorted_ips = sorted(live_map.keys(), key=lambda x: ipaddress.IPv4Address(x))
    hosts: List[Dict[str, Any]] = []
    for ip in sorted_ips:
        entry = live_map[ip]
        mac = local_mac if ip == local_ip else arp_table.get(ip)
        vendor = oui_db.lookup(mac) if mac else ("Restricted" if arp_restricted else "Unknown")
        dkey = get_device_key(mac, ip)
        meta = device_meta.get(dkey, {})
        hosts.append(
            {
                "ip": ip,
                "hostname": "",
                "friendly_name": "",
                "model": "",
                "services": [],
                "device_type": "unknown",
                "device_key": dkey,
                "label": sanitize_text(str(meta.get("label", "")), 64),
                "trusted": bool(meta.get("trusted", False)),
                "notes": sanitize_text(str(meta.get("notes", "")), 240),
                "mac": mac or "",
                "vendor": vendor,
                "latency_ms": entry.get("latency_ms"),
                "discovery": entry.get("discovery", "PROBE"),
                "is_local": ip == local_ip,
                "is_gateway": ip == gateway,
                "ports": [],
                "is_new_mac": False,
                "is_new_host": False,
                "new_ports": [],
            }
        )

    _emit_live("arp", 1, 1, f"Mapped {len(hosts)} live hosts", hosts_list=hosts)

    # Phase 3: Concurrent Hostname Resolution + SSDP/UPnP & mDNS Service Browsing
    if hosts:
        host_done = 0
        host_total = len(hosts)
        h_lock = threading.Lock()
        ssdp_info: Dict[str, Dict[str, Any]] = {}
        mdns_info: Dict[str, Dict[str, Any]] = {}

        def _resolve_one(h: Dict[str, Any]) -> None:
            nonlocal host_done
            if h["is_local"]:
                try:
                    h["hostname"] = sanitize_text(socket.gethostname(), 80)
                except OSError:
                    h["hostname"] = ""
            if not h["hostname"]:
                h["hostname"] = resolve_hostname(h["ip"], timeout=min(timeout, 0.8))
            with h_lock:
                host_done += 1
                _emit_live("fingerprint", host_done, host_total, f"Fingerprinting {h['ip']}", hosts_list=hosts)

        with ThreadPoolExecutor(max_workers=max(3, min(workers, len(hosts) + 2))) as pool:
            ssdp_fut = pool.submit(discover_ssdp, min(1.3, max(0.7, timeout)))
            mdns_fut = pool.submit(discover_mdns_services, min(1.2, max(0.7, timeout)))
            futs = [pool.submit(_resolve_one, h) for h in hosts]
            for f in as_completed(futs):
                f.result()
            try:
                ssdp_info = ssdp_fut.result()
            except Exception:
                ssdp_info = {}
            try:
                mdns_info = mdns_fut.result()
            except Exception:
                mdns_info = {}

        for h in hosts:
            ip = h["ip"]
            merged_services: List[str] = []
            for src_map in (mdns_info, ssdp_info):
                info = src_map.get(ip)
                if not info:
                    continue
                if info.get("friendly_name") and not h["friendly_name"]:
                    h["friendly_name"] = info["friendly_name"]
                if info.get("model") and not h["model"]:
                    h["model"] = info["model"]
                if info.get("hostname") and not h["hostname"]:
                    h["hostname"] = info["hostname"]
                for svc in info.get("services", []):
                    if svc not in merged_services:
                        merged_services.append(svc)
            h["services"] = merged_services
            if not h["hostname"] and h["friendly_name"]:
                h["hostname"] = h["friendly_name"]

    # Phase 4: Targeted Port Scanning & Banner Grabbing
    if hosts and target_ports:
        tasks: List[Tuple[Dict[str, Any], int]] = [
            (h, p) for h in hosts for p in target_ports
        ]
        total_probes = len(tasks)
        done_probes = 0
        p_lock = threading.Lock()
        port_timeout = max(0.5, min(timeout * 1.2, 2.0))

        def _scan_one(item: Tuple[Dict[str, Any], int]) -> None:
            nonlocal done_probes
            h, port = item
            res = grab_service_banner(h["ip"], port, timeout=port_timeout)
            with p_lock:
                if res is not None:
                    h["ports"].append(res)
                    h["ports"].sort(key=lambda p_item: int(p_item["port"]))
                done_probes += 1
                if res is not None or done_probes % 5 == 0 or done_probes == total_probes:
                    _emit_live("ports", done_probes, total_probes, f"Probing {h['ip']}:{port}", hosts_list=hosts)

        max_port_workers = max(1, min(workers, total_probes, 96))
        with ThreadPoolExecutor(max_workers=max_port_workers) as pool:
            futs = [pool.submit(_scan_one, t) for t in tasks]
            for f in as_completed(futs):
                f.result()

    # Classify device types using all collected signals (hostname, vendor, SSDP, mDNS, ports)
    for h in hosts:
        h["device_type"] = classify_device(h)

    # Phase 5: History Diff & Persistence
    _emit_live("diff", 0, 1, "Comparing with scan_history.json...", hosts_list=hosts)

    previous_scans = load_history(history_path)
    diff = compute_diff(hosts, previous_scans, ctx["subnet"])

    duration_s = round(time.perf_counter() - t_start, 2)
    scan_record: Dict[str, Any] = {
        "version": VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "platform": ctx["platform"],
        "oui_source": oui_db.source_label,
        "local_ip": local_ip,
        "gateway": gateway,
        "gateway_inferred": ctx["gateway_inferred"],
        "subnet": ctx["subnet"],
        "subnet_source": ctx["subnet_source"],
        "ports_scanned": target_ports,
        "duration_s": duration_s,
        "host_count": len(hosts),
        "open_port_count": sum(len(h["ports"]) for h in hosts),
        "warnings": warnings,
        "diff": diff,
        "hosts": hosts,
    }

    try:
        save_history(history_path, scan_record)
    except OSError as exc:
        scan_record["warnings"].append(f"Could not save history to {history_path}: {exc}")

    if status_cb:
        status_cb("done", 1, 1, f"Scan complete ({len(hosts)} live hosts in {duration_s}s)")

    return scan_record


# ---------------------------------------------------------------------------
# JSON / CSV Exporters
# ---------------------------------------------------------------------------


def build_csv_string(scan: Dict[str, Any]) -> str:
    """Serialize scan results into an RFC-4180 CSV string."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "IP",
            "Label",
            "Hostname",
            "Device_Type",
            "Trusted",
            "MAC",
            "Vendor",
            "Model",
            "Services",
            "Role",
            "Discovery",
            "Latency_ms",
            "Open_Ports",
            "Banners",
            "New_MAC",
            "New_Ports",
        ]
    )
    for h in scan.get("hosts", []):
        roles: List[str] = []
        if h.get("is_local"):
            roles.append("LOCAL")
        if h.get("is_gateway"):
            roles.append("GATEWAY")
        ports_str = "; ".join(f"{p['port']}/{p['service']}" for p in h.get("ports", []))
        banners_str = " | ".join(
            f"{p['port']}: {p['banner']}" for p in h.get("ports", []) if p.get("banner")
        )
        new_ports_str = ", ".join(str(p) for p in h.get("new_ports", []))
        writer.writerow(
            [
                h.get("ip", ""),
                h.get("label", ""),
                h.get("hostname", ""),
                h.get("device_type", "unknown"),
                "YES" if h.get("trusted") else "NO",
                h.get("mac", ""),
                h.get("vendor", ""),
                h.get("model", ""),
                "; ".join(h.get("services", [])),
                "/".join(roles),
                h.get("discovery", ""),
                "" if h.get("latency_ms") is None else h.get("latency_ms"),
                ports_str,
                banners_str,
                "YES" if h.get("is_new_mac") or h.get("is_new_host") else "NO",
                new_ports_str,
            ]
        )
    return buf.getvalue()


def export_json_file(scan: Dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(scan, fh, indent=2)


def export_csv_file(scan: Dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        fh.write(build_csv_string(scan))


# ---------------------------------------------------------------------------
# Terminal Output Mode (Rich + Graceful Plain-Text Fallback)
# ---------------------------------------------------------------------------


def _format_ports_plain(host: Dict[str, Any]) -> str:
    if not host.get("ports"):
        return "-"
    parts: List[str] = []
    for p in host["ports"]:
        tag = "[+]" if p.get("is_new") else ""
        label = f"{tag}{p['port']}/{p['service']}"
        if p.get("banner"):
            label += f" ({p['banner']})"
        parts.append(label)
    return "; ".join(parts)


def _build_rich_table(hosts: List[Dict[str, Any]], title: Optional[str] = None) -> "Table":
    """Build a modern neon blue/purple Rich hosts table usable in both Live and final views."""
    table = Table(
        title=title,
        title_style="bold #38bdf8",
        box=box.ROUNDED,
        border_style="#6366f1",
        header_style="bold #c084fc",
        show_lines=False,
        expand=True,
    )
    table.add_column("FLAG", width=11, no_wrap=True)
    table.add_column("IP ADDRESS", style="bold #f8fafc", no_wrap=True)
    table.add_column("HOSTNAME", style="#38bdf8", overflow="fold")
    table.add_column("MAC ADDRESS", style="#cbd5e1", no_wrap=True)
    table.add_column("VENDOR", style="#c084fc", overflow="fold")
    table.add_column("OPEN PORTS & BANNERS", ratio=2, min_width=22, overflow="fold")
    table.add_column("RTT", justify="right", style="#94a3b8", no_wrap=True)

    for h in hosts:
        flags = Text()
        if h.get("is_new_mac"):
            flags.append("NEW MAC", style="bold white on #db2777")
        elif h.get("is_new_host"):
            flags.append("NEW HOST", style="bold white on #db2777")
        elif h.get("new_ports"):
            flags.append("+PORT", style="bold #070812 on #c084fc")
        else:
            flags.append("LIVE", style="bold #34d399")

        if h.get("is_local"):
            flags.append(" ME", style="bold #00d4ff")
        elif h.get("is_gateway"):
            flags.append(" GW", style="bold #a855f7")

        ports_text = Text()
        if not h.get("ports"):
            ports_text.append("-", style="dim")
        else:
            for idx, p in enumerate(h["ports"]):
                if idx > 0:
                    ports_text.append("\n")
                if p.get("is_new"):
                    ports_text.append("NEW ", style="bold white on #db2777")
                    ports_text.append(f"{p['port']}/{p['service']}", style="bold #f472b6")
                else:
                    ports_text.append(f"{p['port']}/{p['service']}", style="bold #38bdf8")
                if p.get("banner"):
                    ports_text.append(f"  {p['banner']}", style="#94a3b8")

        rtt_str = f"{h['latency_ms']}ms" if h.get("latency_ms") is not None else "-"
        table.add_row(
            flags,
            h["ip"],
            h.get("hostname") or "-",
            h.get("mac") or "N/A",
            h.get("vendor") or "Unknown",
            ports_text,
            rtt_str,
        )
    return table


def render_terminal_rich(scan: Dict[str, Any], console: "Console") -> None:
    """Render modern neon blue/purple summary, table, and diff alerts using Rich."""
    diff = scan.get("diff", {})
    new_mac_cnt = len(diff.get("new_macs", [])) + len(diff.get("new_hosts", []))
    new_port_cnt = len(diff.get("new_ports", []))

    gw_display = scan["gateway"]
    if scan.get("gateway_inferred"):
        gw_display += " (inferred)"

    header = Text()
    header.append("NET", style="bold #00d4ff")
    header.append("RECON ", style="bold #a855f7")
    header.append(f"v{scan['version']}  ", style="#94a3b8")
    header.append("SUBNET ", style="bold #c084fc")
    header.append(f"{scan['subnet']}  ", style="bold #f8fafc")
    header.append("LOCAL ", style="bold #c084fc")
    header.append(f"{scan['local_ip']}  ", style="#38bdf8")
    header.append("GW ", style="bold #c084fc")
    header.append(f"{gw_display}\n", style="#e2e8f0")
    header.append("HOSTS ", style="bold #c084fc")
    header.append(f"{scan['host_count']}  ", style="bold #34d399")
    header.append("OPEN PORTS ", style="bold #c084fc")
    header.append(f"{scan['open_port_count']}  ", style="bold #00d4ff")
    header.append("DURATION ", style="bold #c084fc")
    header.append(f"{scan['duration_s']}s  ", style="#e2e8f0")
    header.append("ALERTS ", style="bold #c084fc")
    if new_mac_cnt or new_port_cnt:
        header.append(
            f"{new_mac_cnt} NEW DEVICE(S) / {new_port_cnt} NEW PORT(S)",
            style="bold #f43f8e",
        )
    elif diff.get("has_baseline"):
        header.append("CLEAN (no changes since last scan)", style="bold #34d399")
    else:
        header.append("BASELINE CREATED (first scan)", style="#94a3b8")

    console.print(
        Panel(
            header,
            border_style="#f43f8e" if (new_mac_cnt or new_port_cnt) else "#38bdf8",
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )

    for warn in scan.get("warnings", []):
        console.print(f"[bold #c084fc]![/bold #c084fc] [#e2e8f0]{warn}[/#e2e8f0]")

    console.print(_build_rich_table(scan.get("hosts", [])))

    # Alert summary panel if any diffs occurred
    if new_mac_cnt or new_port_cnt:
        alert_lines: List[str] = []
        for item in diff.get("new_macs", []):
            name = f" ({item['hostname']})" if item.get("hostname") else ""
            alert_lines.append(
                f"[bold #f43f8e][NEW MAC][/bold #f43f8e]  {item['ip']}{name}  MAC={item['mac']}  Vendor={item['vendor']}"
            )
        for item in diff.get("new_hosts", []):
            name = f" ({item['hostname']})" if item.get("hostname") else ""
            alert_lines.append(f"[bold #f43f8e][NEW HOST][/bold #f43f8e] {item['ip']}{name}")
        for item in diff.get("new_ports", []):
            banner_s = f" :: {item['banner']}" if item.get("banner") else ""
            alert_lines.append(
                f"[bold #c084fc][NEW PORT][/bold #c084fc] {item['ip']} -> {item['port']}/{item['service']}{banner_s}"
            )
        console.print(
            Panel(
                "\n".join(alert_lines),
                title="[bold #f43f8e]DIFF ALERTS vs PREVIOUS SCAN[/bold #f43f8e]",
                border_style="#f43f8e",
                box=box.ROUNDED,
            )
        )


def render_terminal_plain(scan: Dict[str, Any]) -> None:
    """Graceful plain-text fallback when `rich` is unavailable or `--no-rich` is set."""
    diff = scan.get("diff", {})
    new_mac_cnt = len(diff.get("new_macs", [])) + len(diff.get("new_hosts", []))
    new_port_cnt = len(diff.get("new_ports", []))

    sep = "=" * 96
    print(sep)
    print(
        f"NETRECON v{scan['version']} | Subnet: {scan['subnet']} | "
        f"Local: {scan['local_ip']} | Gateway: {scan['gateway']}"
    )
    print(
        f"Hosts: {scan['host_count']} | Open Ports: {scan['open_port_count']} | "
        f"Duration: {scan['duration_s']}s | Alerts: {new_mac_cnt} new device(s), {new_port_cnt} new port(s)"
    )
    print(sep)

    for warn in scan.get("warnings", []):
        print(f"[!] {warn}")

    headers = ["FLAG", "IP ADDRESS", "HOSTNAME", "MAC ADDRESS", "VENDOR", "RTT", "PORTS & BANNERS"]
    rows: List[List[str]] = []
    for h in scan.get("hosts", []):
        flag = "NEW_MAC" if h.get("is_new_mac") else ("NEW_HOST" if h.get("is_new_host") else ("+PORT" if h.get("new_ports") else "OK"))
        if h.get("is_local"):
            flag += "/ME"
        elif h.get("is_gateway"):
            flag += "/GW"
        rtt_str = f"{h['latency_ms']}ms" if h.get("latency_ms") is not None else "-"
        rows.append(
            [
                flag,
                h["ip"],
                h.get("hostname") or "-",
                h.get("mac") or "N/A",
                h.get("vendor") or "Unknown",
                rtt_str,
                _format_ports_plain(h),
            ]
        )

    widths = [len(col) for col in headers]
    for r in rows:
        for i in range(6):  # Cap alignment widths on first 6 columns
            widths[i] = max(widths[i], len(r[i]))

    fmt = (
        f"{{:<{widths[0]}}}  {{:<{widths[1]}}}  {{:<{widths[2]}}}  "
        f"{{:<{widths[3]}}}  {{:<{widths[4]}}}  {{:>{widths[5]}}}  {{}}"
    )
    print(fmt.format(*headers))
    print("-" * 96)
    for r in rows:
        print(fmt.format(*r))

    if new_mac_cnt or new_port_cnt:
        print("\n--- DIFF ALERTS vs PREVIOUS SCAN ---")
        for item in diff.get("new_macs", []):
            print(f"  [NEW MAC]  {item['ip']}  {item['mac']}  ({item['vendor']})")
        for item in diff.get("new_hosts", []):
            print(f"  [NEW HOST] {item['ip']}")
        for item in diff.get("new_ports", []):
            print(f"  [NEW PORT] {item['ip']} -> {item['port']}/{item['service']} {item.get('banner', '')}")


# ---------------------------------------------------------------------------
# Web Dashboard Mode (Single-File Modern Neon Blue / Purple Glass UI)
# ---------------------------------------------------------------------------

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NETRECON — Local Network Reconnaissance</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #05060e;
    --bg-elev: #0a0d1f;
    --surface: rgba(11, 15, 32, 0.84);
    --surface-solid: #0d1228;
    --surface-2: rgba(18, 24, 50, 0.9);
    --surface-hover: rgba(0, 212, 255, 0.08);
    --border: rgba(99, 102, 241, 0.24);
    --border-strong: rgba(0, 212, 255, 0.52);
    --border-purple: rgba(168, 85, 247, 0.52);
    --border-alert: rgba(244, 63, 142, 0.65);
    --text: #eef2ff;
    --text-soft: #cbd5f5;
    --text-muted: #8b96b8;
    --blue: #00d4ff;
    --blue-mid: #38bdf8;
    --blue-dim: rgba(0, 212, 255, 0.14);
    --purple: #a855f7;
    --purple-light: #c084fc;
    --purple-dim: rgba(168, 85, 247, 0.16);
    --indigo: #6366f1;
    --mint: #34d399;
    --mint-dim: rgba(52, 211, 153, 0.14);
    --alert: #f43f8e;
    --alert-dim: rgba(244, 63, 142, 0.18);
    --warn: #c084fc;
    --radius-lg: 8px;
    --radius-md: 6px;
    --radius-sm: 4px;
    --shadow-card: 0 14px 40px rgba(2, 4, 14, 0.68), inset 0 1px 0 rgba(0, 212, 255, 0.08);
    --glow-blue: 0 0 22px rgba(0, 212, 255, 0.30);
    --glow-purple: 0 0 26px rgba(168, 85, 247, 0.32);
    --sans: 'Inter', 'Segoe UI Variable', 'Segoe UI', system-ui, -apple-system, BlinkMacSystemFont, sans-serif;
    --mono: 'JetBrains Mono', 'Cascadia Code', 'Fira Code', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }

  *, *::before, *::after { box-sizing: border-box; }

  html {
    scrollbar-color: rgba(139, 92, 246, 0.48) #060813;
    scrollbar-width: thin;
  }

  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-track { background: #060813; }
  ::-webkit-scrollbar-thumb {
    background: linear-gradient(180deg, rgba(0, 212, 255, 0.55), rgba(168, 85, 247, 0.65));
    border-radius: 3px;
  }

  html, body {
    margin: 0;
    padding: 0;
    background-color: var(--bg);
    background-image:
      radial-gradient(60% 50% at 10% 0%, rgba(0, 212, 255, 0.16), transparent 58%),
      radial-gradient(55% 48% at 90% 2%, rgba(168, 85, 247, 0.19), transparent 60%),
      radial-gradient(45% 45% at 50% 100%, rgba(99, 102, 241, 0.12), transparent 65%),
      linear-gradient(rgba(56, 189, 248, 0.045) 1px, transparent 1px),
      linear-gradient(90deg, rgba(168, 85, 247, 0.04) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 100% 100%, 32px 32px, 32px 32px;
    background-attachment: fixed;
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
    min-height: 100vh;
    -webkit-font-smoothing: antialiased;
  }

  /* Subtle cyberpunk scanline veil (non-interactive, razor-clean readability) */
  body::after {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    z-index: 90;
    background: repeating-linear-gradient(
      0deg,
      rgba(0, 212, 255, 0.018) 0px,
      rgba(0, 212, 255, 0.018) 1px,
      transparent 1px,
      transparent 3px
    );
  }

  .shell {
    max-width: 1460px;
    margin: 0 auto;
    padding: 18px 20px 44px;
  }

  /* Header — Tactical Cyber Ops Console */
  .topbar {
    position: relative;
    overflow: hidden;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    padding: 16px 20px;
    background: linear-gradient(135deg, rgba(10, 14, 30, 0.92), rgba(16, 14, 38, 0.88));
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border: 1px solid var(--border);
    border-left: 3px solid var(--blue);
    border-right: 3px solid var(--purple);
    border-radius: var(--radius-lg);
    margin-bottom: 16px;
    box-shadow: var(--shadow-card), 0 0 28px rgba(0, 212, 255, 0.08);
  }

  .topbar::before {
    content: "";
    position: absolute;
    inset: 0 0 auto 0;
    height: 2px;
    background: linear-gradient(90deg, var(--blue), var(--indigo), var(--purple), #ec4899, var(--blue));
    background-size: 200% 100%;
    animation: shimmer 6s linear infinite;
  }

  .topbar::after {
    content: "";
    position: absolute;
    right: 10px;
    bottom: 6px;
    width: 12px;
    height: 12px;
    border-right: 2px solid rgba(168, 85, 247, 0.55);
    border-bottom: 2px solid rgba(168, 85, 247, 0.55);
    pointer-events: none;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 14px;
  }

  .brand-mark {
    position: relative;
    width: 44px;
    height: 44px;
    border-radius: 6px;
    display: grid;
    place-items: center;
    background: linear-gradient(135deg, rgba(0, 212, 255, 0.16), rgba(168, 85, 247, 0.24));
    border: 1px solid rgba(0, 212, 255, 0.45);
    box-shadow: var(--glow-blue), inset 0 0 12px rgba(168, 85, 247, 0.22);
    flex-shrink: 0;
  }

  .brand-mark svg {
    width: 24px;
    height: 24px;
    color: var(--blue);
    filter: drop-shadow(0 0 8px rgba(0, 212, 255, 0.8));
  }

  .radar-sweep {
    transform-origin: 12px 12px;
    animation: spin 5.5s linear infinite;
  }

  @keyframes spin {
    from { transform: rotate(0deg); }
    to { transform: rotate(360deg); }
  }

  .led {
    position: absolute;
    right: -4px;
    bottom: -4px;
    width: 11px;
    height: 11px;
    border-radius: 50%;
    background: var(--blue);
    border: 2px solid var(--bg-elev);
    box-shadow: 0 0 12px var(--blue);
  }

  .led.scanning {
    background: var(--purple-light);
    box-shadow: 0 0 16px var(--purple);
    animation: pulse 0.9s infinite ease-in-out;
  }

  @keyframes pulse {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.45; transform: scale(0.84); }
  }

  @keyframes shimmer {
    0% { background-position: 0% 50%; }
    100% { background-position: 200% 50%; }
  }

  @media (prefers-reduced-motion: reduce) {
    .led.scanning, .progress-fill, .topbar::before, .radar-sweep, .topo-sweep { animation: none !important; }
    * { transition-duration: 0.01ms !important; }
  }

  .brand-eyebrow {
    font-family: var(--mono);
    font-size: 0.66rem;
    font-weight: 700;
    letter-spacing: 0.2em;
    text-transform: uppercase;
    color: var(--blue);
    opacity: 0.9;
    margin-bottom: 1px;
  }

  .brand-title-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .brand h1 {
    margin: 0;
    font-family: var(--mono);
    font-size: 1.32rem;
    font-weight: 800;
    letter-spacing: 0.14em;
    background: linear-gradient(95deg, #ffffff 8%, var(--blue) 48%, var(--purple-light) 92%);
    -webkit-background-clip: text;
    background-clip: text;
    color: transparent;
    text-shadow: 0 0 24px rgba(0, 212, 255, 0.22);
  }

  .version-pill {
    font-family: var(--mono);
    font-size: 0.69rem;
    font-weight: 700;
    color: var(--purple-light);
    background: var(--purple-dim);
    border: 1px solid var(--border-purple);
    border-radius: 3px;
    padding: 2px 7px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }

  .status-tag {
    font-family: var(--mono);
    font-size: 0.67rem;
    font-weight: 700;
    letter-spacing: 0.1em;
    color: var(--mint);
    background: var(--mint-dim);
    border: 1px solid rgba(52, 211, 153, 0.4);
    border-radius: 3px;
    padding: 2px 7px;
    text-transform: uppercase;
  }

  .brand-sub {
    color: var(--text-muted);
    font-size: 0.78rem;
    font-family: var(--mono);
    letter-spacing: 0.03em;
    margin-top: 2px;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  .btn {
    appearance: none;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
    min-height: 38px;
    padding: 7px 14px;
    font-family: var(--mono);
    font-size: 0.78rem;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: var(--text);
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    cursor: pointer;
    transition: transform 0.14s ease, border-color 0.14s ease, box-shadow 0.14s ease, background 0.14s ease;
  }

  .btn svg {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
  }

  .btn:hover, .btn:focus-visible {
    border-color: var(--border-strong);
    color: #ffffff;
    background: rgba(0, 212, 255, 0.14);
    box-shadow: 0 0 18px rgba(0, 212, 255, 0.24), inset 0 0 10px rgba(0, 212, 255, 0.10);
    outline: none;
  }

  .btn:active { transform: translateY(1px); }

  .btn-primary {
    background: linear-gradient(135deg, #0284c7 0%, #6366f1 50%, #9333ea 100%);
    border-color: rgba(0, 212, 255, 0.65);
    color: #ffffff;
    box-shadow: 0 0 22px rgba(99, 102, 241, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.22);
  }

  .btn-primary:hover, .btn-primary:focus-visible {
    background: linear-gradient(135deg, #00b8ec 0%, #7c3aed 52%, #a855f7 100%);
    border-color: var(--blue);
    box-shadow: 0 0 28px rgba(168, 85, 247, 0.55), 0 0 20px rgba(0, 212, 255, 0.36);
  }

  .btn:disabled {
    opacity: 0.52;
    cursor: not-allowed;
    transform: none;
  }

  /* Telemetry HUD — Cyber Bracketed Cards */
  .hud {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }

  .card {
    position: relative;
    overflow: hidden;
    background: linear-gradient(160deg, rgba(12, 16, 36, 0.88), rgba(9, 11, 24, 0.92));
    backdrop-filter: blur(14px);
    -webkit-backdrop-filter: blur(14px);
    border: 1px solid var(--border);
    border-top: 1px solid rgba(0, 212, 255, 0.32);
    border-radius: var(--radius-md);
    padding: 13px 16px;
    box-shadow: var(--shadow-card);
    transition: border-color 0.18s ease, transform 0.18s ease, box-shadow 0.18s ease;
  }

  .card::before {
    content: "";
    position: absolute;
    left: 0;
    top: 0;
    width: 10px;
    height: 10px;
    border-left: 2px solid var(--blue);
    border-top: 2px solid var(--blue);
    opacity: 0.75;
    pointer-events: none;
  }

  .card:hover {
    border-color: var(--border-strong);
    box-shadow: var(--shadow-card), 0 0 20px rgba(0, 212, 255, 0.14);
    transform: translateY(-1px);
  }

  .card::after {
    content: "";
    position: absolute;
    right: 0;
    bottom: 0;
    width: 10px;
    height: 10px;
    border-right: 2px solid var(--purple);
    border-bottom: 2px solid var(--purple);
    opacity: 0.7;
    pointer-events: none;
  }

  .card.alert-hot {
    border-color: var(--border-alert);
    background: linear-gradient(160deg, rgba(244, 63, 142, 0.18), rgba(13, 15, 32, 0.92));
    box-shadow: 0 10px 30px rgba(244, 63, 142, 0.22);
  }

  .card.alert-hot::before, .card.alert-hot::after {
    border-color: var(--alert);
    opacity: 1;
  }

  .card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 5px;
  }

  .card-label {
    font-family: var(--mono);
    font-size: 0.7rem;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--text-muted);
    margin: 0;
  }

  .card-idx {
    font-family: var(--mono);
    font-size: 0.64rem;
    color: rgba(168, 85, 247, 0.65);
    letter-spacing: 0.08em;
  }

  .card-value {
    font-family: var(--mono);
    font-size: 1.18rem;
    font-weight: 700;
    color: var(--blue);
    text-shadow: 0 0 14px rgba(0, 212, 255, 0.25);
    font-variant-numeric: tabular-nums;
    word-break: break-word;
  }

  .card-value.purple { color: var(--purple-light); text-shadow: 0 0 14px rgba(168, 85, 247, 0.3); }
  .card-value.mint { color: var(--mint); text-shadow: 0 0 14px rgba(52, 211, 153, 0.24); }
  .card-value.alert { color: var(--alert); text-shadow: 0 0 16px rgba(244, 63, 142, 0.45); }
  .card-value.soft { color: var(--text); font-size: 0.98rem; text-shadow: none; }

  /* Warnings & Diff Alerts */
  .notice-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin-bottom: 16px;
  }

  .notice-stack:empty { display: none; }

  .alert-panel {
    background: linear-gradient(135deg, rgba(244, 63, 142, 0.14), rgba(168, 85, 247, 0.10));
    border: 1px solid var(--border-alert);
    border-left: 3px solid var(--alert);
    border-radius: var(--radius-md);
    padding: 13px 18px;
    backdrop-filter: blur(12px);
    box-shadow: 0 0 24px rgba(244, 63, 142, 0.14);
  }

  .alert-panel h2 {
    margin: 0 0 8px;
    font-family: var(--mono);
    font-size: 0.82rem;
    font-weight: 700;
    letter-spacing: 0.1em;
    color: #fb7185;
    text-transform: uppercase;
  }

  .alert-list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 7px;
    font-size: 0.85rem;
    font-family: var(--mono);
  }

  .warn-panel {
    background: rgba(168, 85, 247, 0.12);
    border: 1px solid var(--border-purple);
    border-radius: var(--radius-md);
    padding: 11px 16px;
    color: var(--purple-light);
    font-size: 0.85rem;
    display: flex;
    align-items: center;
    gap: 10px;
  }

  /* Scan progress bar */
  .progress-bar-wrap {
    display: none;
    background: var(--surface);
    backdrop-filter: blur(14px);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    padding: 12px 16px;
    margin-bottom: 16px;
    box-shadow: var(--glow-blue);
  }

  .progress-bar-wrap.active { display: block; }

  .progress-meta {
    display: flex;
    justify-content: space-between;
    font-family: var(--mono);
    font-size: 0.82rem;
    color: var(--blue-mid);
    margin-bottom: 8px;
  }

  .progress-track {
    height: 7px;
    background: rgba(255, 255, 255, 0.06);
    border-radius: 999px;
    overflow: hidden;
  }

  .progress-fill {
    height: 100%;
    width: 0%;
    border-radius: 999px;
    background: linear-gradient(90deg, var(--blue), var(--indigo), var(--purple), var(--blue));
    background-size: 200% 100%;
    animation: shimmer 1.8s linear infinite;
    box-shadow: 0 0 12px rgba(0, 212, 255, 0.55);
    transition: width 0.25s ease;
  }

  /* Main Panel */
  .panel {
    background: var(--surface);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    overflow: hidden;
    box-shadow: var(--shadow-card);
  }

  /* Controls: Search & Filter Bar */
  .controls {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 12px;
    padding: 14px 18px;
    background: rgba(11, 14, 30, 0.65);
    border-bottom: 1px solid var(--border);
  }

  .search-wrap {
    position: relative;
    flex: 1 1 280px;
  }

  .search-icon {
    position: absolute;
    left: 13px;
    top: 50%;
    transform: translateY(-50%);
    width: 16px;
    height: 16px;
    color: var(--text-muted);
    pointer-events: none;
  }

  .search-input {
    width: 100%;
    min-height: 40px;
    padding: 9px 14px 9px 38px;
    background: rgba(7, 8, 18, 0.78);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 10px;
    font-family: var(--sans);
    font-size: 0.88rem;
    transition: border-color 0.15s ease, box-shadow 0.15s ease;
  }

  .search-input::placeholder { color: var(--text-muted); }

  .search-input:focus {
    outline: none;
    border-color: var(--blue-mid);
    box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.18), 0 0 16px rgba(0, 212, 255, 0.14);
  }

  .filters {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .chip {
    appearance: none;
    min-height: 36px;
    padding: 6px 14px;
    background: rgba(24, 30, 58, 0.65);
    color: var(--text-muted);
    border: 1px solid var(--border);
    border-radius: 999px;
    font-family: var(--sans);
    font-size: 0.8rem;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.15s ease;
  }

  .chip:hover {
    color: var(--text);
    border-color: rgba(129, 140, 248, 0.42);
  }

  .chip[aria-pressed="true"] {
    background: linear-gradient(135deg, rgba(0, 212, 255, 0.18), rgba(168, 85, 247, 0.24));
    border-color: var(--blue-mid);
    color: #ffffff;
    box-shadow: 0 0 14px rgba(56, 189, 248, 0.22);
  }

  .chip.chip-alert[aria-pressed="true"] {
    background: var(--alert-dim);
    border-color: var(--alert);
    color: #fda4af;
    box-shadow: 0 0 14px rgba(244, 63, 142, 0.25);
  }

  .count-pill {
    margin-left: auto;
    font-family: var(--mono);
    font-size: 0.78rem;
    color: var(--purple-light);
    background: rgba(168, 85, 247, 0.12);
    border: 1px solid rgba(168, 85, 247, 0.28);
    padding: 5px 11px;
    border-radius: 999px;
    font-variant-numeric: tabular-nums;
  }

  /* Data Table */
  .table-wrap {
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    min-width: 820px;
  }

  thead th {
    position: sticky;
    top: 0;
    z-index: 2;
    background: rgba(13, 17, 36, 0.94);
    color: var(--purple-light);
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    text-align: left;
    padding: 13px 16px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }

  th.sortable {
    cursor: pointer;
    user-select: none;
    transition: color 0.15s ease;
  }

  th.sortable:hover { color: var(--blue); }

  th.sortable .sort-ind {
    display: inline-block;
    margin-left: 5px;
    font-size: 0.65rem;
    opacity: 0.35;
    color: var(--blue);
  }

  th.sortable[aria-sort="ascending"] .sort-ind,
  th.sortable[aria-sort="descending"] .sort-ind {
    opacity: 1;
  }

  tbody tr {
    border-bottom: 1px solid rgba(129, 140, 248, 0.10);
    transition: background 0.15s ease;
  }

  tbody tr:last-child { border-bottom: none; }

  tbody tr:hover {
    background: linear-gradient(90deg, rgba(0, 212, 255, 0.09), rgba(168, 85, 247, 0.06));
    box-shadow: inset 3px 0 0 var(--blue);
  }

  tbody tr.row-alert {
    background: rgba(244, 63, 142, 0.08);
  }

  tbody tr.row-alert:hover {
    background: rgba(244, 63, 142, 0.13);
  }

  tbody td {
    padding: 13px 16px;
    vertical-align: top;
    font-variant-numeric: tabular-nums;
  }

  .copy-btn {
    appearance: none;
    background: none;
    border: none;
    padding: 2px 6px;
    margin: -2px -6px;
    border-radius: 6px;
    font: inherit;
    color: inherit;
    cursor: pointer;
    transition: background 0.15s ease, color 0.15s ease;
  }

  .copy-btn:hover {
    background: rgba(0, 212, 255, 0.14);
    color: var(--blue);
  }

  .ip-cell {
    font-family: var(--mono);
    font-weight: 700;
    color: #ffffff;
    white-space: nowrap;
  }

  .mac-cell {
    font-family: var(--mono);
    color: var(--text-soft);
    white-space: nowrap;
    font-size: 0.84rem;
  }

  .host-cell {
    font-family: var(--mono);
    color: var(--blue-mid);
    overflow-wrap: anywhere;
  }

  .host-identity {
    display: flex;
    align-items: flex-start;
    gap: 10px;
  }

  .dev-icon {
    width: 28px;
    height: 28px;
    border-radius: 8px;
    display: grid;
    place-items: center;
    flex-shrink: 0;
    background: rgba(99, 102, 241, 0.14);
    border: 1px solid rgba(129, 140, 248, 0.28);
    color: var(--blue-mid);
    margin-top: 1px;
  }

  .dev-icon.type-router { color: var(--purple-light); background: var(--purple-dim); border-color: var(--border-purple); }
  .dev-icon.type-pc { color: var(--blue); background: var(--blue-dim); border-color: var(--border-strong); }
  .dev-icon.type-mobile { color: #67e8f9; }
  .dev-icon.type-tv, .dev-icon.type-speaker { color: #e879f9; background: rgba(217, 70, 239, 0.14); border-color: rgba(217, 70, 239, 0.34); }
  .dev-icon.type-console { color: #a78bfa; }
  .dev-icon.type-iot { color: var(--mint); background: var(--mint-dim); border-color: rgba(52, 211, 153, 0.32); }

  .dev-icon svg { width: 15px; height: 15px; }

  .host-primary {
    font-family: var(--sans);
    font-weight: 600;
    color: #ffffff;
    line-height: 1.3;
  }

  .host-sub {
    font-family: var(--mono);
    font-size: 0.78rem;
    color: var(--blue-mid);
  }

  .svc-tags {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    margin-top: 4px;
  }

  .svc-tag {
    font-family: var(--sans);
    font-size: 0.67rem;
    font-weight: 600;
    color: var(--purple-light);
    background: rgba(168, 85, 247, 0.13);
    border: 1px solid rgba(168, 85, 247, 0.28);
    border-radius: 999px;
    padding: 1px 7px;
  }

  tbody tr.host-row { cursor: pointer; }

  .b-trusted {
    background: rgba(52, 211, 153, 0.14);
    color: var(--mint);
    border: 1px solid rgba(52, 211, 153, 0.42);
  }

  .vendor-cell {
    color: var(--purple-light);
    font-weight: 500;
  }

  .rtt-cell {
    font-family: var(--mono);
    color: var(--text-muted);
    text-align: right;
    white-space: nowrap;
    font-size: 0.84rem;
  }

  .badge-group {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .badge {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.7rem;
    font-weight: 700;
    letter-spacing: 0.05em;
    white-space: nowrap;
  }

  .b-ok {
    background: var(--mint-dim);
    color: var(--mint);
    border: 1px solid rgba(52, 211, 153, 0.35);
  }

  .b-new {
    background: linear-gradient(135deg, #ec4899, #f43f8e);
    color: #ffffff;
    box-shadow: 0 0 12px rgba(244, 63, 142, 0.38);
  }

  .b-portnew {
    background: linear-gradient(135deg, #7c3aed, #c084fc);
    color: #ffffff;
  }

  .b-local {
    background: var(--blue-dim);
    color: var(--blue);
    border: 1px solid rgba(0, 212, 255, 0.4);
  }

  .b-gw {
    background: var(--purple-dim);
    color: var(--purple-light);
    border: 1px solid rgba(168, 85, 247, 0.42);
  }

  .port-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .port-item {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 8px;
    font-size: 0.82rem;
  }

  .port-pill {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-family: var(--mono);
    font-size: 0.78rem;
    background: linear-gradient(135deg, rgba(0, 212, 255, 0.13), rgba(99, 102, 241, 0.16));
    border: 1px solid rgba(56, 189, 248, 0.34);
    color: var(--blue);
    font-weight: 600;
    white-space: nowrap;
  }

  .port-pill.is-new {
    background: var(--alert-dim);
    border-color: var(--alert);
    color: #fda4af;
  }

  .port-banner {
    font-family: var(--mono);
    font-size: 0.79rem;
    color: var(--text-muted);
    word-break: break-word;
  }

  .empty-state {
    text-align: center;
    padding: 44px 16px;
    color: var(--text-muted);
  }

  .toast {
    position: fixed;
    right: 20px;
    bottom: 20px;
    z-index: 50;
    padding: 10px 16px;
    border-radius: 10px;
    font-family: var(--mono);
    font-size: 0.82rem;
    color: #ffffff;
    background: rgba(17, 22, 46, 0.94);
    border: 1px solid var(--border-strong);
    box-shadow: var(--glow-blue), var(--glow-purple);
    opacity: 0;
    transform: translateY(10px);
    pointer-events: none;
    transition: opacity 0.2s ease, transform 0.2s ease;
  }

  .toast.show {
    opacity: 1;
    transform: translateY(0);
  }

  /* Watch Select & Alert Toggle */
  .select-pill {
    appearance: none;
    min-height: 38px;
    padding: 7px 12px;
    font-family: var(--mono);
    font-size: 0.76rem;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: var(--text);
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    cursor: pointer;
    transition: border-color 0.15s ease, box-shadow 0.15s ease;
  }

  .select-pill:hover, .select-pill:focus-visible {
    border-color: var(--border-strong);
    outline: none;
    box-shadow: 0 0 14px rgba(0, 212, 255, 0.22);
  }

  .select-pill.active {
    border-color: var(--purple);
    color: var(--purple-light);
    box-shadow: 0 0 14px rgba(168, 85, 247, 0.28);
  }

  .btn.active {
    border-color: var(--blue-mid);
    background: linear-gradient(135deg, rgba(0, 212, 255, 0.16), rgba(168, 85, 247, 0.22));
    color: #ffffff;
    box-shadow: 0 0 16px rgba(0, 212, 255, 0.22);
  }

  /* Plain-English Cyber Floating Tooltip */
  .cyber-tip {
    position: fixed;
    z-index: 120;
    max-width: 280px;
    padding: 10px 13px;
    border-radius: 6px;
    background: rgba(7, 10, 24, 0.97);
    border: 1px solid var(--border-strong);
    border-top: 2px solid var(--blue);
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.72), 0 0 22px rgba(0, 212, 255, 0.24);
    color: var(--text);
    font-family: var(--sans);
    font-size: 0.8rem;
    line-height: 1.45;
    pointer-events: none;
    opacity: 0;
    transform: translateY(4px);
    transition: opacity 0.14s ease, transform 0.14s ease;
  }

  .cyber-tip.visible {
    opacity: 1;
    transform: translateY(0);
  }

  .cyber-tip-tag {
    display: block;
    font-family: var(--mono);
    font-size: 0.65rem;
    font-weight: 700;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--purple-light);
    margin-bottom: 3px;
  }

  /* Subtle dotted cue when helper hints are enabled */
  body.hints-on [data-tip].chip,
  body.hints-on [data-tip].view-tab,
  body.hints-on th[data-tip] {
    text-decoration: underline dotted rgba(0, 212, 255, 0.35);
    text-underline-offset: 3px;
  }

  /* View Tabs Bar */
  .view-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 11px 18px;
    background: rgba(8, 11, 24, 0.9);
    border-bottom: 1px solid var(--border);
  }

  .view-tabs {
    display: inline-flex;
    gap: 6px;
    padding: 4px;
    background: rgba(5, 7, 16, 0.85);
    border: 1px solid var(--border);
    border-radius: 6px;
  }

  .view-tab {
    appearance: none;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 7px 14px;
    border-radius: 4px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-family: var(--mono);
    font-size: 0.77rem;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    cursor: pointer;
    transition: all 0.15s ease;
  }

  .view-tab svg { width: 14px; height: 14px; }

  .view-tab:hover { color: var(--text); }

  .view-tab[aria-selected="true"] {
    color: #ffffff;
    background: linear-gradient(135deg, rgba(0, 212, 255, 0.18), rgba(168, 85, 247, 0.26));
    border-color: rgba(0, 212, 255, 0.48);
    box-shadow: 0 0 16px rgba(0, 212, 255, 0.2);
  }

  .tab-badge {
    font-family: var(--mono);
    font-size: 0.69rem;
    padding: 1px 6px;
    border-radius: 3px;
    background: rgba(168, 85, 247, 0.24);
    border: 1px solid rgba(168, 85, 247, 0.4);
    color: var(--purple-light);
  }

  .view-hint {
    font-family: var(--mono);
    font-size: 0.73rem;
    color: var(--text-muted);
  }

  .view-pane { display: none; }
  .view-pane.active { display: block; }

  /* Topology Map */
  .topo-wrap {
    position: relative;
    padding: 14px 16px;
    min-height: 460px;
    background:
      radial-gradient(circle at 50% 50%, rgba(99, 102, 241, 0.12), transparent 62%),
      rgba(5, 7, 16, 0.85);
  }

  .topo-svg {
    width: 100%;
    height: 450px;
    display: block;
    user-select: none;
  }

  .topo-sweep {
    transform-origin: 500px 250px;
    animation: spin 14s linear infinite;
  }

  .topo-node { cursor: pointer; transition: opacity 0.15s ease; }
  .topo-node:hover .topo-halo { opacity: 0.95; }

  .topo-tooltip {
    position: absolute;
    pointer-events: none;
    z-index: 20;
    min-width: 210px;
    max-width: 280px;
    padding: 10px 13px;
    border-radius: 10px;
    background: rgba(11, 14, 30, 0.96);
    border: 1px solid var(--border-strong);
    box-shadow: var(--glow-blue), 0 12px 28px rgba(0, 0, 0, 0.55);
    font-size: 0.79rem;
    opacity: 0;
    transform: translate(-50%, -115%);
    transition: opacity 0.12s ease;
  }

  .topo-tooltip.visible { opacity: 1; }

  .topo-legend {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: center;
    gap: 16px;
    padding-top: 12px;
    border-top: 1px solid rgba(129, 140, 248, 0.14);
    font-size: 0.76rem;
    color: var(--text-muted);
  }

  .legend-item { display: inline-flex; align-items: center; gap: 6px; }
  .legend-dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; }

  /* Activity Timeline */
  .activity-wrap { padding: 18px 20px 24px; }

  .timeline {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .timeline-item {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    padding: 12px 14px;
    border-radius: 12px;
    background: rgba(13, 17, 36, 0.78);
    border: 1px solid var(--border);
  }

  .timeline-dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    margin-top: 5px;
    flex-shrink: 0;
  }

  .timeline-dot.sev-alert { background: var(--alert); box-shadow: 0 0 10px var(--alert); }
  .timeline-dot.sev-warn { background: var(--purple-light); box-shadow: 0 0 10px var(--purple); }
  .timeline-dot.sev-ok { background: var(--blue); box-shadow: 0 0 8px var(--blue); }
  .timeline-dot.sev-info { background: var(--text-muted); }

  .timeline-body { flex: 1; min-width: 0; }
  .timeline-title { font-weight: 600; color: var(--text); font-size: 0.88rem; }
  .timeline-detail { font-family: var(--mono); font-size: 0.78rem; color: var(--text-muted); margin-top: 2px; word-break: break-word; }
  .timeline-time { font-family: var(--mono); font-size: 0.74rem; color: var(--purple-light); white-space: nowrap; }

  /* Slide-Over Host Detail Drawer */
  .drawer-backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    background: rgba(4, 6, 16, 0.68);
    backdrop-filter: blur(6px);
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.2s ease;
  }

  .drawer-backdrop.open { opacity: 1; pointer-events: auto; }

  .drawer {
    position: fixed;
    top: 0;
    right: 0;
    bottom: 0;
    z-index: 70;
    width: min(490px, 100vw);
    background: rgba(12, 16, 34, 0.96);
    backdrop-filter: blur(22px);
    -webkit-backdrop-filter: blur(22px);
    border-left: 1px solid var(--border-strong);
    box-shadow: -16px 0 48px rgba(0, 0, 0, 0.65), var(--glow-purple);
    transform: translateX(100%);
    transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .drawer.open { transform: translateX(0); }

  .drawer-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    padding: 18px 20px;
    border-bottom: 1px solid var(--border);
    background: linear-gradient(135deg, rgba(0, 212, 255, 0.08), rgba(168, 85, 247, 0.10));
  }

  .drawer-title { margin: 0; font-size: 1.08rem; font-weight: 700; color: #ffffff; }
  .drawer-sub { font-family: var(--mono); font-size: 0.8rem; color: var(--blue); margin-top: 2px; }

  .drawer-close {
    appearance: none;
    width: 34px;
    height: 34px;
    border-radius: 9px;
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text);
    font-size: 1.1rem;
    cursor: pointer;
    flex-shrink: 0;
  }

  .drawer-close:hover { border-color: var(--blue); color: var(--blue); }

  .drawer-body {
    flex: 1;
    overflow-y: auto;
    padding: 18px 20px 28px;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }

  .drawer-section {
    background: rgba(17, 22, 46, 0.72);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px 16px;
  }

  .drawer-section h3 {
    margin: 0 0 10px;
    font-size: 0.74rem;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--purple-light);
  }

  .meta-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px 14px;
  }

  .meta-item label {
    display: block;
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--text-muted);
    margin-bottom: 2px;
  }

  .meta-val {
    font-family: var(--mono);
    font-size: 0.83rem;
    color: var(--text);
    overflow-wrap: anywhere;
  }

  .field { margin-bottom: 10px; }
  .field label {
    display: block;
    font-size: 0.75rem;
    font-weight: 600;
    color: var(--text-soft);
    margin-bottom: 4px;
  }

  .text-input {
    width: 100%;
    padding: 9px 12px;
    background: rgba(7, 8, 18, 0.85);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 9px;
    font-family: var(--sans);
    font-size: 0.86rem;
  }

  .text-input:focus {
    outline: none;
    border-color: var(--blue-mid);
    box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.18);
  }

  .trust-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin: 10px 0 12px;
    padding: 9px 12px;
    border-radius: 9px;
    background: rgba(7, 8, 18, 0.55);
    border: 1px solid var(--border);
  }

  .trust-row input[type="checkbox"] {
    width: 18px;
    height: 18px;
    accent-color: var(--mint);
    cursor: pointer;
  }

  .drawer-port-row {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 0;
    border-bottom: 1px solid rgba(129, 140, 248, 0.12);
  }

  .drawer-port-row:last-child { border-bottom: none; }

  .open-link {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 9px;
    border-radius: 7px;
    font-size: 0.74rem;
    font-weight: 600;
    text-decoration: none;
    color: var(--blue);
    background: var(--blue-dim);
    border: 1px solid var(--border-strong);
    white-space: nowrap;
  }

  .open-link:hover { background: rgba(0, 212, 255, 0.24); color: #ffffff; }

  .drawer-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 10px;
  }

  footer {
    margin-top: 16px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 10px;
    font-family: var(--mono);
    font-size: 0.76rem;
    color: var(--text-muted);
    padding: 0 4px;
  }

  @media (max-width: 720px) {
    .shell { padding: 14px 12px 36px; }
    .topbar { padding: 14px 16px; }
    .actions { width: 100%; }
    .actions .btn, .actions .select-pill { flex: 1 1 auto; }
    .count-pill { margin-left: 0; }
    .meta-grid { grid-template-columns: 1fr; }
  }
</style>
</head>
<body class="hints-on">
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="9" opacity="0.4"/>
            <circle cx="12" cy="12" r="5" opacity="0.72"/>
            <circle cx="12" cy="12" r="1.6" fill="currentColor"/>
            <path class="radar-sweep" d="M12 12 L18.5 5.5"/>
          </svg>
          <span id="statusLed" class="led"></span>
        </div>
        <div>
          <div class="brand-eyebrow">SEC // LAN RECON CONSOLE</div>
          <div class="brand-title-row">
            <h1>NETRECON</h1>
            <span id="versionPill" class="version-pill">v1.1.0</span>
            <span id="consoleStatusTag" class="status-tag">MONITORING</span>
          </div>
          <div id="subMeta" class="brand-sub">Local Network Reconnaissance Dashboard</div>
        </div>
      </div>
      <div class="actions">
        <button id="hintsBtn" type="button" class="btn active" aria-pressed="true" data-tip-title="Plain-English Hints" data-tip="Toggle helpful hover explanations on or off for every technical button, filter, and column.">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="12" cy="12" r="10"/>
            <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/>
            <line x1="12" y1="17" x2="12.01" y2="17"/>
          </svg>
          <span id="hintsLabel">Hints: On</span>
        </button>
        <select id="watchSelect" class="select-pill" aria-label="Auto-rescan watch interval" data-tip-title="Auto-Watch Timer" data-tip="Automatically re-scans your Wi-Fi on a timer to catch new or disconnecting devices without clicking Rescan.">
          <option value="0">Watch: Off</option>
          <option value="30">Watch: 30s</option>
          <option value="60">Watch: 60s</option>
          <option value="300">Watch: 5m</option>
        </select>
        <button id="notifyBtn" type="button" class="btn" data-tip-title="Desktop Alerts" data-tip="Sends a pop-up alert on this device whenever an unrecognized device or new open port appears on your network.">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/>
            <path d="M13.73 21a2 2 0 0 1-3.46 0"/>
          </svg>
          <span id="notifyLabel">Alerts</span>
        </button>
        <button id="rescanBtn" type="button" class="btn btn-primary" data-tip-title="Rescan Network" data-tip="Runs a fresh sweep of your Wi-Fi right now to discover all active devices, names, and open services.">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12a9 9 0 1 1-2.64-6.36"/>
            <polyline points="21 3 21 9 15 9"/>
          </svg>
          Rescan
        </button>
        <button id="exportJsonBtn" type="button" class="btn" data-tip-title="Export JSON" data-tip="Downloads the complete scan report as a structured data file (.json) for backups or scripts.">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
            <polyline points="7 10 12 15 17 10"/>
            <line x1="12" y1="15" x2="12" y2="3"/>
          </svg>
          JSON
        </button>
        <button id="exportCsvBtn" type="button" class="btn" data-tip-title="Export CSV" data-tip="Downloads the device list as a spreadsheet (.csv) you can open in Excel or Google Sheets.">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
            <polyline points="7 10 12 15 17 10"/>
            <line x1="12" y1="15" x2="12" y2="3"/>
          </svg>
          CSV
        </button>
      </div>
    </header>

    <div id="progressWrap" class="progress-bar-wrap" role="status" aria-live="polite">
      <div class="progress-meta">
        <span id="progressText">Scanning...</span>
        <span id="progressPct">0%</span>
      </div>
      <div class="progress-track"><div id="progressFill" class="progress-fill"></div></div>
    </div>

    <section class="hud" aria-label="Network summary">
      <div class="card" data-tip-title="Active Subnet" data-tip="The range of local IP addresses assigned to your Wi-Fi network that NETRECON is scanning.">
        <div class="card-head"><div class="card-label">Active Subnet</div><span class="card-idx">01</span></div>
        <div id="hudSubnet" class="card-value">-</div>
      </div>
      <div class="card" data-tip-title="Local IP / Gateway" data-tip="Your computer's local network address (left) and your main Wi-Fi router's address (right).">
        <div class="card-head"><div class="card-label">Local IP / Gateway</div><span class="card-idx">02</span></div>
        <div id="hudLocalGw" class="card-value soft">-</div>
      </div>
      <div class="card" data-tip-title="Live Hosts" data-tip="Total phones, computers, TVs, speakers, and smart gadgets currently active on your network.">
        <div class="card-head"><div class="card-label">Live Hosts</div><span class="card-idx">03</span></div>
        <div id="hudHosts" class="card-value mint">0</div>
      </div>
      <div class="card" data-tip-title="Open Services" data-tip="Active network ports accepting connections right now (such as web admin pages, file sharing, or casting).">
        <div class="card-head"><div class="card-label">Open Services</div><span class="card-idx">04</span></div>
        <div id="hudPorts" class="card-value purple">0</div>
      </div>
      <div id="hudAlertCard" class="card" data-tip-title="Diff Alerts" data-tip="Brand-new devices or newly opened network ports spotted since your previous scan.">
        <div class="card-head"><div class="card-label">Diff Alerts</div><span class="card-idx">05</span></div>
        <div id="hudAlerts" class="card-value mint">0 CLEAN</div>
      </div>
    </section>

    <div id="noticeStack" class="notice-stack"></div>

    <main class="panel">
      <div class="view-bar">
        <div class="view-tabs" role="tablist" aria-label="Dashboard views">
          <button type="button" class="view-tab" role="tab" data-view="table" aria-selected="true" data-tip-title="Hosts Table" data-tip="A detailed spreadsheet view of every device found on your Wi-Fi, with search, filters, and sorting.">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/></svg>
            Hosts Table
          </button>
          <button type="button" class="view-tab" role="tab" data-view="topology" aria-selected="false" data-tip-title="Topology Map" data-tip="A visual radar map placing your main router at the center with every connected device orbiting around it.">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><line x1="9.7" y1="10.2" x2="6.6" y2="7.5"/><line x1="14.3" y1="10.2" x2="17.4" y2="7.5"/><line x1="9.7" y1="13.8" x2="6.6" y2="16.5"/><line x1="14.3" y1="13.8" x2="17.4" y2="16.5"/></svg>
            Topology Map
          </button>
          <button type="button" class="view-tab" role="tab" data-view="activity" aria-selected="false" data-tip-title="Activity Log" data-tip="A chronological timeline showing when devices joined your Wi-Fi, went offline, or opened new services.">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
            Activity Log
            <span id="eventCountBadge" class="tab-badge">0</span>
          </button>
        </div>
        <div class="view-hint">CLICK ANY HOST ROW OR NODE TO INSPECT, LABEL, OR DEEP-SCAN</div>
      </div>

      <div id="filterControls" class="controls">
        <div class="search-wrap">
          <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="11" cy="11" r="8"/>
            <line x1="21" y1="21" x2="16.65" y2="16.65"/>
          </svg>
          <input
            id="searchInput"
            class="search-input"
            type="search"
            placeholder="Filter IP, label, hostname, MAC, vendor, service, or banner (press /)..."
            aria-label="Search hosts and services"
          >
        </div>
        <div class="filters" role="group" aria-label="Quick filters">
          <button type="button" class="chip" data-filter="all" aria-pressed="true" data-tip-title="All Devices" data-tip="Show every device currently detected on your network.">All</button>
          <button type="button" class="chip chip-alert" data-filter="alerts" aria-pressed="false" data-tip-title="Alerts Filter" data-tip="Show only brand-new devices or devices with newly opened ports since the last scan.">Alerts</button>
          <button type="button" class="chip" data-filter="untrusted" aria-pressed="false" data-tip-title="Untrusted Devices" data-tip="Show devices you haven't marked as 'Trusted' yet — ideal for spotting unfamiliar guests on your Wi-Fi.">Untrusted</button>
          <button type="button" class="chip" data-filter="ports" aria-pressed="false" data-tip-title="Open Ports" data-tip="Show devices running active network services (like web admin pages, media servers, or file sharing).">Open Ports</button>
          <button type="button" class="chip" data-filter="web" aria-pressed="false" data-tip-title="HTTP / Web" data-tip="Show devices hosting a web interface or setup page you can open in a web browser.">HTTP/Web</button>
          <button type="button" class="chip" data-filter="remote" aria-pressed="false" data-tip-title="SSH / RDP / SMB" data-tip="Show devices with remote control or file sharing open (SSH terminal, Remote Desktop, or Windows file shares).">SSH/RDP/SMB</button>
        </div>
        <div id="visibleCount" class="count-pill">0 hosts</div>
      </div>

      <div id="paneTable" class="view-pane active">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th data-tip-title="Status Badges" data-tip="Shows whether a device is known (LIVE), newly spotted (NEW MAC), trusted, this device (LOCAL), or your router (GW).">Status</th>
                <th class="sortable" data-sort="ip" aria-sort="ascending" data-tip-title="IP Address" data-tip="The local address your router gave this device. Click an IP to copy it, or click here to sort.">IP Address<span class="sort-ind" aria-hidden="true">▲</span></th>
                <th class="sortable" data-sort="hostname" aria-sort="none" data-tip-title="Device / Hostname" data-tip="The device's friendly name, hardware model, or custom nickname you assigned.">Device / Hostname<span class="sort-ind" aria-hidden="true">↕</span></th>
                <th data-tip-title="MAC Address" data-tip="A unique hardware ID built into the device's Wi-Fi chip. Modern phones often randomize this for privacy.">MAC Address</th>
                <th class="sortable" data-sort="vendor" aria-sort="none" data-tip-title="Hardware Vendor" data-tip="The manufacturer of the device or its wireless chip, looked up from its MAC address.">Vendor<span class="sort-ind" aria-hidden="true">↕</span></th>
                <th class="sortable" data-sort="ports" aria-sort="none" data-tip-title="Open Ports & Banners" data-tip="Active network doors (ports) listening on this device and the software or TLS certificate responding behind them.">Open Ports &amp; Banners<span class="sort-ind" aria-hidden="true">↕</span></th>
                <th class="sortable" data-sort="rtt" aria-sort="none" style="text-align:right" data-tip-title="RTT (Response Time)" data-tip="Round-Trip Time in milliseconds — how fast the device replied over your Wi-Fi (lower is faster).">RTT<span class="sort-ind" aria-hidden="true">↕</span></th>
              </tr>
            </thead>
            <tbody id="hostsBody">
              <tr><td colspan="7" class="empty-state">Loading scan data...</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <div id="paneTopology" class="view-pane">
        <div class="topo-wrap">
          <svg id="topoSvg" class="topo-svg" viewBox="0 0 1000 500" role="img" aria-label="Local network topology graph"></svg>
          <div id="topoTooltip" class="topo-tooltip"></div>
          <div class="topo-legend">
            <span class="legend-item"><span class="legend-dot" style="background:#a855f7;box-shadow:0 0 8px #a855f7"></span>Gateway</span>
            <span class="legend-item"><span class="legend-dot" style="background:#00d4ff;box-shadow:0 0 8px #00d4ff"></span>Local Device</span>
            <span class="legend-item"><span class="legend-dot" style="background:#34d399;box-shadow:0 0 8px #34d399"></span>Trusted</span>
            <span class="legend-item"><span class="legend-dot" style="background:#f43f8e;box-shadow:0 0 8px #f43f8e"></span>Alert / New</span>
            <span class="legend-item"><span class="legend-dot" style="background:#6366f1"></span>Live Host</span>
          </div>
        </div>
      </div>

      <div id="paneActivity" class="view-pane">
        <div class="activity-wrap">
          <ul id="activityList" class="timeline">
            <li class="empty-state">Loading activity log...</li>
          </ul>
        </div>
      </div>
    </main>

    <footer>
      <span id="footerTimestamp">Last scan: -</span>
      <span id="footerPlatform">Platform: -</span>
    </footer>
  </div>

  <!-- Host Detail Slide-Over Drawer -->
  <div id="drawerBackdrop" class="drawer-backdrop"></div>
  <aside id="hostDrawer" class="drawer" role="dialog" aria-modal="true" aria-labelledby="drawerTitle" aria-hidden="true">
    <div class="drawer-head">
      <div style="display:flex;align-items:center;gap:12px;min-width:0;">
        <div id="drawerIcon" class="dev-icon" aria-hidden="true"></div>
        <div style="min-width:0;">
          <h2 id="drawerTitle" class="drawer-title">Host Details</h2>
          <div id="drawerSub" class="drawer-sub">-</div>
        </div>
      </div>
      <button id="drawerCloseBtn" type="button" class="drawer-close" aria-label="Close host details">&times;</button>
    </div>
    <div id="drawerBody" class="drawer-body"></div>
  </aside>

  <div id="toast" class="toast" role="status" aria-live="polite"></div>
  <div id="cyberTip" class="cyber-tip" role="tooltip" aria-hidden="true"></div>

<script>
(function () {
  "use strict";

  let scanData = null;
  let eventsData = [];
  let activeView = "table";
  let activeFilter = "all";
  let sortKey = "ip";
  let sortDir = 1;
  let pollTimer = null;
  let watchTimer = null;
  let toastTimer = null;
  let notifyEnabled = false;
  let selectedIp = null;
  let lastNotifiedTimestamp = null;

  const HTTP_LINK_PORTS = new Set([80, 81, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8088, 8090, 8096, 8123, 8200, 8888, 9000, 9090, 32400]);
  const HTTPS_LINK_PORTS = new Set([443, 4443, 5001, 5986, 6443, 7443, 8443, 9443]);

  const el = (id) => document.getElementById(id);

  const TYPE_LABELS = {
    router: "Router / Mesh",
    pc: "Computer / PC",
    mobile: "Phone / Tablet",
    tv: "Smart TV / Display",
    speaker: "Smart Speaker / Cast",
    console: "Game Console",
    iot: "Smart Home / IoT",
    printer: "Printer",
    server: "Server / NAS",
    unknown: "Network Device",
  };

  function deviceIconSvg(type) {
    switch (type) {
      case "router":
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="17" r="1" fill="currentColor"/><circle cx="11" cy="17" r="1" fill="currentColor"/><path d="M8.5 9.5a5 5 0 0 1 7 0"/><path d="M5.5 6.5a9.5 9.5 0 0 1 13 0"/></svg>';
      case "pc":
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="12" rx="2"/><line x1="8" y1="20" x2="16" y2="20"/><line x1="12" y1="16" x2="12" y2="20"/></svg>';
      case "mobile":
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="6" y="2" width="12" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg>';
      case "tv":
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="5" width="20" height="13" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/></svg>';
      case "speaker":
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="2" width="14" height="20" rx="3"/><circle cx="12" cy="14" r="4"/><circle cx="12" cy="6.5" r="1" fill="currentColor"/></svg>';
      case "console":
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="7" width="20" height="10" rx="4"/><line x1="7" y1="10" x2="7" y2="14"/><line x1="5" y1="12" x2="9" y2="12"/><circle cx="16.5" cy="11" r="1" fill="currentColor"/><circle cx="18.5" cy="13" r="1" fill="currentColor"/></svg>';
      case "iot":
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18h6"/><path d="M10 22h4"/><path d="M12 2a7 7 0 0 0-4 12.7V17h8v-2.3A7 7 0 0 0 12 2z"/></svg>';
      case "printer":
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/></svg>';
      case "server":
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><circle cx="7" cy="6.5" r="1" fill="currentColor"/><circle cx="7" cy="17.5" r="1" fill="currentColor"/></svg>';
      default:
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="2.5" fill="currentColor"/></svg>';
    }
  }

  function showToast(msg) {
    const t = el("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove("show"), 2000);
  }

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function ipToInt(ip) {
    return String(ip || "0.0.0.0")
      .split(".")
      .reduce((acc, oct) => (acc << 8) + (parseInt(oct, 10) || 0), 0) >>> 0;
  }

  function hostHasAlert(h) {
    return Boolean(h.is_new_mac || h.is_new_host || (h.new_ports && h.new_ports.length > 0));
  }

  function hostDisplayName(h) {
    return h.label || h.friendly_name || h.hostname || h.ip;
  }

  function matchesFilter(h) {
    if (activeFilter === "alerts" && !hostHasAlert(h)) return false;
    if (activeFilter === "untrusted" && (h.trusted || h.is_local || h.is_gateway)) return false;
    if (activeFilter === "ports" && (!h.ports || h.ports.length === 0)) return false;
    if (activeFilter === "web") {
      if (!h.ports || !h.ports.some((p) => HTTP_LINK_PORTS.has(Number(p.port)) || HTTPS_LINK_PORTS.has(Number(p.port)))) return false;
    }
    if (activeFilter === "remote") {
      const remPorts = new Set([21, 22, 23, 139, 445, 3389, 5900, 5985]);
      if (!h.ports || !h.ports.some((p) => remPorts.has(Number(p.port)))) return false;
    }

    const q = el("searchInput").value.trim().toLowerCase();
    if (!q) return true;

    const portBlob = (h.ports || []).map((p) => `${p.port} ${p.service} ${p.banner || ""}`).join(" ");
    const svcBlob = (h.services || []).join(" ");
    const haystack = `${h.ip} ${h.label || ""} ${h.friendly_name || ""} ${h.hostname || ""} ${h.mac || ""} ${h.vendor || ""} ${h.model || ""} ${h.device_type || ""} ${h.notes || ""} ${svcBlob} ${portBlob}`.toLowerCase();
    return haystack.includes(q);
  }

  function sortHosts(list) {
    return list.slice().sort((a, b) => {
      let cmp = 0;
      if (sortKey === "ip") {
        cmp = ipToInt(a.ip) - ipToInt(b.ip);
      } else if (sortKey === "hostname") {
        cmp = hostDisplayName(a).localeCompare(hostDisplayName(b));
      } else if (sortKey === "vendor") {
        cmp = (a.vendor || "").localeCompare(b.vendor || "");
      } else if (sortKey === "ports") {
        cmp = (a.ports ? a.ports.length : 0) - (b.ports ? b.ports.length : 0);
      } else if (sortKey === "rtt") {
        const ra = a.latency_ms == null ? 999999 : Number(a.latency_ms);
        const rb = b.latency_ms == null ? 999999 : Number(b.latency_ms);
        cmp = ra - rb;
      }
      return cmp * sortDir;
    });
  }

  function updateSortHeaders() {
    document.querySelectorAll("th.sortable").forEach((th) => {
      const ind = th.querySelector(".sort-ind");
      if (th.dataset.sort === sortKey) {
        th.setAttribute("aria-sort", sortDir === 1 ? "ascending" : "descending");
        if (ind) ind.textContent = sortDir === 1 ? "▲" : "▼";
      } else {
        th.setAttribute("aria-sort", "none");
        if (ind) ind.textContent = "↕";
      }
    });
  }

  function renderNotices(data) {
    const stack = el("noticeStack");
    const parts = [];

    const diff = data.diff || {};
    const newMacs = diff.new_macs || [];
    const newHosts = diff.new_hosts || [];
    const newPorts = diff.new_ports || [];

    if (newMacs.length || newHosts.length || newPorts.length) {
      const items = [];
      for (const m of newMacs) {
        items.push(`<li><span class="badge b-new">NEW MAC</span> <strong>${esc(m.ip)}</strong> ${m.hostname ? "(" + esc(m.hostname) + ")" : ""} &mdash; ${esc(m.mac)} [${esc(m.vendor)}]</li>`);
      }
      for (const h of newHosts) {
        items.push(`<li><span class="badge b-new">NEW HOST</span> <strong>${esc(h.ip)}</strong> ${h.hostname ? "(" + esc(h.hostname) + ")" : ""}</li>`);
      }
      for (const p of newPorts) {
        items.push(`<li><span class="badge b-portnew">NEW PORT</span> <strong>${esc(p.ip)}:${esc(p.port)}/${esc(p.service)}</strong> ${p.banner ? "&mdash; " + esc(p.banner) : ""}</li>`);
      }
      parts.push(`<section class="alert-panel"><h2>Diff Alerts vs Previous Scan (${esc(diff.previous_timestamp || "prior")})</h2><ul class="alert-list">${items.join("")}</ul></section>`);
    }

    for (const w of data.warnings || []) {
      parts.push(`<div class="warn-panel"><strong>!</strong><span>${esc(w)}</span></div>`);
    }

    stack.innerHTML = parts.join("");
  }

  function renderTable() {
    const tbody = el("hostsBody");
    if (!scanData || !Array.isArray(scanData.hosts)) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No scan data available yet.</td></tr>';
      return;
    }

    const filtered = sortHosts(scanData.hosts.filter(matchesFilter));
    el("visibleCount").textContent = `${filtered.length} / ${scanData.hosts.length} hosts`;

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No hosts match the active filter.</td></tr>';
      return;
    }

    const rows = filtered.map((h) => {
      const badges = [];
      if (h.is_new_mac) badges.push('<span class="badge b-new">NEW MAC</span>');
      else if (h.is_new_host) badges.push('<span class="badge b-new">NEW HOST</span>');
      else if (h.new_ports && h.new_ports.length) badges.push('<span class="badge b-portnew">+PORT</span>');
      else badges.push('<span class="badge b-ok">LIVE</span>');

      if (h.trusted) badges.push('<span class="badge b-trusted">TRUSTED</span>');
      if (h.is_local) badges.push('<span class="badge b-local">LOCAL</span>');
      if (h.is_gateway) badges.push('<span class="badge b-gw">GW</span>');

      const dtype = h.device_type || "unknown";
      const primary = h.label || h.friendly_name || h.hostname || "-";
      const subParts = [];
      if (h.label && (h.friendly_name || h.hostname)) subParts.push(h.friendly_name || h.hostname);
      else if (h.friendly_name && h.hostname && h.friendly_name !== h.hostname) subParts.push(h.hostname);
      if (h.model) subParts.push(h.model);
      const subHtml = subParts.length ? `<div class="host-sub">${esc(subParts.join(" · "))}</div>` : "";
      const svcHtml = (h.services && h.services.length)
        ? `<div class="svc-tags">${h.services.slice(0, 3).map((s) => `<span class="svc-tag">${esc(s)}</span>`).join("")}</div>`
        : "";

      let portsHtml = '<span style="color:var(--text-muted)">-</span>';
      if (h.ports && h.ports.length) {
        portsHtml = '<div class="port-list">' + h.ports.map((p) => {
          const cls = p.is_new ? "port-pill is-new" : "port-pill";
          const prefix = p.is_new ? "NEW " : "";
          const banner = p.banner ? `<span class="port-banner">${esc(p.banner)}</span>` : "";
          return `<div class="port-item"><span class="${cls}">${prefix}${esc(p.port)}/${esc(p.service)}</span>${banner}</div>`;
        }).join("") + "</div>";
      }

      const rtt = h.latency_ms != null ? `${esc(h.latency_ms)} ms` : "-";
      const rowCls = hostHasAlert(h) ? "host-row row-alert" : "host-row";
      const macText = h.mac || "N/A";
      const macCell = h.mac
        ? `<button type="button" class="copy-btn" data-copy="${esc(h.mac)}" title="Copy MAC">${esc(macText)}</button>`
        : esc(macText);

      return `<tr class="${rowCls}" data-ip="${esc(h.ip)}">
        <td><div class="badge-group">${badges.join("")}</div></td>
        <td class="ip-cell"><button type="button" class="copy-btn" data-copy="${esc(h.ip)}" title="Copy IP">${esc(h.ip)}</button></td>
        <td class="host-cell">
          <div class="host-identity">
            <div class="dev-icon type-${esc(dtype)}" title="${esc(TYPE_LABELS[dtype] || dtype)}">${deviceIconSvg(dtype)}</div>
            <div>
              <div class="${h.label ? "host-primary" : ""}">${esc(primary)}</div>
              ${subHtml}
              ${svcHtml}
            </div>
          </div>
        </td>
        <td class="mac-cell">${macCell}</td>
        <td class="vendor-cell">${esc(h.vendor || "Unknown")}</td>
        <td>${portsHtml}</td>
        <td class="rtt-cell">${rtt}</td>
      </tr>`;
    });

    tbody.innerHTML = rows.join("");
  }

  function renderTopology() {
    const svg = el("topoSvg");
    if (!scanData || !Array.isArray(scanData.hosts)) {
      svg.innerHTML = "";
      return;
    }
    const filtered = sortHosts(scanData.hosts.filter(matchesFilter));
    const W = 1000, H = 500, cx = W / 2, cy = H / 2;

    const gw = filtered.find((h) => h.is_gateway) || scanData.hosts.find((h) => h.is_gateway) || null;
    const peers = filtered.filter((h) => !gw || h.ip !== gw.ip);

    const defs = `
      <defs>
        <radialGradient id="gwGlow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="#a855f7" stop-opacity="0.6"/>
          <stop offset="100%" stop-color="#a855f7" stop-opacity="0"/>
        </radialGradient>
        <linearGradient id="linkGrad" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stop-color="#a855f7" stop-opacity="0.7"/>
          <stop offset="100%" stop-color="#00d4ff" stop-opacity="0.7"/>
        </linearGradient>
        <linearGradient id="sweepGrad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#00d4ff" stop-opacity="0.22"/>
          <stop offset="100%" stop-color="#a855f7" stop-opacity="0"/>
        </linearGradient>
      </defs>`;

    const crosshairs = `
      <line x1="${cx}" y1="16" x2="${cx}" y2="${H - 16}" stroke="rgba(0,212,255,0.09)" stroke-dasharray="3 6"/>
      <line x1="40" y1="${cy}" x2="${W - 40}" y2="${cy}" stroke="rgba(168,85,247,0.09)" stroke-dasharray="3 6"/>
      <path class="topo-sweep" d="M ${cx} ${cy} L ${cx} ${cy - 220} A 220 220 0 0 1 ${cx + 155} ${cy - 155} Z" fill="url(#sweepGrad)"/>`;

    const rings = [95, 165, 220].map(
      (r) => `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="rgba(56,189,248,0.16)" stroke-dasharray="4 6"/>`
    ).join("");

    const lines = [];
    const nodes = [];

    function nodeColor(h) {
      if (hostHasAlert(h)) return "#f43f8e";
      if (h.is_gateway) return "#a855f7";
      if (h.is_local) return "#00d4ff";
      if (h.trusted) return "#34d399";
      return "#6366f1";
    }

    peers.forEach((h, idx) => {
      const count = Math.max(1, peers.length);
      const angle = (idx / count) * Math.PI * 2 - Math.PI / 2;
      const ringRadius = count > 14 ? (idx % 2 === 0 ? 158 : 212) : 185;
      const rx = ringRadius * 1.54;
      const ry = ringRadius * 0.90;
      const x = cx + Math.cos(angle) * rx;
      const y = cy + Math.sin(angle) * ry;
      const col = nodeColor(h);
      const dash = hostHasAlert(h) ? ' stroke-dasharray="5 4"' : "";

      lines.push(
        `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" stroke="${hostHasAlert(h) ? "#f43f8e" : "url(#linkGrad)"}" stroke-width="${h.is_local ? 2.2 : 1.3}" stroke-opacity="0.58"${dash}/>`
      );

      const shortName = hostDisplayName(h);
      const trimmed = shortName.length > 18 ? shortName.slice(0, 17) + "…" : shortName;
      const portCount = h.ports ? h.ports.length : 0;

      nodes.push(`
        <g class="topo-node" data-ip="${esc(h.ip)}" transform="translate(${x.toFixed(1)},${y.toFixed(1)})">
          <circle class="topo-halo" r="25" fill="${col}" opacity="0.18"/>
          <circle r="16" fill="#090d20" stroke="${col}" stroke-width="2.2"/>
          <text y="4" text-anchor="middle" fill="#eef2ff" font-size="9.5" font-family="ui-monospace,monospace" font-weight="700">${esc(h.ip.split(".").pop())}</text>
          ${portCount ? `<circle cx="13" cy="-12" r="7.5" fill="#00d4ff"/><text x="13" y="-9" text-anchor="middle" fill="#05060e" font-size="8.5" font-weight="800">${portCount}</text>` : ""}
          <text y="29" text-anchor="middle" fill="#eef2ff" font-size="11" font-family="system-ui,sans-serif" font-weight="600">${esc(trimmed)}</text>
          <text y="41" text-anchor="middle" fill="#8b96b8" font-size="9.2" font-family="ui-monospace,monospace">${esc(h.vendor ? (h.vendor.length > 16 ? h.vendor.slice(0, 15) + "…" : h.vendor) : h.ip)}</text>
        </g>`);
    });

    // Center gateway hub
    if (gw) {
      const gwTitle = hostDisplayName(gw);
      nodes.push(`
        <g class="topo-node" data-ip="${esc(gw.ip)}" transform="translate(${cx},${cy})">
          <circle r="54" fill="url(#gwGlow)"/>
          <circle class="topo-halo" r="33" fill="#a855f7" opacity="0.26"/>
          <circle r="23" fill="#0f1430" stroke="#a855f7" stroke-width="2.8"/>
          <text y="4" text-anchor="middle" fill="#ffffff" font-size="10.5" font-family="ui-monospace,monospace" font-weight="800">GW</text>
          <text y="38" text-anchor="middle" fill="#ffffff" font-size="12" font-family="system-ui,sans-serif" font-weight="700">${esc(gwTitle)}</text>
          <text y="51" text-anchor="middle" fill="#c084fc" font-size="10" font-family="ui-monospace,monospace">${esc(gw.ip)}</text>
        </g>`);
    } else {
      nodes.push(`
        <g transform="translate(${cx},${cy})">
          <circle r="26" fill="#0f1430" stroke="#6366f1" stroke-width="2"/>
          <text y="4" text-anchor="middle" fill="#c084fc" font-size="10" font-family="ui-monospace,monospace" font-weight="700">LAN</text>
        </g>`);
    }

    svg.innerHTML = defs + crosshairs + rings + lines.join("") + nodes.join("");
  }

  function renderActivity() {
    const list = el("activityList");
    el("eventCountBadge").textContent = String(eventsData.length);
    if (!eventsData.length) {
      list.innerHTML = '<li class="empty-state">No activity events recorded yet.</li>';
      return;
    }
    list.innerHTML = eventsData.map((ev) => {
      const ipBtn = ev.ip
        ? `<button type="button" class="copy-btn" data-inspect-ip="${esc(ev.ip)}" style="color:var(--blue);font-family:var(--mono);font-size:0.76rem;margin-top:4px;">Inspect ${esc(ev.ip)} &rarr;</button>`
        : "";
      return `<li class="timeline-item">
        <span class="timeline-dot sev-${esc(ev.severity || "info")}"></span>
        <div class="timeline-body">
          <div class="timeline-title">${esc(ev.title)}</div>
          <div class="timeline-detail">${esc(ev.detail || "")}</div>
          ${ipBtn}
        </div>
        <span class="timeline-time">${esc((ev.timestamp || "").replace("T", " ").replace("+00:00", " UTC"))}</span>
      </li>`;
    }).join("");
  }

  function openDrawer(ip) {
    if (!scanData || !Array.isArray(scanData.hosts)) return;
    const h = scanData.hosts.find((x) => x.ip === ip);
    if (!h) return;
    selectedIp = ip;

    const dtype = h.device_type || "unknown";
    const dIcon = el("drawerIcon");
    dIcon.className = `dev-icon type-${dtype}`;
    dIcon.innerHTML = deviceIconSvg(dtype);

    el("drawerTitle").textContent = hostDisplayName(h);
    el("drawerSub").textContent = `${h.ip} · ${TYPE_LABELS[dtype] || dtype}`;

    const badges = [];
    if (h.is_new_mac) badges.push('<span class="badge b-new">NEW MAC</span>');
    else if (h.is_new_host) badges.push('<span class="badge b-new">NEW HOST</span>');
    else badges.push('<span class="badge b-ok">LIVE</span>');
    if (h.trusted) badges.push('<span class="badge b-trusted">TRUSTED</span>');
    if (h.is_local) badges.push('<span class="badge b-local">LOCAL</span>');
    if (h.is_gateway) badges.push('<span class="badge b-gw">GW</span>');

    let portsHtml = '<div style="color:var(--text-muted);font-size:0.84rem;">No open ports detected on default scan. Run a Deep Port Scan below to check Top 100 ports.</div>';
    if (h.ports && h.ports.length) {
      portsHtml = h.ports.map((p) => {
        const pnum = Number(p.port);
        let linkHtml = "";
        if (HTTPS_LINK_PORTS.has(pnum)) {
          linkHtml = `<a class="open-link" href="https://${esc(h.ip)}:${pnum}" target="_blank" rel="noopener noreferrer">Open &nearr;</a>`;
        } else if (HTTP_LINK_PORTS.has(pnum)) {
          linkHtml = `<a class="open-link" href="http://${esc(h.ip)}:${pnum}" target="_blank" rel="noopener noreferrer">Open &nearr;</a>`;
        }
        return `<div class="drawer-port-row">
          <div>
            <span class="port-pill ${p.is_new ? "is-new" : ""}">${p.is_new ? "NEW " : ""}${esc(p.port)}/${esc(p.service)}</span>
            ${p.banner ? `<div class="port-banner" style="margin-top:4px;">${esc(p.banner)}</div>` : ""}
          </div>
          ${linkHtml}
        </div>`;
      }).join("");
    }

    const dkey = h.device_key || h.mac || `ip:${h.ip}`;

    el("drawerBody").innerHTML = `
      <div class="badge-group">${badges.join("")}</div>

      <section class="drawer-section">
        <h3>Device Label &amp; Trust</h3>
        <form id="deviceMetaForm">
          <div class="field">
            <label for="metaLabelInput">Custom Nickname</label>
            <input id="metaLabelInput" class="text-input" type="text" maxlength="64" placeholder="e.g. Living Room TV, Main PC..." value="${esc(h.label || "")}">
          </div>
          <div class="field">
            <label for="metaNotesInput">Notes</label>
            <input id="metaNotesInput" class="text-input" type="text" maxlength="240" placeholder="Location, owner, or port notes..." value="${esc(h.notes || "")}">
          </div>
          <div class="trust-row">
            <div>
              <div style="font-size:0.84rem;font-weight:600;color:var(--text);">Trusted Device</div>
              <div style="font-size:0.74rem;color:var(--text-muted);">Mark known hardware to separate it from unknown guests</div>
            </div>
            <input id="metaTrustedInput" type="checkbox" ${h.trusted ? "checked" : ""}>
          </div>
          <div class="drawer-actions">
            <button type="submit" class="btn btn-primary" style="flex:1;">Save Device Info</button>
          </div>
        </form>
      </section>

      <section class="drawer-section">
        <h3>Hardware &amp; Discovery</h3>
        <div class="meta-grid">
          <div class="meta-item"><label>IP Address</label><div class="meta-val"><button type="button" class="copy-btn" data-copy="${esc(h.ip)}">${esc(h.ip)}</button></div></div>
          <div class="meta-item"><label>MAC Address</label><div class="meta-val">${h.mac ? `<button type="button" class="copy-btn" data-copy="${esc(h.mac)}">${esc(h.mac)}</button>` : "N/A"}</div></div>
          <div class="meta-item"><label>Vendor</label><div class="meta-val" style="color:var(--purple-light)">${esc(h.vendor || "Unknown")}</div></div>
          <div class="meta-item"><label>Discovery / RTT</label><div class="meta-val">${esc(h.discovery || "PROBE")} · ${h.latency_ms != null ? esc(h.latency_ms) + " ms" : "-"}</div></div>
          <div class="meta-item"><label>Hostname</label><div class="meta-val">${esc(h.hostname || "-")}</div></div>
          <div class="meta-item"><label>Model / UPnP</label><div class="meta-val">${esc(h.model || h.friendly_name || "-")}</div></div>
          <div class="meta-item" style="grid-column:1/-1;"><label>mDNS / UPnP Services</label><div class="meta-val">${(h.services && h.services.length) ? esc(h.services.join(", ")) : "-"}</div></div>
        </div>
      </section>

      <section class="drawer-section">
        <h3>Open Ports &amp; Services (${h.ports ? h.ports.length : 0})</h3>
        <div>${portsHtml}</div>
        <div class="drawer-actions">
          <button id="deepScanBtn" type="button" class="btn" style="flex:1;" data-tip-title="Deep Port Scan" data-tip="Checks 100 common network ports on this single device to uncover hidden web panels, file shares, or admin tools.">Deep Port Scan (Top 100 Ports)</button>
        </div>
      </section>
    `;

    el("deviceMetaForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        device_key: dkey,
        label: el("metaLabelInput").value.trim(),
        trusted: el("metaTrustedInput").checked,
        notes: el("metaNotesInput").value.trim(),
      };
      try {
        const resp = await fetch("/api/device", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (!resp.ok) throw new Error("Save failed");
        h.label = payload.label;
        h.trusted = payload.trusted;
        h.notes = payload.notes;
        showToast(`Saved ${payload.label || h.ip}`);
        renderActiveViews();
        openDrawer(h.ip);
      } catch (_) {
        showToast("Failed to save device info");
      }
    });

    el("deepScanBtn").addEventListener("click", async () => {
      const btn = el("deepScanBtn");
      btn.disabled = true;
      btn.textContent = "Scanning Top 100 ports...";
      try {
        const resp = await fetch("/api/deep-scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ip: h.ip }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "Deep scan failed");
        const idx = scanData.hosts.findIndex((x) => x.ip === h.ip);
        if (idx >= 0 && data.host) {
          scanData.hosts[idx] = data.host;
          scanData.open_port_count = scanData.hosts.reduce((s, x) => s + (x.ports ? x.ports.length : 0), 0);
        }
        showToast(`Deep scan complete: ${(data.host.ports || []).length} open port(s)`);
        renderAll(scanData);
        fetchEvents();
        openDrawer(h.ip);
      } catch (err) {
        showToast(err.message || "Deep scan failed");
        btn.disabled = false;
        btn.textContent = "Deep Port Scan (Top 100 Ports)";
      }
    });

    el("drawerBackdrop").classList.add("open");
    el("hostDrawer").classList.add("open");
    el("hostDrawer").setAttribute("aria-hidden", "false");
  }

  function closeDrawer() {
    selectedIp = null;
    el("drawerBackdrop").classList.remove("open");
    el("hostDrawer").classList.remove("open");
    el("hostDrawer").setAttribute("aria-hidden", "true");
  }

  function renderActiveViews() {
    renderTable();
    if (activeView === "topology") renderTopology();
    if (activeView === "activity") renderActivity();
  }

  function maybeNotifyAlerts(data) {
    if (!notifyEnabled || !("Notification" in window) || Notification.permission !== "granted") return;
    if (!data || !data.timestamp || data.timestamp === lastNotifiedTimestamp) return;
    const diff = data.diff || {};
    const count = (diff.new_macs || []).length + (diff.new_hosts || []).length + (diff.new_ports || []).length;
    if (count > 0) {
      lastNotifiedTimestamp = data.timestamp;
      new Notification("NETRECON Network Alert", {
        body: `${count} new device or port change(s) detected on ${data.subnet || "LAN"}.`,
      });
    }
  }

  function renderAll(data) {
    scanData = data;
    const diff = data.diff || {};
    const alertTotal = (diff.new_macs || []).length + (diff.new_hosts || []).length + (diff.new_ports || []).length;

    el("versionPill").textContent = `v${data.version || "1.1.0"}`;
    el("hudSubnet").textContent = data.subnet || "-";
    const gwLabel = data.gateway_inferred ? `${data.gateway}*` : data.gateway;
    el("hudLocalGw").textContent = `${data.local_ip || "-"} / ${gwLabel || "-"}`;
    el("hudHosts").textContent = String(data.host_count || 0);
    el("hudPorts").textContent = String(data.open_port_count || 0);
    el("hudAlerts").textContent = alertTotal ? `${alertTotal} ALERT${alertTotal > 1 ? "S" : ""}` : "0 CLEAN";
    el("hudAlerts").className = alertTotal ? "card-value alert" : "card-value mint";
    el("hudAlertCard").className = alertTotal ? "card alert-hot" : "card";

    el("subMeta").textContent = `${data.subnet || ""} · ${data.duration_s || 0}s scan · ${data.platform || ""}`;
    el("footerTimestamp").textContent = `Last scan: ${data.timestamp || "-"}`;
    const ouiInfo = data.oui_source ? ` · OUI: ${data.oui_source}` : "";
    el("footerPlatform").textContent = `Platform: ${data.platform || "-"}${ouiInfo}`;

    renderNotices(data);
    renderActiveViews();
    maybeNotifyAlerts(data);
  }

  async function fetchScan() {
    try {
      const resp = await fetch("/api/scan", { cache: "no-store" });
      if (!resp.ok) return;
      const data = await resp.json();
      if (data && data.hosts) renderAll(data);
    } catch (_) {}
  }

  async function fetchEvents() {
    try {
      const resp = await fetch("/api/events", { cache: "no-store" });
      if (!resp.ok) return;
      const data = await resp.json();
      if (data && Array.isArray(data.events)) {
        eventsData = data.events;
        renderActivity();
      }
    } catch (_) {}
  }

  function setScanningUI(active, message, pct) {
    el("rescanBtn").disabled = active;
    el("statusLed").className = active ? "led scanning" : "led";
    const stTag = el("consoleStatusTag");
    if (stTag) stTag.textContent = active ? "SCANNING" : "MONITORING";
    el("progressWrap").className = active ? "progress-bar-wrap active" : "progress-bar-wrap";
    if (message) el("progressText").textContent = message;
    if (typeof pct === "number") {
      const clamped = Math.max(0, Math.min(100, Math.round(pct)));
      el("progressPct").textContent = `${clamped}%`;
      el("progressFill").style.width = `${clamped}%`;
    }
  }

  async function pollStatus() {
    try {
      const resp = await fetch("/api/status", { cache: "no-store" });
      if (!resp.ok) return;
      const st = await resp.json();
      if (st.running) {
        const pct = st.total > 0 ? (st.done / st.total) * 100 : 10;
        setScanningUI(true, `[${String(st.phase || "scan").toUpperCase()}] ${st.message || "Working..."}`, pct);
      } else {
        setScanningUI(false, "", 100);
        if (pollTimer) {
          clearInterval(pollTimer);
          pollTimer = null;
        }
        await Promise.all([fetchScan(), fetchEvents()]);
        if (selectedIp) openDrawer(selectedIp);
      }
    } catch (_) {}
  }

  async function triggerRescan() {
    setScanningUI(true, "Starting network rescan...", 5);
    try {
      await fetch("/api/rescan", { method: "POST" });
      if (!pollTimer) {
        pollTimer = setInterval(pollStatus, 650);
      }
    } catch (_) {
      setScanningUI(false, "", 0);
    }
  }

  function setView(viewName) {
    activeView = viewName;
    document.querySelectorAll(".view-tab").forEach((btn) => {
      btn.setAttribute("aria-selected", String(btn.dataset.view === viewName));
    });
    el("paneTable").classList.toggle("active", viewName === "table");
    el("paneTopology").classList.toggle("active", viewName === "topology");
    el("paneActivity").classList.toggle("active", viewName === "activity");
    el("filterControls").style.display = viewName === "activity" ? "none" : "flex";
    if (viewName === "topology") renderTopology();
    if (viewName === "activity") fetchEvents();
  }

  function setWatchInterval(seconds) {
    if (watchTimer) {
      clearInterval(watchTimer);
      watchTimer = null;
    }
    const sel = el("watchSelect");
    sel.classList.toggle("active", seconds > 0);
    if (seconds > 0) {
      showToast(`Auto-watch active: every ${seconds}s`);
      watchTimer = setInterval(() => {
        if (!el("rescanBtn").disabled) triggerRescan();
      }, seconds * 1000);
    }
  }

  // Event wiring
  el("searchInput").addEventListener("input", renderActiveViews);

  document.querySelectorAll(".view-tab").forEach((btn) => {
    btn.addEventListener("click", () => setView(btn.dataset.view));
  });

  el("hostsBody").addEventListener("click", async (e) => {
    const copyBtn = e.target.closest(".copy-btn[data-copy]");
    if (copyBtn) {
      e.stopPropagation();
      const val = copyBtn.dataset.copy;
      try {
        await navigator.clipboard.writeText(val);
        showToast(`Copied ${val}`);
      } catch (_) {
        showToast(val);
      }
      return;
    }
    const row = e.target.closest("tr.host-row[data-ip]");
    if (row) openDrawer(row.dataset.ip);
  });

  el("drawerBody").addEventListener("click", async (e) => {
    const copyBtn = e.target.closest(".copy-btn[data-copy]");
    if (!copyBtn) return;
    const val = copyBtn.dataset.copy;
    try {
      await navigator.clipboard.writeText(val);
      showToast(`Copied ${val}`);
    } catch (_) {
      showToast(val);
    }
  });

  el("topoSvg").addEventListener("click", (e) => {
    const node = e.target.closest(".topo-node[data-ip]");
    if (node) openDrawer(node.dataset.ip);
  });

  el("topoSvg").addEventListener("mousemove", (e) => {
    const node = e.target.closest(".topo-node[data-ip]");
    const tip = el("topoTooltip");
    if (!node || !scanData) {
      tip.classList.remove("visible");
      return;
    }
    const h = scanData.hosts.find((x) => x.ip === node.dataset.ip);
    if (!h) return;
    const rect = el("topoSvg").parentElement.getBoundingClientRect();
    tip.style.left = `${e.clientX - rect.left}px`;
    tip.style.top = `${e.clientY - rect.top}px`;
    tip.innerHTML = `
      <div style="font-weight:700;color:#fff;">${esc(hostDisplayName(h))}</div>
      <div style="font-family:var(--mono);color:var(--blue);font-size:0.75rem;">${esc(h.ip)} · ${esc(TYPE_LABELS[h.device_type] || "Device")}</div>
      <div style="color:var(--purple-light);font-size:0.75rem;margin-top:3px;">${esc(h.vendor || "Unknown")}</div>
      <div style="color:var(--text-muted);font-family:var(--mono);font-size:0.74rem;margin-top:3px;">RTT: ${h.latency_ms != null ? esc(h.latency_ms) + "ms" : "-"} · Ports: ${(h.ports || []).length}</div>
    `;
    tip.classList.add("visible");
  });

  el("topoSvg").addEventListener("mouseleave", () => {
    el("topoTooltip").classList.remove("visible");
  });

  el("activityList").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-inspect-ip]");
    if (btn) openDrawer(btn.dataset.inspectIp);
  });

  document.querySelectorAll(".chip[data-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeFilter = btn.dataset.filter;
      document.querySelectorAll(".chip[data-filter]").forEach((b) => {
        b.setAttribute("aria-pressed", String(b === btn));
      });
      renderActiveViews();
    });
  });

  document.querySelectorAll("th.sortable").forEach((th) => {
    th.addEventListener("click", () => {
      const key = th.dataset.sort;
      if (sortKey === key) {
        sortDir *= -1;
      } else {
        sortKey = key;
        sortDir = 1;
      }
      updateSortHeaders();
      renderTable();
    });
  });

  el("watchSelect").addEventListener("change", (e) => {
    setWatchInterval(parseInt(e.target.value, 10) || 0);
  });

  el("notifyBtn").addEventListener("click", async () => {
    if (!("Notification" in window)) {
      showToast("Browser notifications not supported");
      return;
    }
    if (notifyEnabled) {
      notifyEnabled = false;
      el("notifyBtn").classList.remove("active");
      el("notifyLabel").textContent = "Alerts";
      showToast("Desktop alerts paused");
      return;
    }
    const perm = Notification.permission === "granted" ? "granted" : await Notification.requestPermission();
    if (perm === "granted") {
      notifyEnabled = true;
      el("notifyBtn").classList.add("active");
      el("notifyLabel").textContent = "Alerts On";
      showToast("Desktop alerts enabled for new devices");
    } else {
      showToast("Notification permission denied");
    }
  });

  el("drawerBackdrop").addEventListener("click", closeDrawer);
  el("drawerCloseBtn").addEventListener("click", closeDrawer);

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeDrawer();
      return;
    }
    if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes((document.activeElement || {}).tagName)) {
      e.preventDefault();
      el("searchInput").focus();
    }
  });

  // Plain-English Hover Hints System (with persistent On/Off toggle)
  let hintsEnabled = true;
  try {
    const savedHints = localStorage.getItem("netrecon_hints_enabled");
    if (savedHints === "false") hintsEnabled = false;
  } catch (_) {}

  const cyberTip = el("cyberTip");
  let activeTipTarget = null;

  function hideCyberTip() {
    activeTipTarget = null;
    cyberTip.classList.remove("visible");
    cyberTip.setAttribute("aria-hidden", "true");
  }

  function applyHintsState() {
    document.body.classList.toggle("hints-on", hintsEnabled);
    const btn = el("hintsBtn");
    btn.classList.toggle("active", hintsEnabled);
    btn.setAttribute("aria-pressed", String(hintsEnabled));
    el("hintsLabel").textContent = hintsEnabled ? "Hints: On" : "Hints: Off";
    if (!hintsEnabled) hideCyberTip();
  }

  function showCyberTipFor(target) {
    if (!hintsEnabled || !target) return;
    const text = target.getAttribute("data-tip");
    if (!text) return;
    const heading = target.getAttribute("data-tip-title") || "";
    activeTipTarget = target;
    cyberTip.innerHTML = (heading ? `<span class="cyber-tip-tag">${esc(heading)}</span>` : "") + esc(text);
    cyberTip.style.left = "-9999px";
    cyberTip.style.top = "-9999px";
    cyberTip.classList.add("visible");
    cyberTip.setAttribute("aria-hidden", "false");

    const rect = target.getBoundingClientRect();
    const tipRect = cyberTip.getBoundingClientRect();
    let left = rect.left + rect.width / 2 - tipRect.width / 2;
    left = Math.max(12, Math.min(window.innerWidth - tipRect.width - 12, left));
    let top = rect.bottom + 10;
    if (top + tipRect.height > window.innerHeight - 12) {
      top = Math.max(12, rect.top - tipRect.height - 10);
    }
    cyberTip.style.left = `${Math.round(left)}px`;
    cyberTip.style.top = `${Math.round(top)}px`;
  }

  document.addEventListener("mouseover", (e) => {
    const target = e.target.closest ? e.target.closest("[data-tip]") : null;
    if (target) {
      if (target !== activeTipTarget) showCyberTipFor(target);
    } else if (activeTipTarget) {
      hideCyberTip();
    }
  });

  document.addEventListener("mouseout", (e) => {
    if (!activeTipTarget) return;
    const next = e.relatedTarget && e.relatedTarget.closest ? e.relatedTarget.closest("[data-tip]") : null;
    if (next !== activeTipTarget) hideCyberTip();
  });

  document.addEventListener("focusin", (e) => {
    const target = e.target.closest ? e.target.closest("[data-tip]") : null;
    if (target) showCyberTipFor(target);
  });

  document.addEventListener("focusout", () => hideCyberTip());
  window.addEventListener("scroll", hideCyberTip, true);

  el("hintsBtn").addEventListener("click", () => {
    hintsEnabled = !hintsEnabled;
    try {
      localStorage.setItem("netrecon_hints_enabled", String(hintsEnabled));
    } catch (_) {}
    applyHintsState();
    showToast(hintsEnabled ? "Plain-English hover hints enabled" : "Hover hints turned off");
  });

  el("rescanBtn").addEventListener("click", triggerRescan);
  el("exportJsonBtn").addEventListener("click", () => { window.location.href = "/api/export/json"; });
  el("exportCsvBtn").addEventListener("click", () => { window.location.href = "/api/export/csv"; });

  applyHintsState();
  updateSortHeaders();
  fetchScan();
  fetchEvents();
})();
</script>
</body>
</html>
"""


def _events_from_scan(scan: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Build structured activity log entries from a scan's diff summary."""
    ts = scan.get("timestamp", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    diff = scan.get("diff") or {}
    events: List[Dict[str, Any]] = []

    for m in diff.get("new_macs", []):
        name = m.get("hostname") or m.get("vendor") or m.get("ip")
        events.append(
            {
                "timestamp": ts,
                "type": "joined",
                "severity": "alert",
                "ip": m.get("ip", ""),
                "mac": m.get("mac", ""),
                "title": f"New device joined: {m.get('ip', '')}",
                "detail": f"{name} · MAC {m.get('mac', '')} ({m.get('vendor', 'Unknown')})",
            }
        )
    for h in diff.get("new_hosts", []):
        events.append(
            {
                "timestamp": ts,
                "type": "joined",
                "severity": "alert",
                "ip": h.get("ip", ""),
                "mac": "",
                "title": f"New host detected: {h.get('ip', '')}",
                "detail": h.get("hostname") or "No hostname resolved",
            }
        )
    for p in diff.get("new_ports", []):
        banner = f" · {p['banner']}" if p.get("banner") else ""
        events.append(
            {
                "timestamp": ts,
                "type": "new_port",
                "severity": "warn",
                "ip": p.get("ip", ""),
                "mac": p.get("mac", ""),
                "title": f"New open port on {p.get('ip', '')}: {p.get('port')}/{p.get('service', 'TCP')}",
                "detail": f"{p.get('hostname') or p.get('ip', '')}{banner}",
            }
        )
    for off in diff.get("offline_hosts", []):
        name = off.get("hostname") or off.get("vendor") or off.get("ip")
        events.append(
            {
                "timestamp": ts,
                "type": "left",
                "severity": "info",
                "ip": off.get("ip", ""),
                "mac": off.get("mac", ""),
                "title": f"Host went offline: {off.get('ip', '')}",
                "detail": f"{name} · MAC {off.get('mac', 'N/A')}",
            }
        )
    events.append(
        {
            "timestamp": ts,
            "type": "scan",
            "severity": "ok",
            "ip": "",
            "mac": "",
            "title": f"Scan completed on {scan.get('subnet', '-')}",
            "detail": (
                f"{scan.get('host_count', 0)} hosts · {scan.get('open_port_count', 0)} services · "
                f"{scan.get('duration_s', 0)}s"
            ),
        }
    )
    return events


class DashboardState:
    """Thread-safe shared state for the local HTTP dashboard server."""

    def __init__(
        self,
        initial_scan: Dict[str, Any],
        scan_kwargs: Dict[str, Any],
        watch_interval: int = 0,
    ) -> None:
        self.lock = threading.Lock()
        self.latest_scan: Dict[str, Any] = initial_scan
        self.scan_kwargs: Dict[str, Any] = dict(scan_kwargs)
        self.watch_interval: int = max(0, int(watch_interval))
        self.running: bool = False
        self.phase: str = "idle"
        self.done: int = 0
        self.total: int = 1
        self.message: str = "Ready"
        self.deep_scanning_ips: Set[str] = set()
        self.events: List[Dict[str, Any]] = []

        # Seed timeline from recent scan_history.json entries + initial scan
        hist_path = Path(self.scan_kwargs.get("history_path", "scan_history.json"))
        recent = load_history(hist_path)[-8:]
        if recent:
            for rec in recent:
                self.events.extend(_events_from_scan(rec))
        else:
            self.events.extend(_events_from_scan(initial_scan))
        self.events = self.events[-120:]

    def _devices_path(self) -> Path:
        dp = self.scan_kwargs.get("devices_path")
        if dp is not None:
            return Path(dp)
        hp = Path(self.scan_kwargs.get("history_path", "scan_history.json"))
        return hp.parent / "devices.json"

    def record_scan(self, result: Dict[str, Any]) -> None:
        with self.lock:
            self.latest_scan = result
            self.events.extend(_events_from_scan(result))
            if len(self.events) > 120:
                self.events = self.events[-120:]

    def update_device_meta(
        self,
        device_key: str,
        label: str,
        trusted: bool,
        notes: str,
    ) -> Optional[Dict[str, Any]]:
        clean_key = sanitize_text(device_key, 48)
        if not clean_key:
            return None
        clean_label = sanitize_text(label, 64)
        clean_notes = sanitize_text(notes, 240)
        clean_trusted = bool(trusted)

        with self.lock:
            dpath = self._devices_path()
            meta = load_device_metadata(dpath)
            if clean_label or clean_trusted or clean_notes:
                meta[clean_key] = {
                    "label": clean_label,
                    "trusted": clean_trusted,
                    "notes": clean_notes,
                    "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                }
            else:
                meta.pop(clean_key, None)
            save_device_metadata(dpath, meta)

            updated_host: Optional[Dict[str, Any]] = None
            for h in self.latest_scan.get("hosts", []):
                hkey = h.get("device_key") or get_device_key(h.get("mac"), h.get("ip"))
                if hkey == clean_key:
                    h["device_key"] = hkey
                    h["label"] = clean_label
                    h["trusted"] = clean_trusted
                    h["notes"] = clean_notes
                    updated_host = dict(h)
            return updated_host or {
                "device_key": clean_key,
                "label": clean_label,
                "trusted": clean_trusted,
                "notes": clean_notes,
            }

    def run_deep_scan_for_ip(self, target_ip: str) -> Tuple[int, Dict[str, Any]]:
        """Run an on-demand Top-100 port scan on a single host in the latest scan."""
        with self.lock:
            host_ref = next(
                (h for h in self.latest_scan.get("hosts", []) if h.get("ip") == target_ip),
                None,
            )
            if host_ref is None:
                return 404, {"error": f"Host {target_ip} not in current scan"}
            if target_ip in self.deep_scanning_ips:
                return 409, {"error": f"Deep scan already running for {target_ip}"}
            self.deep_scanning_ips.add(target_ip)
            timeout = min(float(self.scan_kwargs.get("timeout", 1.0)), 0.8)

        try:
            found_ports = deep_scan_host(target_ip, ports=TOP_100_PORTS, timeout=timeout, workers=48)
            with self.lock:
                host_ref = next(
                    (h for h in self.latest_scan.get("hosts", []) if h.get("ip") == target_ip),
                    None,
                )
                if host_ref is None:
                    return 404, {"error": "Host disappeared during scan"}
                existing_by_port = {int(p["port"]): p for p in host_ref.get("ports", [])}
                for p in found_ports:
                    pnum = int(p["port"])
                    if pnum in existing_by_port:
                        # Keep is_new flag and prefer non-empty banner
                        p["is_new"] = bool(existing_by_port[pnum].get("is_new", False))
                        if not p.get("banner") and existing_by_port[pnum].get("banner"):
                            p["banner"] = existing_by_port[pnum]["banner"]
                    existing_by_port[pnum] = p
                merged = sorted(existing_by_port.values(), key=lambda x: int(x["port"]))
                host_ref["ports"] = merged
                host_ref["device_type"] = classify_device(host_ref)
                host_ref["deep_scanned"] = True
                self.latest_scan["open_port_count"] = sum(
                    len(h.get("ports", [])) for h in self.latest_scan.get("hosts", [])
                )
                self.events.append(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "type": "scan",
                        "severity": "ok",
                        "ip": target_ip,
                        "mac": host_ref.get("mac", ""),
                        "title": f"Deep scan (Top 100 ports) on {target_ip}",
                        "detail": f"Found {len(merged)} open port(s)",
                    }
                )
                self.events = self.events[-120:]
                return 200, {"host": dict(host_ref), "scanned_ports": len(TOP_100_PORTS)}
        except Exception as exc:
            return 500, {"error": str(exc)}
        finally:
            with self.lock:
                self.deep_scanning_ips.discard(target_ip)

    def start_rescan(self) -> bool:
        with self.lock:
            if self.running:
                return False
            self.running = True
            self.phase = "detect"
            self.done = 0
            self.total = 1
            self.message = "Initializing scan..."

        def _worker() -> None:
            def _cb(phase: str, done: int, total: int, msg: str) -> None:
                with self.lock:
                    self.phase = phase
                    self.done = done
                    self.total = total
                    self.message = msg

            try:
                result = run_scan(**self.scan_kwargs, status_cb=_cb)
                self.record_scan(result)
            except Exception as exc:
                with self.lock:
                    self.message = f"Scan failed: {exc}"
            finally:
                with self.lock:
                    self.running = False

        threading.Thread(target=_worker, daemon=True).start()
        return True


def create_dashboard_server(
    initial_scan: Dict[str, Any],
    scan_kwargs: Dict[str, Any],
    host: str = "127.0.0.1",
    port: int = 8080,
    watch_interval: int = 0,
) -> Tuple[http.server.ThreadingHTTPServer, DashboardState]:
    """Create the threaded stdlib HTTP dashboard server and its shared state."""
    state = DashboardState(
        initial_scan=initial_scan,
        scan_kwargs=scan_kwargs,
        watch_interval=watch_interval,
    )

    class ReconHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep terminal clean

        def _send_headers(
            self,
            status: int,
            content_type: str,
            content_len: int,
            disposition: Optional[str] = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(content_len))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:;",
            )
            if disposition:
                self.send_header("Content-Disposition", disposition)
            self.end_headers()

        def _read_json_body(self) -> Optional[Dict[str, Any]]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65536:
                    return {}
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else None
            except Exception:
                return None

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self._send_headers(status, "application/json; charset=utf-8", len(body))
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                body = DASHBOARD_HTML.encode("utf-8")
                self._send_headers(200, "text/html; charset=utf-8", len(body))
                self.wfile.write(body)
                return

            if path == "/api/scan":
                with state.lock:
                    body = json.dumps(state.latest_scan, indent=2).encode("utf-8")
                self._send_headers(200, "application/json; charset=utf-8", len(body))
                self.wfile.write(body)
                return

            if path == "/api/status":
                with state.lock:
                    payload = {
                        "running": state.running,
                        "phase": state.phase,
                        "done": state.done,
                        "total": state.total,
                        "message": state.message,
                        "watch_interval": state.watch_interval,
                    }
                self._send_json(200, payload)
                return

            if path == "/api/events":
                with state.lock:
                    payload = {"events": list(reversed(state.events))}
                self._send_json(200, payload)
                return

            if path == "/api/export/json":
                with state.lock:
                    scan = state.latest_scan
                    body = json.dumps(scan, indent=2).encode("utf-8")
                stamp = scan.get("timestamp", "export").replace(":", "-")
                fname = f"netrecon_{stamp}.json"
                self._send_headers(
                    200,
                    "application/json; charset=utf-8",
                    len(body),
                    disposition=f'attachment; filename="{fname}"',
                )
                self.wfile.write(body)
                return

            if path == "/api/export/csv":
                with state.lock:
                    scan = state.latest_scan
                    body = build_csv_string(scan).encode("utf-8")
                stamp = scan.get("timestamp", "export").replace(":", "-")
                fname = f"netrecon_{stamp}.csv"
                self._send_headers(
                    200,
                    "text/csv; charset=utf-8",
                    len(body),
                    disposition=f'attachment; filename="{fname}"',
                )
                self.wfile.write(body)
                return

            msg = b"Not Found"
            self._send_headers(404, "text/plain; charset=utf-8", len(msg))
            self.wfile.write(msg)

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/rescan":
                started = state.start_rescan()
                self._send_json(202 if started else 409, {"started": started})
                return

            if path == "/api/device":
                data = self._read_json_body()
                if not data or not data.get("device_key"):
                    self._send_json(400, {"error": "Missing device_key"})
                    return
                updated = state.update_device_meta(
                    device_key=str(data.get("device_key", "")),
                    label=str(data.get("label", "")),
                    trusted=bool(data.get("trusted", False)),
                    notes=str(data.get("notes", "")),
                )
                if updated is None:
                    self._send_json(400, {"error": "Invalid device_key"})
                    return
                self._send_json(200, {"ok": True, "device": updated})
                return

            if path == "/api/deep-scan":
                data = self._read_json_body()
                ip_str = str((data or {}).get("ip", "")).strip()
                try:
                    ipaddress.IPv4Address(ip_str)
                except ValueError:
                    self._send_json(400, {"error": "Invalid IPv4 address"})
                    return
                status_code, payload = state.run_deep_scan_for_ip(ip_str)
                self._send_json(status_code, payload)
                return

            msg = b"Not Found"
            self._send_headers(404, "text/plain; charset=utf-8", len(msg))
            self.wfile.write(msg)

    server = http.server.ThreadingHTTPServer((host, port), ReconHandler)
    return server, state


def serve_web_dashboard(
    initial_scan: Dict[str, Any],
    scan_kwargs: Dict[str, Any],
    host: str = "127.0.0.1",
    port: int = 8080,
    watch_interval: int = 0,
) -> None:
    """Start the threaded stdlib HTTP server hosting the modern neon web UI."""
    server, state = create_dashboard_server(
        initial_scan=initial_scan,
        scan_kwargs=scan_kwargs,
        host=host,
        port=port,
        watch_interval=watch_interval,
    )
    stop_evt = threading.Event()
    if watch_interval > 0:
        def _watch_loop() -> None:
            while not stop_evt.wait(watch_interval):
                state.start_rescan()

        threading.Thread(target=_watch_loop, daemon=True).start()

    display_host = "localhost" if host in ("127.0.0.1", "0.0.0.0") else host
    print(f"\n[*] Web dashboard running at http://{display_host}:{port}")
    if host == "0.0.0.0":
        local_ip = initial_scan.get("local_ip")
        if local_ip and local_ip != "Unknown":
            print(f"[*] LAN / tablet URL:       http://{local_ip}:{port}")
    if watch_interval > 0:
        print(f"[*] Auto-watch enabled:     every {watch_interval}s")
    print("[*] Press Ctrl+C to stop the server.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping web dashboard.")
    finally:
        stop_evt.set()
        server.server_close()


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netrecon.py",
        description=(
            "Cross-platform local network reconnaissance tool (Windows, Linux, Android Termux). "
            "No root privileges required."
        ),
    )
    parser.add_argument(
        "--subnet",
        type=str,
        default=None,
        help="Override auto-detected CIDR subnet (e.g., 192.168.1.0/24).",
    )
    parser.add_argument(
        "--ports",
        type=str,
        default=None,
        help=(
            "Comma-separated ports/ranges to scan "
            f"(default: {','.join(str(p) for p in DEFAULT_PORTS)})."
        ),
    )
    parser.add_argument(
        "--skip-ports",
        action="store_true",
        help="Skip port scanning and banner grabbing (host discovery + fingerprinting only).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Probe/socket timeout in seconds (default: 1.0).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=64,
        help="Maximum concurrent worker threads (default: 64).",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Launch the web dashboard after scanning.",
    )
    parser.add_argument(
        "--web-host",
        type=str,
        default="127.0.0.1",
        help="Bind address for --web mode (default: 127.0.0.1; use 0.0.0.0 for LAN/tablet access).",
    )
    parser.add_argument(
        "--web-port",
        type=int,
        default=8080,
        help="Port for --web mode (default: 8080).",
    )
    parser.add_argument(
        "--history",
        type=str,
        default="scan_history.json",
        help="Path to scan history JSON file for diff alerting (default: scan_history.json).",
    )
    parser.add_argument(
        "--devices",
        type=str,
        default="devices.json",
        help="Path to saved device labels/trusted tags JSON file (default: devices.json).",
    )
    parser.add_argument(
        "--watch",
        type=int,
        default=0,
        metavar="SECONDS",
        help="Continuously rescan every N seconds and alert on joins, leaves, and new ports (e.g., --watch 60).",
    )
    parser.add_argument(
        "--oui-file",
        type=str,
        default=None,
        help="Optional path to a local IEEE oui.txt, Wireshark manuf, or nmap-mac-prefixes file.",
    )
    parser.add_argument(
        "--update-oui",
        action="store_true",
        help="Download/refresh the full Wireshark manuf (or IEEE oui.txt) vendor database locally before scanning.",
    )
    parser.add_argument(
        "--json-out",
        type=str,
        default=None,
        help="Write scan results directly to a JSON file.",
    )
    parser.add_argument(
        "--csv-out",
        type=str,
        default=None,
        help="Write scan results directly to a CSV file.",
    )
    parser.add_argument(
        "--no-rich",
        action="store_true",
        help="Force plain-text terminal output even if 'rich' is installed.",
    )
    parser.add_argument(
        "--allow-large",
        action="store_true",
        help="Allow auto-scanning subnets larger than /22 without narrowing to /24.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        ports = parse_ports_arg(args.ports) if args.ports else list(DEFAULT_PORTS)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.timeout <= 0:
        print("Error: --timeout must be greater than 0.", file=sys.stderr)
        return 2
    if args.workers < 1:
        print("Error: --workers must be at least 1.", file=sys.stderr)
        return 2
    if args.watch < 0:
        print("Error: --watch must be 0 or greater.", file=sys.stderr)
        return 2

    if args.update_oui:
        print("[*] Downloading full OUI vendor database...", flush=True)
        try:
            oui_dest = Path(args.oui_file) if args.oui_file else None
            saved_path, count = download_oui_database(oui_dest)
            print(f"[*] Saved OUI database -> {saved_path} ({count:,} entries)", flush=True)
            if not args.oui_file:
                args.oui_file = str(saved_path)
        except Exception as exc:
            print(f"[!] Warning: Could not update OUI database: {exc}", file=sys.stderr)

    history_path = Path(args.history)
    devices_path = Path(args.devices)
    use_rich = RICH_AVAILABLE and not args.no_rich

    scan_kwargs: Dict[str, Any] = {
        "subnet_override": args.subnet,
        "ports": ports,
        "skip_ports": args.skip_ports,
        "timeout": args.timeout,
        "workers": args.workers,
        "history_path": history_path,
        "devices_path": devices_path,
        "oui_file": args.oui_file,
        "allow_large": args.allow_large,
    }

    try:
        if use_rich:
            console = Console()
            label_map = {
                "detect": "Detecting subnet",
                "discover": "Discovering live hosts",
                "arp": "Reading ARP table",
                "fingerprint": "Resolving hostnames",
                "ports": "Scanning ports & banners",
                "diff": "Checking scan history",
                "done": "Complete",
            }
            live_lock = threading.Lock()
            with Live(
                _build_rich_table([], title="NETRECON // Initializing scan..."),
                console=console,
                refresh_per_second=6,
                transient=True,
            ) as live:
                def _live_cb(snap: Dict[str, Any]) -> None:
                    phase_label = label_map.get(snap["phase"], snap["phase"])
                    pct = int((snap["done"] / max(snap["total"], 1)) * 100)
                    title = (
                        f"NETRECON // {snap['subnet']} | "
                        f"{phase_label} ({pct}%) — {snap['message']}"
                    )
                    with live_lock:
                        live.update(_build_rich_table(list(snap["hosts"]), title=title))

                scan = run_scan(**scan_kwargs, live_cb=_live_cb)
            render_terminal_rich(scan, console)
        else:
            print("[*] Starting netrecon scan...")

            def _plain_cb(phase: str, done: int, total: int, msg: str) -> None:
                if phase in ("detect", "arp", "diff", "done"):
                    print(f"[*] {msg}")
                elif done == total:
                    print(f"[*] {phase}: {done}/{total} done")

            scan = run_scan(**scan_kwargs, status_cb=_plain_cb)
            render_terminal_plain(scan)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json_out:
        export_json_file(scan, Path(args.json_out))
        print(f"[*] Exported JSON -> {args.json_out}")
    if args.csv_out:
        export_csv_file(scan, Path(args.csv_out))
        print(f"[*] Exported CSV  -> {args.csv_out}")

    print(f"[*] Scan history updated -> {history_path}")

    if args.web:
        try:
            serve_web_dashboard(
                initial_scan=scan,
                scan_kwargs=scan_kwargs,
                host=args.web_host,
                port=args.web_port,
                watch_interval=args.watch,
            )
        except OSError as exc:
            print(f"Error starting web server on {args.web_host}:{args.web_port}: {exc}", file=sys.stderr)
            return 1
    elif args.watch > 0:
        print(f"[*] Watch mode active: rescanning every {args.watch}s (Ctrl+C to stop).", flush=True)
        try:
            while True:
                time.sleep(args.watch)
                scan = run_scan(**scan_kwargs)
                events = [e for e in _events_from_scan(scan) if e["type"] != "scan"]
                stamp = scan.get("timestamp", "")
                if events:
                    print(f"\n[{stamp}] {len(events)} network change(s) detected:\a", flush=True)
                    for ev in events:
                        print(f"  [{ev['type'].upper()}] {ev['title']} — {ev['detail']}", flush=True)
                else:
                    print(
                        f"[{stamp}] Clean ({scan['host_count']} hosts, {scan['open_port_count']} ports, {scan['duration_s']}s)",
                        flush=True,
                    )
        except KeyboardInterrupt:
            print("\n[*] Watch mode stopped.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
