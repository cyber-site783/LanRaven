#!/usr/bin/env python3
"""
LanRaven -- Own Network Scanner (GUI, defensive use only)
==========================================================

A graphical network scanner for auditing YOUR OWN home/lab network.
It shows the devices on your network, checks your firewall, audits
your own WiFi, and helps you block an unknown device from your own
network.

What it does (all read-only unless you explicitly ask for a change):
  * Discover devices on the local network (IP, MAC, hostname/vendor).
    Phones that ignore ping are still found: the scan asks the network
    for their MAC address directly (ARP), which a phone must answer to
    stay on WiFi at all -- see discover_devices() for the passes used.
  * Flag devices never seen before as NEW (known_devices.json)
  * Guess each device's OS (best-effort, always labelled a guess)
  * Scan a selected device's common TCP ports (port + protocol + service)
  * Check the local machine firewall status (ufw / iptables)
  * Audit your OWN WiFi (SSID, encryption, WPS) and guide a handshake
    capture of your OWN access point only
  * Scan nearby WiFi networks (SSID, signal, channel, encryption) -- view only
  * Check the router/gateway and internet connectivity
  * Block a selected device: router MAC-filter guide + optional local
    iptables rule on your own machine

What it NEVER does:
  * Capture hashes from anyone else's network
  * Crack passwords, send deauth frames, or inject packets
  * Change anything without you clicking the button for it

Use it only on a network you own or have written permission to audit.
Python 3 + tkinter only (standard library, no pip installs).

Usage:
    python3 lanraven.py            # open the GUI
    python3 lanraven.py --demo     # open the GUI with demo data
    python3 lanraven.py --headless # text-mode scan (no GUI, for testing)
    python3 lanraven.py --headless --demo
    python3 lanraven.py --version
"""

import argparse
import ipaddress
import json
import os
import platform
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

VERSION = "2.1.0"
AUTHOR = "Muhammad Zohaib"

# ---------------------------------------------------------------------------
# Demo data (clearly labelled wherever it is shown)
# ---------------------------------------------------------------------------

DEMO_DEVICES = [
    {"ip": "192.168.1.1", "mac": "AA:BB:CC:DD:EE:01", "hostname": "router (gateway)", "status": "Online", "os_guess": "Network device (guess)"},
    {"ip": "192.168.1.5", "mac": "08:00:27:78:4E:32", "hostname": "DESKTOP-7JABIAD", "status": "Online", "os_guess": "Windows (guess)"},
    {"ip": "192.168.1.10", "mac": "DC:A6:32:11:22:33", "hostname": "raspberrypi", "status": "Online", "os_guess": "Raspberry Pi OS (guess)"},
    {"ip": "192.168.1.20", "mac": "B8:27:EB:44:55:66", "hostname": "Unknown device", "status": "Online", "os_guess": "Raspberry Pi OS (guess)"},
    {"ip": "192.168.1.25", "mac": "3C:5A:B4:77:88:99", "hostname": "android-phone", "status": "Online", "os_guess": "Android (guess)"},
]

DEMO_WIFI = [
    {"ssid": "HomeWiFi", "signal": 78, "security": "WPA2", "channel": "6"},
    {"ssid": "NeighbourNet", "signal": 42, "security": "WPA2", "channel": "11"},
    {"ssid": "FreeCafe", "signal": 65, "security": "Open", "channel": "1"},
    {"ssid": "OldRouter", "signal": 30, "security": "WEP", "channel": "9"},
]

DEMO_FIREWALL = {
    "tool": "ufw (demo)",
    "status": "active",
    "detail": "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n80/tcp                     DENY        Anywhere",
    "note": "Demo data -- run on your own machine for a real result.",
}

DEMO_OWN_WIFI = {
    "ssid": "HomeWiFi",
    "signal": 78,
    "security": "WPA2",
    "channel": "6",
    "bssid": "AA:BB:CC:DD:EE:01",
    "wps": "not detected",
}

# Demo port-scan results (labelled demo wherever shown).
# Keyed by demo device IP; the phone has no open ports.
DEMO_PORTS = {
    "192.168.1.1": [
        {"port": 53, "protocol": "TCP", "service": "DNS", "state": "open"},
        {"port": 80, "protocol": "TCP", "service": "HTTP", "state": "open"},
        {"port": 443, "protocol": "TCP", "service": "HTTPS", "state": "open"},
    ],
    "192.168.1.5": [
        {"port": 135, "protocol": "TCP", "service": "MS RPC", "state": "open"},
        {"port": 139, "protocol": "TCP", "service": "NetBIOS", "state": "open"},
        {"port": 445, "protocol": "TCP", "service": "SMB", "state": "open"},
        {"port": 3389, "protocol": "TCP", "service": "RDP", "state": "open"},
    ],
    "192.168.1.10": [
        {"port": 22, "protocol": "TCP", "service": "SSH", "state": "open"},
        {"port": 80, "protocol": "TCP", "service": "HTTP", "state": "open"},
    ],
    "192.168.1.20": [
        {"port": 22, "protocol": "TCP", "service": "SSH", "state": "open"},
    ],
    "192.168.1.25": [],
}

# A small built-in OUI table (first 3 bytes of a MAC -> vendor).
# Used only as a best-effort hint; "Unknown" is shown otherwise.
OUI_VENDORS = {
    "08:00:27": "VirtualBox VM",
    "DC:A6:32": "Raspberry Pi",
    "B8:27:EB": "Raspberry Pi",
    "3C:5A:B4": "Google device",
    "00:1A:11": "Google device",
    "FC:FC:48": "Apple device",
    "F0:18:98": "Apple device",
    "00:0C:29": "VMware VM",
    "00:50:56": "VMware VM",
    "52:54:00": "QEMU/KVM VM",
    "00:15:5D": "Hyper-V VM",
    "00:16:3E": "Xen VM",
}


def vendor_hint(mac):
    """Best-effort vendor name from the first 3 MAC bytes, else 'Unknown'."""
    if not mac:
        return "Unknown"
    prefix = mac.upper().replace("-", ":")[:8]
    return OUI_VENDORS.get(prefix, "Unknown")


def now_stamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Pure parsing helpers (no network, no GUI -- unit-testable)
# ---------------------------------------------------------------------------

def parse_ip_addr(text):
    """Parse `ip addr` output into a list of {iface, ip, cidr, mac} dicts."""
    interfaces = []
    current = None
    for line in text.splitlines():
        m = re.match(r"\s*\d+:\s+(\S+?):", line)
        if m:
            current = {"iface": m.group(1).rstrip(":"), "ip": None, "cidr": None, "mac": None}
            interfaces.append(current)
            continue
        if current is None:
            continue
        m = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", line)
        if m:
            current["mac"] = m.group(1).upper()
        m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)\s", line)
        if m:
            current["ip"] = m.group(1)
            current["cidr"] = int(m.group(2))
    return [i for i in interfaces if i["ip"] and not i["ip"].startswith("127.")]


def parse_arp_table(text):
    """Parse `arp -a` or /proc/net/arp text into a list of {ip, mac} dicts.

    Incomplete entries (flag 0x0 in /proc/net/arp, or '(incomplete)' in
    arp -a) are skipped -- they have no resolved MAC address.
    Windows `arp -a` prints hyphenated MACs (aa-bb-cc-dd-ee-01); those
    are accepted and normalised to colons.
    """
    devices = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("IP address") or line.startswith("Address"):
            continue
        if "(incomplete)" in line:
            continue
        fields = line.split()
        # /proc/net/arp format: IP  HWtype  Flags  HWaddress  Mask  Device.
        # Flags 0x0 means the entry is incomplete (no resolved MAC).
        if (len(fields) >= 6 and re.match(r"\d+\.\d+\.\d+\.\d+$", fields[0])
                and fields[1].startswith("0x") and fields[2] == "0x0"):
            continue
        # Windows `arp -a` prints MACs with hyphens (aa-bb-cc-dd-ee-01);
        # /proc/net/arp and Linux `arp -a` use colons. Accept both
        # and normalise to colons, so the ARP passes work on Windows
        # too -- without this, the ARP table parses to nothing there
        # and the ARP-based passes cannot harvest any MAC address.
        m = re.search(r"(\d+\.\d+\.\d+\.\d+).*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", line)
        if not m:
            continue
        devices.append({"ip": m.group(1), "mac": m.group(2).upper().replace("-", ":")})
    return devices


def parse_nmcli_wifi(text):
    """Parse `nmcli -t -f SSID,SIGNAL,SECURITY,CHAN device wifi list`.

    Fields are colon separated; the SSID itself may contain colons, so the
    last three fields (signal, security, channel) are split from the right.
    Returns a list of {ssid, signal, security, channel} dicts.
    """
    networks = []
    for line in text.splitlines():
        line = line.rstrip("\n")
        if not line.strip():
            continue
        parts = line.rsplit(":", 3)
        if len(parts) != 4:
            continue
        ssid, signal, security, channel = parts
        try:
            signal = int(signal)
        except ValueError:
            signal = 0
        networks.append({
            "ssid": ssid,
            "signal": signal,
            "security": security if security else "Open",
            "channel": channel,
        })
    return networks


def parse_iwlist(text):
    """Parse `iwlist <iface> scan` output into {ssid, signal, security, channel}."""
    networks = []
    current = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Cell "):
            if current and current.get("ssid"):
                networks.append(current)
            m = re.search(r"Address:\s*([0-9A-Fa-f:]{17})", s)
            current = {"ssid": "", "signal": 0, "security": "Open", "channel": "", "bssid": m.group(1).upper() if m else ""}
            continue
        if current is None:
            continue
        m = re.match(r'ESSID:"(.*)"', s)
        if m:
            current["ssid"] = m.group(1)
            continue
        m = re.search(r"Channel:(\d+)", s)
        if m:
            current["channel"] = m.group(1)
            continue
        m = re.search(r"Signal level=(-?\d+)", s)
        if m:
            # dBm (-100..-30) -> rough 0..100 scale for display
            dbm = int(m.group(1))
            current["signal"] = max(0, min(100, 2 * (dbm + 100)))
            continue
        if "Encryption key:on" in s:
            current["security"] = "WEP"
        if "WPA2" in s or "IEEE 802.11i/WPA2" in s:
            current["security"] = "WPA2"
        elif "WPA" in s:
            current["security"] = "WPA"
    if current and current.get("ssid"):
        networks.append(current)
    return networks


def run_cmd(argv, timeout=10):
    """Run a command and return (returncode, stdout, stderr); (None, '', msg) if missing."""
    if not shutil.which(argv[0]):
        return None, "", "%s not found on this system" % argv[0]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return None, "", "command timed out after %ss" % timeout
    except Exception as exc:  # noqa: BLE001 - report any launch failure plainly
        return None, "", str(exc)


# ---------------------------------------------------------------------------
# v2: per-device port scan, OS guess, new-device flagging
# ---------------------------------------------------------------------------

# Common TCP ports scanned for a selected device (port, likely service).
COMMON_PORTS = [
    (21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"), (53, "DNS"),
    (80, "HTTP"), (110, "POP3"), (135, "MS RPC"), (139, "NetBIOS"),
    (143, "IMAP"), (443, "HTTPS"), (445, "SMB"), (993, "IMAPS"),
    (995, "POP3S"), (1723, "PPTP"), (3306, "MySQL"), (3389, "RDP"),
    (5432, "PostgreSQL"), (5900, "VNC"), (8080, "HTTP-Alt"),
]


def scan_tcp_ports(ip, ports=None, timeout=0.8):
    """Connect-scan common TCP ports on one host (your own network only).

    Returns a sorted list of {port, protocol, service, state} for the
    ports that answered. A port that does not answer is simply not
    listed -- this is a plain TCP connect scan, no packet crafting.
    """
    targets = list(ports) if ports else list(COMMON_PORTS)

    def check(item):
        port, service = item
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return {"port": port, "protocol": "TCP", "service": service, "state": "open"}
        except OSError:
            return None

    results = []
    with ThreadPoolExecutor(max_workers=20) as pool:
        for res in pool.map(check, targets):
            if res:
                results.append(res)
    return sorted(results, key=lambda r: r["port"])


def ping_ttl(ip, timeout=1):
    """Return the TTL from one ICMP echo reply, or None if no reply."""
    if platform.system() == "Windows":
        argv = ["ping", "-n", "1", "-w", str(timeout * 1000), ip]
    else:
        argv = ["ping", "-c", "1", "-W", str(timeout), ip]
    code, out, _err = run_cmd(argv, timeout=timeout + 2)
    if code != 0 or not out:
        return None
    m = re.search(r"ttl[= ](\d+)", out, re.IGNORECASE)
    return int(m.group(1)) if m else None


def guess_os(mac, ttl):
    """Best-effort OS guess from MAC vendor + ping TTL.

    TTL defaults on a LAN (one hop): Windows 128, Linux/macOS/Android
    64, network gear 255. The result is ALWAYS labelled a guess -- it
    is a hint, never a certainty.
    """
    vendor = vendor_hint(mac)
    if ttl is not None:
        if ttl >= 250:
            return "Network device (guess)"
        if ttl >= 120:
            return "Windows (guess)"
        if ttl >= 60:
            if "Raspberry Pi" in vendor:
                return "Raspberry Pi OS (guess)"
            if "Apple" in vendor:
                return "macOS / iOS (guess)"
            if "Google" in vendor:
                return "Android / ChromeOS (guess)"
            return "Linux / Unix (guess)"
    if "Raspberry Pi" in vendor:
        return "Raspberry Pi OS (guess)"
    if "Apple" in vendor:
        return "macOS / iOS (guess)"
    if "Google" in vendor:
        return "Android / ChromeOS (guess)"
    if any(v in vendor for v in ("VirtualBox", "VMware", "QEMU", "Hyper-V", "Xen")):
        return "Virtual machine (guess)"
    return "Unknown"


def known_devices_path():
    """Local file beside the tool that remembers seen MAC addresses."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "known_devices.json")


def load_known_devices(path=None):
    """Set of MAC addresses seen on earlier scans (empty on first run)."""
    path = path or known_devices_path()
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        macs = data.get("macs", []) if isinstance(data, dict) else []
        return {m.upper() for m in macs if isinstance(m, str)}
    except (OSError, ValueError):
        return set()


def save_known_devices(macs, path=None):
    """Remember the given MAC addresses. Returns False if the file cannot be written."""
    path = path or known_devices_path()
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"tool": "LanRaven", "macs": sorted(macs),
                       "updated": now_stamp()}, fh, indent=2)
        return True
    except OSError:
        return False


def flag_new_devices(devices, known=None, path=None):
    """Mark devices never seen before as NEW (Status column shows NEW).

    Devices with no real MAC address are never flagged. Call once per
    scan; afterwards every seen MAC is remembered, so the next scan
    only flags devices that are genuinely new. Returns the list of
    newly seen MAC addresses.
    """
    known = set(known) if known is not None else load_known_devices(path)
    newly = []
    for dev in devices:
        mac = (dev.get("mac") or "").upper()
        if not mac or mac == "--":
            dev["new"] = False
            continue
        if mac in known:
            dev["new"] = False
            dev["status"] = "Online"
        else:
            dev["new"] = True
            dev["status"] = "NEW"
            newly.append(mac)
            known.add(mac)
    save_known_devices(known, path)
    return newly


# ---------------------------------------------------------------------------
# Local network discovery
# ---------------------------------------------------------------------------

def get_local_subnet():
    """Detect the local IPv4 address and its /24 network.

    Returns (own_ip, cidr, network_str, iface) or (None, None, None,
    None) when no usable interface exists. The interface name is
    returned because the arping pass needs it (arping -I <iface>).
    """
    code, out, _err = run_cmd(["ip", "addr"], timeout=5)
    if code == 0 and out:
        for iface in parse_ip_addr(out):
            try:
                net = ipaddress.ip_network("%s/%d" % (iface["ip"], iface["cidr"]), strict=False)
            except ValueError:
                continue
            if net.prefixlen >= 30:
                continue  # point-to-point link, not a LAN
            return iface["ip"], iface["cidr"], str(net), iface["iface"]
    # Fallback: hostname resolution (often 127.0.0.1 in containers -- reject it).
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            net = ipaddress.ip_network(ip + "/24", strict=False)
            return ip, 24, str(net), ""
    except (socket.gaierror, ValueError):
        pass
    return None, None, None, None


def ping_host(ip, timeout=1):
    """True if the host answers one ICMP echo request."""
    if platform.system() == "Windows":
        argv = ["ping", "-n", "1", "-w", str(timeout * 1000), ip]
    else:
        argv = ["ping", "-c", "1", "-W", str(timeout), ip]
    code, _out, _err = run_cmd(argv, timeout=timeout + 2)
    return code == 0


def reverse_lookup(ip, timeout=1):
    """Best-effort hostname for an IP; returns '' on failure."""
    def _lookup():
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            return ""

    with ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(_lookup)
        try:
            return fut.result(timeout=timeout)
        except Exception:  # noqa: BLE001 - timeout or lookup failure
            return ""


def get_arp_devices():
    """Devices from the local ARP table (already-seen neighbours)."""
    if os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp", encoding="utf-8") as fh:
                return parse_arp_table(fh.read())
        except OSError:
            pass
    code, out, _err = run_cmd(["arp", "-a"], timeout=5)
    if code == 0 and out:
        return parse_arp_table(out)
    return []


def parse_arping_output(text):
    """Parse `arping` output into a list of {ip, mac} dicts.

    iputils arping prints one line per reply, for example:
        Unicast reply from 192.168.1.10 [DC:A6:32:11:22:33]  0.823ms
    Older versions print "Broadcast reply from ...". The header line
    ("ARPING 192.168.1.10 from ...") and the summary lines carry no
    reply, so they are ignored. A host that does not answer produces
    no reply line at all.
    """
    devices = []
    for line in text.splitlines():
        m = re.search(
            r"reply from\s+(\d+\.\d+\.\d+\.\d+)\s+\[([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\]",
            line)
        if m:
            devices.append({"ip": m.group(1), "mac": m.group(2).upper()})
    return devices


def arping_host(ip, iface="", timeout=1):
    """Ask one host directly for its MAC address with `arping`.

    Returns {"ip": ..., "mac": ...} when the host answers, else None.
    Phones answer ARP requests even when they ignore ping, because a
    device must answer ARP to stay reachable on WiFi at all.

    Returns None (never raises) when arping is not installed, when the
    user has no permission to send ARP requests (arping needs raw
    socket access, so on Linux it usually needs root/sudo), or when
    the host simply does not answer. The caller treats None as
    "not found by this pass" and moves on.
    """
    argv = ["arping", "-c", "1", "-w", str(timeout)]
    if iface:
        argv += ["-I", iface]
    argv.append(ip)
    code, out, _err = run_cmd(argv, timeout=timeout + 2)
    if code != 0 or not out:
        return None
    found = parse_arping_output(out)
    return found[0] if found else None


def udp_arp_probe(hosts, wait=2.0):
    """Nudge the kernel to resolve every host's MAC address (ARP).

    Sends one empty UDP datagram (port 9, discard) to each host. The
    datagram itself needs no reply -- sending any IP packet to a host
    on the local network makes the kernel ask "who has this IP?" via
    ARP first, and a phone answers ARP even when it ignores ping
    (ARP is handled at the link layer, below IP, and the phone must
    answer it to keep its WiFi connection working). After the wait,
    the caller re-reads the ARP table, where every live host now has
    an entry with its real MAC address.

    This needs no extra tool, no root and no open ports on the phone:
    plain stdlib sockets, on Windows and Linux alike. It is a normal
    outbound packet -- no packet crafting, no injection, nothing is
    sent to the phone beyond that one datagram, and the phone is never
    asked to do anything but answer ARP, which it does anyway.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return
    try:
        for host in hosts:
            try:
                sock.sendto(b"", (host, 9))
            except OSError:
                continue  # one unreachable host must not stop the sweep
    finally:
        sock.close()
    time.sleep(wait)  # let ARP requests go out and replies land


def discover_devices(progress=None, demo=False):
    """Discover devices on the local network.

    Four passes, all read-only and all on your own /24 only:
      1. ARP table -- neighbours this machine already knows about.
      2. Ping sweep -- threaded ICMP echo over the whole /24.
      3. UDP-ARP probe -- one empty UDP datagram per host not yet
         found, then the ARP table is re-read. Sending the datagram
         makes the kernel ask for the host's MAC via ARP, and phones
         answer ARP even when they ignore ping (see udp_arp_probe).
         This is the pass that finds the phones.
      4. arping sweep -- only when pass 3 found nothing new and the
         `arping` command is available: asks each still-missing host
         directly for its MAC. Skipped silently when arping is not
         installed or not permitted (it needs raw-socket access).
    A short TCP connect sweep was considered and left out on purpose:
    phones listen on no TCP ports, and a sleeping phone usually does
    not answer TCP either, so it would add scan time and network
    noise without finding phones ARP misses. The per-device port scan
    ([Scan Ports] button) still exists for probing a found device.

    progress(ip) is called for each host that answers. Returns a list of
    {ip, mac, hostname, status} dicts, gateway first. In demo mode the
    built-in sample list is returned instead.
    """
    if demo:
        return [dict(d) for d in DEMO_DEVICES]
    own_ip, _cidr, network, iface = get_local_subnet()
    if network is None:
        return []
    net = ipaddress.ip_network(network)
    if net.num_addresses > 512:
        return []  # refuse to sweep a huge network
    found = {}
    for dev in get_arp_devices():
        found[dev["ip"]] = {"ip": dev["ip"], "mac": dev["mac"], "hostname": "", "status": "Online"}
    hosts = [str(h) for h in net.hosts() if str(h) != own_ip]
    with ThreadPoolExecutor(max_workers=32) as pool:
        futures = {pool.submit(ping_host, h): h for h in hosts}
        for fut in as_completed(futures):
            host = futures[fut]
            try:
                alive = fut.result()
            except Exception:  # noqa: BLE001 - a failed ping is just "down"
                alive = False
            if alive and host not in found:
                found[host] = {"ip": host, "mac": "", "hostname": "", "status": "Online"}
            if alive and progress:
                progress(host)
    # Pass 3 -- UDP-ARP probe: the pass that finds phones which ignore
    # ping. Only hosts not found yet are probed, then the ARP table is
    # re-read -- every live host now has an entry with its real MAC.
    missing = [h for h in hosts if h not in found]
    if missing:
        before = len(found)
        udp_arp_probe(missing)
        for dev in get_arp_devices():
            if dev["ip"] not in found:
                found[dev["ip"]] = {"ip": dev["ip"], "mac": dev["mac"],
                                    "hostname": "", "status": "Online"}
                if progress:
                    progress(dev["ip"])
        # Pass 4 -- arping sweep, only as a second opinion: when the
        # UDP-ARP probe found nothing new, either the network is empty
        # or UDP is blocked on this machine, so ask the still-missing
        # hosts directly for their MAC. Silent no-op when arping is
        # missing or not permitted.
        if len(found) == before:
            still_missing = [h for h in hosts if h not in found]
            if still_missing and shutil.which("arping"):
                with ThreadPoolExecutor(max_workers=64) as pool:
                    for res in pool.map(lambda h: arping_host(h, iface), still_missing):
                        if res and res["ip"] not in found:
                            found[res["ip"]] = {"ip": res["ip"], "mac": res["mac"],
                                                "hostname": "", "status": "Online"}
                            if progress:
                                progress(res["ip"])
    devices = list(found.values())
    if any(not dev["mac"] for dev in devices):
        # One more ARP pass after the sweep -- the sweep populates it.
        # A short settle first: a slow ARP reply can land a moment
        # after the probe, and this is the last chance to catch it.
        time.sleep(1)
        arp_now = {d["ip"]: d["mac"] for d in get_arp_devices()}
        for dev in devices:
            if not dev["mac"] and dev["ip"] in arp_now:
                dev["mac"] = arp_now[dev["ip"]]
    for dev in devices:
        if not dev["hostname"]:
            dev["hostname"] = reverse_lookup(dev["ip"]) or vendor_hint(dev["mac"])
        if not dev["mac"]:
            dev["mac"] = "--"
    # Best-effort OS guess from ping TTL + MAC vendor (labelled a guess).
    if devices:
        with ThreadPoolExecutor(max_workers=16) as pool:
            ttls = list(pool.map(lambda d: ping_ttl(d["ip"]), devices))
        for dev, ttl in zip(devices, ttls):
            dev["os_guess"] = guess_os(dev["mac"], ttl)
    _own, _c, gw = get_gateway()
    devices.sort(key=lambda d: (d["ip"] != gw, ipaddress.ip_address(d["ip"])))
    return devices


# ---------------------------------------------------------------------------
# Firewall, WiFi, router checks (read-only)
# ---------------------------------------------------------------------------

def check_firewall(demo=False):
    """Read-only firewall status of this machine. Never changes anything."""
    if demo:
        return dict(DEMO_FIREWALL)
    if platform.system() == "Windows":
        return {
            "tool": "Windows Firewall",
            "status": "check manually",
            "detail": "LanRaven cannot read Windows Firewall from here.\n"
                      "Check it in: Settings > Privacy & security > Windows Security > Firewall.",
            "note": "Read-only check; nothing was changed.",
        }
    code, out, _err = run_cmd(["ufw", "status"], timeout=5)
    if code is not None and out:
        status = "active" if "Status: active" in out else "inactive"
        return {"tool": "ufw", "status": status, "detail": out.strip(),
                "note": "Read-only check; nothing was changed."}
    code, out, err = run_cmd(["iptables", "-S", "INPUT"], timeout=5)
    if code == 0 and out.strip():
        rules = out.strip().splitlines()
        return {"tool": "iptables", "status": "rules present (%d)" % len(rules),
                "detail": out.strip(),
                "note": "Read-only check; nothing was changed."}
    if code is not None and ("Permission denied" in err or "can't initialize" in err):
        return {"tool": "iptables", "status": "needs sudo to read",
                "detail": "iptables exists but reading its rules needs sudo.\n"
                          "Run: sudo iptables -S INPUT",
                "note": "Read-only check; nothing was changed."}
    code, out, _err = run_cmd(["firewall-cmd", "--state"], timeout=5)
    if code == 0 and out.strip():
        return {"tool": "firewalld", "status": out.strip(),
                "detail": out.strip(), "note": "Read-only check; nothing was changed."}
    return {"tool": "none found", "status": "unknown",
            "detail": "No firewall tool found (checked ufw, iptables, firewalld).\n"
                      "On Kali check: sudo ufw status  or  sudo iptables -S INPUT",
            "note": "Read-only check; nothing was changed."}


def get_own_wifi(demo=False):
    """Audit of the WiFi network THIS machine is connected to (own network only)."""
    if demo:
        return dict(DEMO_OWN_WIFI)
    result = {"ssid": "", "signal": 0, "security": "Unknown", "channel": "",
              "bssid": "", "wps": "not detected"}
    code, out, _err = run_cmd(["nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY,CHAN,BSSID",
                               "device", "wifi", "list", "--rescan", "no"], timeout=10)
    networks = parse_nmcli_wifi(out) if code == 0 and out else []
    if networks:
        # nmcli marks the active network; without that flag, take the
        # strongest network as the likely own one and say so.
        best = max(networks, key=lambda n: n["signal"])
        result.update({"ssid": best["ssid"], "signal": best["signal"],
                       "security": best["security"], "channel": best["channel"]})
        result["note"] = ("Strongest network in range -- confirm this is your own "
                          "network before any handshake capture.")
        return result
    code, out, _err = run_cmd(["iwlist", "scan"], timeout=10)
    if code is not None and out:
        networks = parse_iwlist(out)
        if networks:
            best = max(networks, key=lambda n: n["signal"])
            result.update({"ssid": best["ssid"], "signal": best["signal"],
                           "security": best["security"], "channel": best["channel"],
                           "bssid": best.get("bssid", "")})
            result["note"] = ("Strongest network in range -- confirm this is your own "
                              "network before any handshake capture.")
            return result
    result["note"] = ("No WiFi interface or tool found (checked nmcli and iwlist). "
                      "On Kali, run: nmcli device wifi list")
    return result


def scan_nearby_wifi(demo=False):
    """Nearby WiFi networks (SSID, signal, channel, encryption) -- view only."""
    if demo:
        return [dict(w) for w in DEMO_WIFI]
    code, out, _err = run_cmd(["nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY,CHAN",
                               "device", "wifi", "list", "--rescan", "yes"], timeout=15)
    if code == 0 and out.strip():
        return parse_nmcli_wifi(out)
    code, out, _err = run_cmd(["iwlist", "scan"], timeout=15)
    if code is not None and out.strip():
        return parse_iwlist(out)
    return []


def get_gateway():
    """Return (gateway_ip, interface, error)."""
    code, out, _err = run_cmd(["ip", "route", "show", "default"], timeout=5)
    if code == 0 and out:
        m = re.search(r"default via\s+(\d+\.\d+\.\d+\.\d+)(?:\s+dev\s+(\S+))?", out)
        if m:
            return m.group(1), m.group(2) or "", ""
    return "", "", "No default gateway found (no route / no network)."


def check_internet(timeout=5):
    """True if the machine can reach the internet (TCP connect to 8.8.8.8:53)."""
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=timeout).close()
        return True
    except OSError:
        return False


def check_router_and_internet(demo=False):
    """Gateway reachability + internet check, returned as a text block."""
    if demo:
        return ("Gateway: 192.168.1.1 (demo)\n"
                "Gateway ping: OK (demo)\n"
                "Internet: OK (demo)\n"
                "DNS: OK (demo)")
    gw, _iface, err = get_gateway()
    lines = []
    if gw:
        lines.append("Gateway: %s" % gw)
        lines.append("Gateway ping: %s" % ("OK" if ping_host(gw) else "no reply"))
    else:
        lines.append("Gateway: not found -- %s" % err)
    lines.append("Internet: %s" % ("OK (reached 8.8.8.8:53)" if check_internet() else "unreachable"))
    try:
        socket.gethostbyname("example.com")
        lines.append("DNS: OK (example.com resolved)")
    except socket.gaierror:
        lines.append("DNS: failed to resolve example.com")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def build_report(devices, firewall, wifi, router_text, demo=False, port_scans=None):
    """Build (text_report, json_dict) for the current results."""
    stamp = now_stamp()
    lines = []
    lines.append("LanRaven -- Own Network Scan Report")
    lines.append("Generated: %s%s" % (stamp, "  [DEMO DATA]" if demo else ""))
    lines.append("Tool: LanRaven v%s -- defensive, own network only" % VERSION)
    lines.append("")
    lines.append("Connected devices (%d):" % len(devices))
    for d in devices:
        lines.append("  %-15s  %-17s  %-24s  (%s)  OS: %s" % (
            d["ip"], d["mac"], d["hostname"], d["status"], d.get("os_guess", "Unknown")))
    if port_scans:
        lines.append("")
        lines.append("Port scans (common TCP ports):")
        for ip in sorted(port_scans):
            ports = port_scans[ip]
            if ports:
                lines.append("  %s: %s" % (ip, ", ".join(
                    "%d/%s (%s)" % (p["port"], p["protocol"].lower(), p["service"]) for p in ports)))
            else:
                lines.append("  %s: no open ports found" % ip)
    lines.append("")
    lines.append("Firewall: %s -- %s" % (firewall.get("tool", "?"), firewall.get("status", "?")))
    lines.append(firewall.get("detail", ""))
    lines.append("")
    lines.append("Own WiFi: SSID=%s  Security=%s  Channel=%s  Signal=%s" % (
        wifi.get("ssid", "?"), wifi.get("security", "?"), wifi.get("channel", "?"), wifi.get("signal", "?")))
    lines.append("")
    lines.append("Router & Internet:")
    lines.append(router_text)
    data = {
        "tool": "LanRaven",
        "version": VERSION,
        "generated": stamp,
        "demo": demo,
        "devices": devices,
        "port_scans": port_scans or {},
        "firewall": firewall,
        "own_wifi": wifi,
        "router_check": router_text,
    }
    return "\n".join(lines) + "\n", data


# ---------------------------------------------------------------------------
# GUI (tkinter)
# ---------------------------------------------------------------------------

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk
    TK_AVAILABLE = True
except Exception:  # noqa: BLE001 - tkinter missing on minimal systems
    TK_AVAILABLE = False

BG = "#0d1117"
PANEL = "#161b22"
FG = "#e6edf3"
MUTED = "#8b949e"
GREEN = "#00ff88"
RED = "#ff7b72"
BLUE = "#58a6ff"


class LanRavenGUI:
    """Main window: devices table first, then the options row."""

    def __init__(self, root, demo=False):
        self.root = root
        self.demo = demo
        self.devices = []
        self.firewall = {}
        self.wifi = {}
        self.router_text = ""
        self.port_scans = {}
        self._queue = queue.Queue()
        self._scan_thread = None
        self._capture_stop = threading.Event()
        root.title("LanRaven -- Own Network Scanner")
        root.configure(bg=BG)
        root.geometry("1020x680")
        self._build_widgets()
        if demo:
            self._load_demo()
        self.root.after(200, self._poll_queue)

    # -- widgets ----------------------------------------------------------
    def _build_widgets(self):
        top = tk.Frame(self.root, bg=BG)
        top.pack(fill="x", padx=12, pady=(10, 4))
        tk.Label(top, text="LANRAVEN", font=("TkDefaultFont", 18, "bold"),
                 fg=GREEN, bg=BG).pack(side="left")
        tk.Label(top, text="Own Network Scanner  --  defensive, your network only",
                 fg=MUTED, bg=BG).pack(side="left", padx=(10, 0))

        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill="x", padx=12, pady=4)
        self.subnet_var = tk.StringVar(value="Subnet: detecting...")
        tk.Label(bar, textvariable=self.subnet_var, fg=FG, bg=BG).pack(side="left")
        tk.Button(bar, text="Scan Network", command=self.start_scan,
                  bg=GREEN, fg="#000000", font=("TkDefaultFont", 10, "bold"),
                  activebackground=GREEN).pack(side="right", padx=(6, 0))
        tk.Button(bar, text="Rescan", command=self.start_scan,
                  bg=PANEL, fg=FG, activebackground=PANEL).pack(side="right", padx=(6, 0))
        tk.Button(bar, text="Save Report", command=self.save_report,
                  bg=PANEL, fg=FG, activebackground=PANEL).pack(side="right")

        # Connected Devices table FIRST (his exact layout request).
        tk.Label(self.root, text="Connected Devices", font=("TkDefaultFont", 12, "bold"),
                 fg=FG, bg=BG, anchor="w").pack(fill="x", padx=12, pady=(8, 2))
        table_frame = tk.Frame(self.root, bg=BG)
        table_frame.pack(fill="both", expand=True, padx=12)
        cols = ("ip", "mac", "hostname", "status", "os")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings", height=10)
        for col, heading, width in (("ip", "IP", 130), ("mac", "MAC", 160),
                                    ("hostname", "Hostname / Vendor", 250),
                                    ("status", "Status", 80),
                                    ("os", "OS (guess)", 180)):
            self.tree.heading(col, text=heading)
            self.tree.column(col, width=width)
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        # Options row (below the table, as requested).
        tk.Label(self.root, text="Options", font=("TkDefaultFont", 12, "bold"),
                 fg=FG, bg=BG, anchor="w").pack(fill="x", padx=12, pady=(8, 2))
        opts = tk.Frame(self.root, bg=BG)
        opts.pack(fill="x", padx=12)
        tk.Button(opts, text="Check Firewall Status", command=self.show_firewall,
                  bg=PANEL, fg=FG, activebackground=PANEL).pack(side="left", padx=(0, 6))
        tk.Button(opts, text="Check My WiFi Hashes", command=self.show_wifi_hashes,
                  bg=PANEL, fg=FG, activebackground=PANEL).pack(side="left", padx=6)
        tk.Button(opts, text="Block Device", command=self.block_device,
                  bg=PANEL, fg=FG, activebackground=PANEL).pack(side="left", padx=6)
        tk.Button(opts, text="Scan Ports", command=self.scan_ports,
                  bg=PANEL, fg=FG, activebackground=PANEL).pack(side="left", padx=6)
        tk.Button(opts, text="Scan Nearby WiFi", command=self.show_nearby_wifi,
                  bg=PANEL, fg=FG, activebackground=PANEL).pack(side="left", padx=6)
        tk.Button(opts, text="Check Router & Internet", command=self.show_router,
                  bg=PANEL, fg=FG, activebackground=PANEL).pack(side="left", padx=6)

        tk.Label(self.root, text="Results", font=("TkDefaultFont", 12, "bold"),
                 fg=FG, bg=BG, anchor="w").pack(fill="x", padx=12, pady=(8, 2))
        self.output = scrolledtext.ScrolledText(self.root, height=12, bg=PANEL, fg=FG,
                                                insertbackground=FG)
        self.output.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        self.status_var = tk.StringVar(value="Ready. Click 'Scan Network' to scan your own network.")
        tk.Label(self.root, textvariable=self.status_var, fg=MUTED, bg=BG,
                 anchor="w").pack(fill="x", padx=12, pady=(0, 8))

    # -- helpers ----------------------------------------------------------
    def _print(self, text):
        self.output.insert("end", text + "\n")
        self.output.see("end")

    def _clear_output(self):
        self.output.delete("1.0", "end")

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                if kind == "devices":
                    self._fill_table(payload)
                elif kind == "ports":
                    self._show_port_results(payload[0], payload[1])
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "done":
                    self.status_var.set(payload)
        except queue.Empty:
            pass
        self.root.after(200, self._poll_queue)

    def _fill_table(self, devices):
        self.devices = devices
        # Devices never seen before show NEW in the Status column, and
        # every seen MAC is remembered for the next scan.
        newly = flag_new_devices(devices)
        for row in self.tree.get_children():
            self.tree.delete(row)
        for d in devices:
            self.tree.insert("", "end", values=(d["ip"], d["mac"], d["hostname"],
                                                d["status"], d.get("os_guess", "Unknown")))
        if newly:
            self._print("NEW device(s) spotted (never seen before): %s" % ", ".join(newly))
            self._print("Check them -- if you do not recognise one, select it and use Block Device.")

    def _load_demo(self):
        own_ip, _cidr, network, _iface = get_local_subnet()
        self.subnet_var.set("Subnet: %s  [DEMO DATA]" % (network or "192.168.1.0/24"))
        self._fill_table([dict(d) for d in DEMO_DEVICES])
        self.firewall = dict(DEMO_FIREWALL)
        self.wifi = dict(DEMO_OWN_WIFI)
        self.router_text = check_router_and_internet(demo=True)
        self.status_var.set("Demo data loaded -- labelled DEMO DATA, not a real scan.")

    # -- actions ----------------------------------------------------------
    def start_scan(self):
        if self._scan_thread and self._scan_thread.is_alive():
            messagebox.showinfo("LanRaven", "A scan is already running.")
            return
        self._clear_output()
        self._print("Scanning your own network... (ARP table + ping sweep + ARP probe)")
        self.status_var.set("Scanning...")
        own_ip, _cidr, network, _iface = get_local_subnet()
        if self.demo:
            self._load_demo()
            self._print("Demo scan complete -- %d demo devices shown." % len(DEMO_DEVICES))
            return
        if network is None:
            self.status_var.set("No network detected.")
            self._print("No usable local network found. Connect to your WiFi/LAN and try again.")
            return
        self.subnet_var.set("Subnet: %s   (this machine: %s)" % (network, own_ip))

        def worker():
            devices = discover_devices(progress=lambda h: self._queue.put(("status", "Found %s ..." % h)))
            self._queue.put(("devices", devices))
            self._queue.put(("done", "Scan complete -- %d device(s) found." % len(devices)))
            self._queue.put(("status", "Scan complete -- %d device(s) found." % len(devices)))

        self._scan_thread = threading.Thread(target=worker, daemon=True)
        self._scan_thread.start()

    def show_firewall(self):
        self._clear_output()
        self._print("== Firewall Status (read-only, nothing changed) ==")
        fw = check_firewall(demo=self.demo)
        self.firewall = fw
        self._print("Tool: %s" % fw["tool"])
        self._print("Status: %s" % fw["status"])
        self._print(fw["detail"])
        self._print("Note: %s" % fw["note"])
        self.status_var.set("Firewall status shown (read-only).")

    def show_wifi_hashes(self):
        self._clear_output()
        self._print("== My WiFi Hashes -- YOUR OWN network only ==")
        wifi = get_own_wifi(demo=self.demo)
        self.wifi = wifi
        self._print("SSID: %s" % wifi.get("ssid", "(unknown)"))
        self._print("Security: %s" % wifi.get("security", "Unknown"))
        self._print("Channel: %s   Signal: %s" % (wifi.get("channel", "?"), wifi.get("signal", "?")))
        self._print("WPS: %s" % wifi.get("wps", "not detected"))
        if wifi.get("note"):
            self._print("Note: %s" % wifi["note"])
        self._print("")
        self._print("Handshake capture -- only for YOUR OWN access point:")
        self._print("  1. Confirm the SSID above is your own network.")
        self._print("  2. Put your adapter in monitor mode (Kali):")
        self._print("       sudo airmon-ng start wlan0")
        self._print("  3. Capture a handshake from YOUR OWN access point:")
        self._print("       sudo airodump-ng --bssid <BSSID> -c <channel> -w mycapture wlan0mon")
        self._print("  4. Test YOUR OWN password strength from the capture:")
        self._print("       aircrack-ng mycapture-01.cap -w /usr/share/wordlists/rockyou.txt")
        self._print("")
        self._print("LanRaven never captures handshakes from anyone else's network.")
        self._print("If the capture tools are missing, install them with:")
        self._print("  sudo apt install aircrack-ng -y")
        self.status_var.set("Own-WiFi audit shown. Capture is for your own network only.")

    def show_nearby_wifi(self):
        self._clear_output()
        self._print("== Nearby WiFi Networks (view only) ==")
        networks = scan_nearby_wifi(demo=self.demo)
        if not networks:
            self._print("No networks found, or no WiFi tool available (nmcli / iwlist).")
            self._print("On Kali, run: nmcli device wifi list")
            return
        for n in networks:
            self._print("  %-24s  signal %3d  %-6s  ch %s" % (
                n["ssid"], n["signal"], n["security"], n["channel"]))
        self._print("")
        self._print("This is a passive scan -- it only lists broadcast SSIDs.")
        self.status_var.set("%d nearby WiFi network(s) listed." % len(networks))

    def show_router(self):
        self._clear_output()
        self._print("== Router & Internet Check ==")
        self.router_text = check_router_and_internet(demo=self.demo)
        self._print(self.router_text)
        self.status_var.set("Router & internet check done.")

    def scan_ports(self):
        """Scan the selected device's common TCP ports (threaded)."""
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("LanRaven", "Select a device in the table first.")
            return
        values = self.tree.item(sel[0], "values")
        ip = values[0]
        self._clear_output()
        self._print("== Port Scan: %s ==" % ip)
        if self.demo:
            ports = [dict(p) for p in DEMO_PORTS.get(ip, [])]
            self._show_port_results(ip, ports, demo=True)
            return
        self._print("Scanning %d common TCP ports... (a few seconds)" % len(COMMON_PORTS))
        self.status_var.set("Scanning ports on %s ..." % ip)

        def worker():
            ports = scan_tcp_ports(ip)
            self._queue.put(("ports", (ip, ports)))

        threading.Thread(target=worker, daemon=True).start()

    def _show_port_results(self, ip, ports, demo=False):
        """Print port-scan results (port + protocol + service) and remember them."""
        self.port_scans[ip] = ports
        label = "  [DEMO DATA]" if demo else ""
        if not ports:
            self._print("No open ports found on %s (common TCP ports scanned).%s" % (ip, label))
            self.status_var.set("Port scan done -- no open ports on %s." % ip)
            return
        self._print("Open ports on %s:%s" % (ip, label))
        for p in ports:
            self._print("  %d/%s  open  %s" % (p["port"], p["protocol"].lower(), p["service"]))
        self._print("")
        self._print("%d open port(s) found. (TCP connect scan of common ports.)" % len(ports))
        self.status_var.set("Port scan done -- %d open port(s) on %s." % (len(ports), ip))

    def block_device(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("LanRaven", "Select a device in the table first.")
            return
        values = self.tree.item(sel[0], "values")
        ip, mac = values[0], values[1]
        win = tk.Toplevel(self.root)
        win.title("Block Device -- %s" % ip)
        win.configure(bg=BG)
        win.geometry("620x460")
        tk.Label(win, text="Block device %s" % ip, font=("TkDefaultFont", 13, "bold"),
                 fg=FG, bg=BG, anchor="w").pack(fill="x", padx=12, pady=(10, 4))
        tk.Label(win, text="IP: %s\nMAC: %s" % (ip, mac), fg=FG, bg=BG,
                 anchor="w", justify="left").pack(fill="x", padx=12)
        tk.Label(win, text="Option A -- router MAC filter (recommended, blocks the WiFi):",
                 fg=GREEN, bg=BG, anchor="w").pack(fill="x", padx=12, pady=(8, 2))
        guide = ("1. Open your router page (usually http://192.168.1.1) in a browser.\n"
                 "2. Log in with the router admin password (on the router label).\n"
                 "3. Find Wireless / MAC Filtering (or Access Control).\n"
                 "4. Add this MAC address and choose DENY / Block, then Save.\n"
                 "5. The device can no longer join your WiFi.")
        tk.Label(win, text=guide, fg=FG, bg=BG, anchor="w", justify="left").pack(fill="x", padx=12)
        tk.Button(win, text="Copy MAC address", command=lambda: self._copy_mac(win, mac),
                  bg=PANEL, fg=FG).pack(anchor="w", padx=12, pady=6)
        tk.Label(win, text="Option B -- local iptables rule (this machine only):",
                 fg=GREEN, bg=BG, anchor="w").pack(fill="x", padx=12, pady=(8, 2))
        tk.Label(win, text="Drops all traffic from %s on THIS machine only.\n"
                            "Needs sudo. Undo with: sudo iptables -D INPUT -s %s -j DROP" % (ip, ip),
                 fg=FG, bg=BG, anchor="w", justify="left").pack(fill="x", padx=12)
        tk.Button(win, text="Add local iptables rule (sudo)",
                  command=lambda: self._add_iptables_rule(win, ip),
                  bg=PANEL, fg=FG).pack(anchor="w", padx=12, pady=6)
        tk.Label(win, text="LanRaven never sends deauth frames or attacks the device.",
                 fg=MUTED, bg=BG, anchor="w").pack(fill="x", padx=12, pady=(8, 0))

    def _copy_mac(self, win, mac):
        self.root.clipboard_clear()
        self.root.clipboard_append(mac)
        messagebox.showinfo("LanRaven", "MAC address copied: %s" % mac, parent=win)

    def _add_iptables_rule(self, win, ip):
        if not messagebox.askyesno("LanRaven",
                                   "Add an iptables rule on THIS machine to drop traffic from %s?\n\n"
                                   "This only affects your own machine. Undo: sudo iptables -D INPUT -s %s -j DROP" % (ip, ip),
                                   parent=win):
            return
        code, out, err = run_cmd(["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], timeout=15)
        if code == 0:
            messagebox.showinfo("LanRaven", "Rule added: traffic from %s is now dropped on this machine." % ip, parent=win)
            self._print("Local iptables rule added for %s (DROP INPUT)." % ip)
        else:
            messagebox.showwarning("LanRaven",
                                   "Could not add the rule.\n%s\n\nUse Option A (router MAC filter) instead." % (err or out or "sudo/iptables unavailable"),
                                   parent=win)

    def save_report(self):
        if not self.devices and not self.firewall:
            messagebox.showinfo("LanRaven", "Nothing to save yet -- run a scan first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                                            filetypes=[("Text report", "*.txt"), ("JSON report", "*.json")],
                                            initialfile="lanraven-report.txt")
        if not path:
            return
        text, data = build_report(self.devices, self.firewall, self.wifi,
                                  self.router_text, demo=self.demo,
                                  port_scans=self.port_scans)
        try:
            if path.endswith(".json"):
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(data, fh, indent=2)
            else:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            self.status_var.set("Report saved: %s" % path)
            messagebox.showinfo("LanRaven", "Report saved:\n%s" % path)
        except OSError as exc:
            messagebox.showerror("LanRaven", "Could not save the report:\n%s" % exc)


# ---------------------------------------------------------------------------
# Headless mode (text scan -- used by demo.sh and tests)
# ---------------------------------------------------------------------------

def headless_scan(demo=False):
    # Say so plainly: this mode never opens a window, so nobody mistakes
    # the text output for a broken GUI. Printed to stderr so the saved
    # report (stdout) stays clean.
    print("Headless mode — no GUI window will open. Run without --demo to open the GUI.",
          file=sys.stderr)
    own_ip, _cidr, network, _iface = get_local_subnet()
    if demo:
        devices = [dict(d) for d in DEMO_DEVICES]
        network = network or "192.168.1.0/24"
    else:
        if network is None:
            print("No usable local network found.")
            return 1
        print("Scanning %s ..." % network)
        devices = discover_devices()
    newly = flag_new_devices(devices)
    if newly:
        # To stderr, like the headless-mode notice, so the saved report
        # (stdout) stays clean -- the report itself still shows (NEW).
        print("NEW device(s) spotted (never seen before): %s" % ", ".join(newly),
              file=sys.stderr)
    fw = check_firewall(demo=demo)
    wifi = get_own_wifi(demo=demo)
    router_text = check_router_and_internet(demo=demo)
    text, _data = build_report(devices, fw, wifi, router_text, demo=demo)
    print(text)
    return 0


def _print_no_display(detail=""):
    """Explain plainly why no GUI window can open (no X display).

    This is the failure a beginner hits when running LanRaven over plain
    SSH or from a text console: Tk() raises TclError and the bare
    traceback says nothing useful. Print the cause and the fix instead.
    """
    if detail:
        print("LanRaven cannot open its GUI: %s" % detail, file=sys.stderr)
    else:
        print("LanRaven cannot open its GUI: no display found.", file=sys.stderr)
    print("There is no graphical display in this terminal (no $DISPLAY).", file=sys.stderr)
    print("Run LanRaven from a terminal INSIDE the Kali desktop,", file=sys.stderr)
    print("not over plain SSH or from a text console.", file=sys.stderr)
    print("If you must use SSH, connect with X forwarding:  ssh -X user@host", file=sys.stderr)
    print("Then run:  python3 lanraven.py", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="lanraven",
        description="LanRaven -- GUI network scanner for your OWN network (defensive use only).")
    parser.add_argument("--demo", action="store_true", help="run with labelled demo data")
    parser.add_argument("--headless", action="store_true", help="text-mode scan, no GUI")
    parser.add_argument("--version", action="store_true", help="print the version and exit")
    args = parser.parse_args(argv)
    if args.version:
        print("LanRaven v%s" % VERSION)
        return 0
    if args.headless:
        return headless_scan(demo=args.demo)
    if not TK_AVAILABLE:
        print("LanRaven cannot open its GUI: tkinter is not installed.", file=sys.stderr)
        print("Fix it with this command, then run LanRaven again:", file=sys.stderr)
        print("    sudo apt install python3-tk -y", file=sys.stderr)
        print("Then open the GUI with:  python3 lanraven.py", file=sys.stderr)
        return 2
    # No X display at all (SSH without forwarding, text console, container):
    # fail loudly with guidance instead of a bare TclError traceback.
    # Wayland sessions set WAYLAND_DISPLAY; macOS/Windows do not use DISPLAY.
    if platform.system() == "Linux" and not os.environ.get("DISPLAY") \
            and not os.environ.get("WAYLAND_DISPLAY"):
        _print_no_display()
        return 2
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        # DISPLAY set but unusable (wrong display, no X authority, ...).
        _print_no_display(str(exc))
        return 2
    LanRavenGUI(root, demo=args.demo)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
