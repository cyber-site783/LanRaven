# LanRaven — Own Network Scanner

LanRaven is a graphical (GUI) network scanner for auditing **your own**
home or lab network. It shows the devices on your network, checks your
firewall, audits your own WiFi, and helps you block an unknown device
from your own network.

Python 3 + tkinter only (standard library, no pip installs).

## Layout

The window is laid out exactly as designed:

1. **Connected Devices table (first)** — IP, MAC, Hostname / Vendor, Status
2. **Options row** — `[Check Firewall Status]` `[Check My WiFi Hashes]` `[Block Device]`
3. **Results panel** — everything the buttons find is shown here
4. Extra buttons: `[Scan Nearby WiFi]` `[Check Router & Internet]` `[Save Report]`

## What it does

| Feature | What it shows |
|---|---|
| Scan Network | Devices on your local network (ARP table + ping sweep of your /24), with IP, MAC, hostname/vendor guess and status |
| Check Firewall Status | Read-only status of your local firewall (ufw / iptables / firewalld). It never changes anything. |
| Check My WiFi Hashes | Audit of **your own** WiFi only: SSID, encryption (WPA2 / WPA3 / WEP / Open), WPS status, plus a guided handshake-capture for your own access point |
| Block Device | Select a device in the table and see its IP + MAC, then block it: (a) copy the MAC and follow the router MAC-filter guide, (b) optional local iptables rule on your own machine |
| Scan Nearby WiFi | Nearby SSIDs with signal, channel and encryption — view only |
| Check Router & Internet | Gateway reachability, internet check, DNS check |
| Save Report | Save the results as a text or JSON report |

## What it does NOT do

- Capture hashes from anyone else's network
- Crack passwords, send deauth frames, or inject packets
- Change your firewall, router, or any device without you clicking for it

Use LanRaven only on a network you own or have written permission to
audit. In Pakistan, unauthorised interception or access is an offence
under PECA 2016.

## Install

Nothing to install. You need Python 3 and tkinter:

```bash
python3 --version
python3 -c "import tkinter; print('tkinter OK')"
```

On Kali/Debian, if tkinter is missing:

```bash
sudo apt install python3-tk -y
```

## Usage

```bash
# Open the GUI (real scan of your own network)
python3 lanraven.py

# Open the GUI with labelled demo data (no real LAN needed)
python3 lanraven.py --demo

# Text-mode scan, no GUI (useful for testing and scripts)
python3 lanraven.py --headless
python3 lanraven.py --headless --demo

# Quick demo (one command)
bash demo.sh
```

Click **Scan Network** to discover the devices on your network. Then use
the options row:

- **Check Firewall Status** — shows your firewall state, read-only.
- **Check My WiFi Hashes** — shows your own WiFi audit. The handshake
  capture it guides is for **your own access point only**: confirm the
  SSID is yours, put your adapter in monitor mode, and capture with
  `airodump-ng` on your own BSSID/channel. Then test your own password
  strength with `aircrack-ng` and your own wordlist.
- **Block Device** — select a device in the table first. The dialog shows
  its IP and MAC. The recommended way to block it is the router MAC
  filter (the guide is in the dialog). The optional iptables rule only
  affects your own machine and needs sudo; the undo command is shown
  next to it.

## Exit codes (headless mode)

| Code | Meaning |
|---|---|
| 0 | Scan completed |
| 1 | No usable local network found |
| 2 | Usage error (bad flag / tkinter missing) |

## Sandbox note (honest limits)

This tool was built and tested in a sandbox VM that has no real LAN —
only a point-to-point link. So here the live discovery finds nothing and
the demo data is what you see. On your Kali, with a real WiFi/LAN
connection, the scan finds your real devices. The demo data is always
labelled "DEMO DATA" wherever it appears.

## Troubleshooting

- **"No usable local network found"** — connect to your WiFi/LAN first,
  then click Scan Network again.
- **"No firewall tool found"** — install ufw (`sudo apt install ufw -y`)
  or read the rules with `sudo iptables -S INPUT`.
- **"No networks found" (WiFi scan)** — no WiFi tool was found; on Kali
  run `nmcli device wifi list`.
- **iptables rule fails** — it needs sudo; use the router MAC filter
  instead (Option A in the Block dialog).
- **GUI does not open** — run `python3 lanraven.py --headless` to check
  the logic works, then make sure tkinter is installed
  (`sudo apt install python3-tk -y`).

## License

MIT License — Copyright (c) 2026 Muhammad Zohaib. See `LICENSE`.
