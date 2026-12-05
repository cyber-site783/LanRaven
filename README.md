# LanRaven — Own Network Scanner

LanRaven is a graphical (GUI) network scanner for auditing **your own**
home or lab network. It shows the devices on your network, flags devices
you have never seen before as **NEW**, guesses each device's OS, scans a
selected device's open ports, checks your firewall, audits your own
WiFi, and helps you block an unknown device from your own network.

Python 3 + tkinter only (standard library, no pip installs).

## Run the GUI

Open a terminal **inside the Kali desktop** (not over plain SSH), then:

```bash
git clone https://github.com/cyber-site783/lanraven
cd lanraven
python3 lanraven.py
```

The LanRaven window opens. If it does not, see "GUI does not open"
under Troubleshooting below.

- `python3 lanraven.py --demo` opens the GUI with labelled demo data
  (use it when you have no LAN to scan yet).
- `bash demo.sh` is **headless by design** — it only saves a text
  report to `examples/sample-report.txt`. No window opens, and that is
  normal. It does NOT mean the GUI is broken.

## Layout

The window is laid out exactly as designed:

1. **Connected Devices table (first)** — IP, MAC, Hostname / Vendor, Status, OS (guess)
2. **Options row** — `[Check Firewall Status]` `[Check My WiFi Hashes]` `[Block Device]` `[Scan Ports]`
3. **Results panel** — everything the buttons find is shown here
4. Extra buttons: `[Scan Network]` `[Rescan]` `[Scan Nearby WiFi]` `[Check Router & Internet]` `[Save Report]`

## What it does

| Feature | What it shows |
|---|---|
| Scan Network | Devices on your local network (ARP table + ping sweep + ARP probe of your /24 — see "Why a phone may not appear" below), with IP, MAC, hostname/vendor guess and status |
| Rescan | Re-run discovery without restarting the tool |
| New-device flagging | Devices never seen before show **NEW** in the Status column (see below) |
| OS guess | Best-effort OS guess per device (MAC vendor + ping TTL), always labelled "(guess)" |
| Scan Ports | Select a device and scan its common TCP ports — each open port is shown with port + protocol + likely service (e.g. `3389/tcp open RDP`) |
| Check Firewall Status | Read-only status of your local firewall (ufw / iptables / firewalld). It never changes anything. |
| Check My WiFi Hashes | Audit of **your own** WiFi only: SSID, encryption (WPA2 / WPA3 / WEP / Open), WPS status, plus a guided handshake-capture for your own access point |
| Block Device | Select a device in the table and see its IP + MAC, then block it: (a) copy the MAC and follow the router MAC-filter guide, (b) optional local iptables rule on your own machine |
| Scan Nearby WiFi | Nearby SSIDs with signal, channel and encryption — view only |
| Check Router & Internet | Gateway reachability, internet check, DNS check |
| Save Report | Save the results as a text or JSON report (devices, OS guesses, NEW flags and port scans included) |

## What's new in v2.1.0 — phones that ignore ping are now found

**The problem (fixed):** a phone can be on your WiFi with working
internet and still not appear in the scan. Android and iPhone often
ignore ICMP ping — especially with the screen off or WiFi power-saving
on — so a ping-only sweep misses them completely.

**The fix — the scan now asks for MAC addresses directly (ARP):**
a phone *must* answer ARP requests to stay on WiFi at all, even while
it ignores ping. So the scan now runs four passes:

1. **ARP table** — neighbours this machine already knows about.
2. **Ping sweep** — threaded ICMP echo over the whole /24 (as before).
3. **UDP-ARP probe (new, the pass that finds the phones)** — one empty
   UDP datagram (port 9) per host not found yet. Sending any IP packet
   to a local host makes the kernel ask for its MAC via ARP first;
   the phone answers ARP, and the ARP table is re-read, so the phone
   shows up with its real MAC. Needs no extra tool, no root, and no
   open ports on the phone; works on Windows and Linux.
4. **arping sweep (new, second opinion)** — only when pass 3 found
   nothing new and the `arping` command is available: asks each
   still-missing host directly for its MAC. On Kali, install it with
   `sudo apt install iputils-arping -y` (it usually needs root/sudo).
   Skipped silently when missing or not permitted.

A TCP connect sweep was considered and left out on purpose: phones
listen on no TCP ports, and a sleeping phone usually does not answer
TCP either, so it would add scan time and network noise without
finding phones ARP misses. The per-device port scan ([Scan Ports]
button) still exists for probing a device once it is found.

**Also fixed in v2.1.0:** Windows `arp -a` prints hyphenated MACs
(`aa-bb-cc-dd-ee-01`) — the ARP parser only understood colons, so on
Windows the ARP table parsed to nothing. Both formats are now
accepted and normalised to colons.

**One honest limit:** a phone found only by ARP has no ping TTL, so
its OS guess comes from the MAC vendor hint alone (e.g. a Google MAC
suggests Android) instead of TTL + vendor. The guess is still
labelled "(guess)" as always.

Run the checks any time with: `python3 -m unittest test_lanraven -v`

## New-device flagging (how it works)

LanRaven remembers every MAC address it has ever seen in a small file
next to the tool, `known_devices.json`. On each scan:

- A device whose MAC is **not** in that file shows **NEW** in the Status
  column, and the Results panel lists it ("NEW device(s) spotted").
  That is the whole point of the tool: if a stranger is using your WiFi,
  their device shows up as NEW.
- After the scan, every seen MAC is remembered, so the next scan only
  flags devices that are genuinely new.
- The first scan on a new machine flags everything NEW — that is normal.
- To start over (e.g. you changed router, or you want a fresh baseline),
  delete `known_devices.json` and scan again.
- The file is local runtime state only: it is git-ignored and never
  uploaded to GitHub.

## OS guess (best-effort only)

The OS column is a **guess**, never a fact. It is built from two hints:
the ping TTL (Windows answers with 128, Linux/macOS/Android with 64,
network gear with 255) and the MAC vendor (e.g. a Raspberry Pi MAC
suggests Raspberry Pi OS). Every value is labelled "(guess)". A device
with no reply and an unknown vendor simply shows "Unknown".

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

- **Rescan** — run the discovery again without restarting the tool.
  Devices you have seen before now show "Online"; only genuinely new
  ones still show "NEW".
- **Scan Ports** — select a device in the table first. It scans the
  device's common TCP ports (threaded, the window stays responsive)
  and lists each open port as `port/tcp open service`. The result is
  also saved in the report.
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

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed / GUI closed normally |
| 1 | No usable local network found (headless mode) |
| 2 | Usage error (bad flag / tkinter missing / no display) |

## Sandbox note (honest limits)

This tool was built and tested in a sandbox VM that has no real LAN —
only a point-to-point link. So here the live discovery finds nothing and
the demo data is what you see. On your Kali, with a real WiFi/LAN
connection, the scan finds your real devices. The demo data is always
labelled "DEMO DATA" wherever it appears.

## Troubleshooting

- **GUI does not open** — three common causes, in order:
  1. **You ran `bash demo.sh` or `--headless`.** Both are text mode by
     design and never open a window. That is normal, not a bug. Run
     `python3 lanraven.py` (or `python3 lanraven.py --demo`) to open
     the window.
  2. **"no display" / TclError.** You are running over plain SSH or
     from a text console. Open a terminal **inside the Kali desktop**
     and run `python3 lanraven.py` there. If you must use SSH,
     connect with X forwarding: `ssh -X user@host`.
  3. **tkinter is missing.** LanRaven prints the fix itself:
     `sudo apt install python3-tk -y`, then run it again.
- **"can't open file 'lanraven.py'"** — you are in the wrong folder.
  First go into the cloned folder: `cd lanraven`, then run
  `python3 lanraven.py`.
- **"No usable local network found"** — connect to your WiFi/LAN first,
  then click Scan Network again.
- **"My phone does not appear in the scan"** — fixed in v2.1.0 (see
  above): the scan now finds phones via ARP even when they ignore
  ping. If a phone is still missing, check these first:
  1. **Same WiFi?** Phone and laptop must be on the same WiFi network
     name — a phone on mobile data or a guest WiFi is on a different
     network and cannot appear.
  2. **Same address range?** The window shows the scanned subnet
     (e.g. `Subnet: 192.168.1.0/24`). The phone's IP (phone Settings →
     WiFi → network details) must start with the same first three
     numbers.
  3. **Wake the phone up** — screen on, open any app (browser,
     YouTube), then click **Rescan**. A phone in deep sleep can be
     slow to answer even ARP.
  4. **Optional extra pass (Kali/Linux):** `sudo apt install
     iputils-arping -y`, then Rescan. If it still does not appear,
     the phone is not on this network at all.
- **"No firewall tool found"** — install ufw (`sudo apt install ufw -y`)
  or read the rules with `sudo iptables -S INPUT`.
- **"No networks found" (WiFi scan)** — no WiFi tool was found; on Kali
  run `nmcli device wifi list`.
- **iptables rule fails** — it needs sudo; use the router MAC filter
  instead (Option A in the Block dialog).

## License

MIT License — Copyright (c) 2026 Muhammad Zohaib. See `LICENSE`.
