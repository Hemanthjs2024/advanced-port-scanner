# Advanced Python Port Scanner

A multi-threaded port scanner that can scan a single IP or an entire IP range, detect the OS, show a live progress bar, and save results to CSV and TXT files.

> ⚠️ **Only scan systems you own or have explicit permission to test. Unauthorized scanning is illegal.**

---

## Features

| Feature | Details |
|---|---|
| **Single or range scan** | Scan one IP or e.g. 192.168.1.1 → 192.168.1.50 |
| **Multi-threaded** | 100 threads run simultaneously — much faster than scanning one by one |
| **Live progress bar** | Shows `[████████░░░░] 60%` while scanning |
| **OS detection** | Guesses the OS from which ports are open |
| **CSV export** | Opens directly in Excel |
| **TXT export** | Clean, readable text report |

---

## How to run

```bash
# No pip install needed — uses only Python standard library!
python port_scanner.py
```

You'll see a menu:
```
What do you want to scan?
1. Single IP address
2. Range of IP addresses
```

Then choose which ports:
```
Which ports to scan?
1. Common ports only (20 well-known ports) — Fast
2. Top 1000 ports — Thorough
3. Enter custom ports manually
```

---

## Sample output

```
=====================================================
   Advanced Python Port Scanner
   By: Your Name
=====================================================

  Scanning 20 port(s) on 1 host(s)...
  Using 100 threads for speed.

  ─────────────────────────────────────────────
  Scanning 192.168.1.1 [████████████████████] 100% (20/20)
  Host     : 192.168.1.1
  OS Guess : Linux / Unix (likely)
  Open     : 3 port(s)
  Port     Service         Banner
  ─────────────────────────────────────────────
  22       SSH             OpenSSH_8.9p1 Ubuntu
  80       HTTP            Apache/2.4.52 (Ubuntu)
  443      HTTPS           No banner

  Saving results...
  [+] CSV saved  → C:\Users\you\scan_results.csv
  [+] TXT saved  → C:\Users\you\scan_results.txt

  Scan complete!
  Hosts scanned : 1
  Open ports    : 3
=====================================================
```

---

## What I learned building this

- **Threading** — how to run multiple tasks at the same time using `threading.Thread`
- **Thread safety** — using `threading.Lock()` to prevent race conditions when multiple threads write to the same list
- **Queue** — using `queue.Queue` to distribute work safely between threads
- **IP arithmetic** — using `ipaddress` module to generate IP ranges
- **CSV writing** — saving structured data with Python's `csv` module
- **Progress bars** — using `\r` to update the terminal line in-place

---

## Tech used

- **Python 3** — only standard library, no pip installs
- `socket` — TCP connections to test ports
- `threading` + `queue` — multi-threaded scanning
- `ipaddress` — IP range generation
- `csv` — Excel-compatible output

---

## How threading makes it faster

Without threads (sequential):
```
Port 21 → wait 1s → Port 22 → wait 1s → Port 23 → ...
20 ports = ~20 seconds
```

With 100 threads (parallel):
```
All 20 ports scanned at the same time
20 ports = ~1 second
```

---

## Limitations / what I'd improve next

- Add UDP scanning (currently only TCP)
- Add service version detection using more detailed banner parsing
- Pull CVE info from NVD API for each open port
- Add HTML report output (like my Vulnerability Assessment Tool)
- Add ping sweep to skip offline hosts in a range scan

---

## ⚠️ Disclaimer

For **educational purposes only**. Only scan systems you own or have written permission to test.
