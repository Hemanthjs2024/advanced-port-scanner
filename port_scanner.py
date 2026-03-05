# ============================================================
# Advanced Python Port Scanner
# Author: Your Name
# Date: 2025
#
# What this script does:
#   - Scan a single IP or a range of IPs (e.g. 192.168.1.1 to 192.168.1.20)
#   - Scans ports using multiple threads (fast!)
#   - Shows a live progress bar while scanning
#   - Detects the OS based on which ports are open
#   - Saves results to a CSV file (opens in Excel)
#   - Saves results to a TXT file (easy to read)
#
# How to run:
#   python port_scanner.py
#
# No extra libraries needed — pure Python!
# ============================================================

import socket                          # For making TCP connections to ports
import threading                       # For scanning multiple ports at the same time
import datetime                        # For timestamps
import csv                             # For saving results to CSV (Excel-friendly)
import os                              # For file paths
import ipaddress                       # For working with IP ranges (built into Python)
from queue import Queue                # A thread-safe list — used to distribute work to threads


# ============================================================
# PORT DATABASE
# A list of common ports with their service names.
# We'll scan these by default.
# ============================================================

COMMON_PORTS = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    135:  "MSRPC",
    139:  "NetBIOS",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017:"MongoDB",
}


# ============================================================
# OS DETECTION
#
# We can make an educated guess about what OS a machine is
# running based on which ports are open.
#
# This isn't 100% accurate — it's called "fingerprinting"
# and is a real technique used by tools like Nmap.
# ============================================================

def detect_os(open_ports):
    # open_ports is a list of port numbers that are open

    if 3389 in open_ports or 135 in open_ports:
        return "Windows (likely)"

    if 445 in open_ports and 139 in open_ports:
        return "Windows (SMB detected)"

    if 22 in open_ports and 80 in open_ports:
        return "Linux / Unix (likely)"

    if 22 in open_ports:
        return "Linux / Unix (SSH only)"

    if 80 in open_ports or 443 in open_ports:
        return "Web Server (OS unknown)"

    if len(open_ports) == 0:
        return "No open ports — host may be offline or firewalled"

    return "Unknown OS"


# ============================================================
# PROGRESS BAR
#
# Shows a simple text-based progress bar in the terminal.
# Example:  [████████████░░░░░░░░] 60% (120/200 ports)
#
# \r means "go back to start of line" — so it updates in place
# ============================================================

def print_progress(current, total, prefix=""):
    percent    = int((current / total) * 100)
    filled     = int(percent / 5)       # Each block = 5%
    bar        = "█" * filled + "░" * (20 - filled)
    print(f"\r  {prefix} [{bar}] {percent}% ({current}/{total})", end="", flush=True)


# ============================================================
# FUNCTION: scan_port
#
# Tries to connect to one port on one IP.
# Returns True if open, False if closed.
# Also tries to grab a banner (service version info).
# ============================================================

def scan_port(ip, port, timeout=1.0):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))  # 0 = success (port open)

        if result == 0:
            # Port is open! Try to grab a banner
            banner = ""
            try:
                if port in [80, 8080]:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = sock.recv(256).decode(errors="ignore").strip().split("\n")[0][:60]
            except Exception:
                pass
            sock.close()
            return True, banner

        sock.close()
        return False, ""

    except Exception:
        return False, ""


# ============================================================
# CLASS: PortScanner
#
# Handles scanning one IP address using multiple threads.
#
# Why threads?
#   Without threads: scan 1 port → wait → scan next port → wait...
#   With threads:    scan 100 ports AT THE SAME TIME → much faster!
#
# We use a Queue to safely share work between threads.
# Each thread picks a port from the queue, scans it, stores result.
# ============================================================

class PortScanner:

    def __init__(self, num_threads=100):
        self.num_threads  = num_threads  # How many ports to scan simultaneously
        self.results      = []           # Stores (port, service, banner) for open ports
        self.lock         = threading.Lock()  # Prevents threads from writing at the same time
        self.scanned      = 0            # Counter for progress bar
        self.total_ports  = 0            # Total ports to scan


    def _worker(self, ip, port_queue):
        # This function runs inside each thread
        # It keeps picking ports from the queue until the queue is empty

        while not port_queue.empty():
            try:
                port = port_queue.get_nowait()  # Get next port (non-blocking)
            except Exception:
                break

            is_open, banner = scan_port(ip, port)

            # Use lock so only one thread updates shared data at a time
            with self.lock:
                self.scanned += 1
                print_progress(self.scanned, self.total_ports, prefix=f"Scanning {ip}")

                if is_open:
                    service = COMMON_PORTS.get(port, "Unknown")
                    self.results.append({
                        "port":    port,
                        "service": service,
                        "banner":  banner or "No banner",
                    })

            port_queue.task_done()


    def scan(self, ip, ports):
        # Reset results for this IP
        self.results     = []
        self.scanned     = 0
        self.total_ports = len(ports)

        # Put all ports into a Queue
        port_queue = Queue()
        for p in ports:
            port_queue.put(p)

        # Create and start threads
        threads = []
        for _ in range(min(self.num_threads, len(ports))):
            t = threading.Thread(target=self._worker, args=(ip, port_queue))
            t.daemon = True   # Thread dies when main program exits
            t.start()
            threads.append(t)

        # Wait for all threads to finish
        for t in threads:
            t.join()

        print()  # New line after progress bar

        # Sort results by port number
        self.results.sort(key=lambda x: x["port"])
        return self.results


# ============================================================
# FUNCTION: get_ip_range
#
# Converts a start IP and end IP into a list of all IPs between them.
# Example: "192.168.1.1" to "192.168.1.5"
#   → ["192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5"]
#
# ipaddress is a built-in Python library for handling IPs.
# ============================================================

def get_ip_range(start_ip, end_ip):
    try:
        # Convert string IPs to integer values for comparison
        start = int(ipaddress.IPv4Address(start_ip))
        end   = int(ipaddress.IPv4Address(end_ip))

        if start > end:
            print("  [!] Start IP must be less than or equal to End IP")
            return []

        # Generate all IPs in the range
        ip_list = [str(ipaddress.IPv4Address(ip)) for ip in range(start, end + 1)]
        return ip_list

    except ValueError:
        print("  [!] Invalid IP address format")
        return []


# ============================================================
# FUNCTION: save_csv
#
# Saves all scan results to a CSV file.
# CSV = Comma Separated Values → opens directly in Excel!
# ============================================================

def save_csv(all_results, filename="scan_results.csv"):
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)

        # Header row
        writer.writerow(["IP Address", "Port", "Service", "Banner", "OS Guess", "Scan Time"])

        for result in all_results:
            for port_info in result["open_ports"]:
                writer.writerow([
                    result["ip"],
                    port_info["port"],
                    port_info["service"],
                    port_info["banner"],
                    result["os_guess"],
                    result["scan_time"],
                ])

        # If an IP had no open ports, still record it
        for result in all_results:
            if not result["open_ports"]:
                writer.writerow([result["ip"], "—", "No open ports", "—", result["os_guess"], result["scan_time"]])

    print(f"  [+] CSV saved  → {os.path.abspath(filename)}")


# ============================================================
# FUNCTION: save_txt
#
# Saves all scan results to a plain text file.
# Formatted to look clean and readable.
# ============================================================

def save_txt(all_results, filename="scan_results.txt"):
    with open(filename, "w", encoding="utf-8") as f:
        f.write("=" * 55 + "\n")
        f.write("  ADVANCED PORT SCANNER — RESULTS\n")
        f.write(f"  Generated: {datetime.datetime.now().strftime('%d %B %Y, %I:%M %p')}\n")
        f.write("=" * 55 + "\n\n")

        for result in all_results:
            f.write(f"Target : {result['ip']}\n")
            f.write(f"OS     : {result['os_guess']}\n")
            f.write(f"Time   : {result['scan_time']}\n")
            f.write(f"Open   : {len(result['open_ports'])} port(s)\n")
            f.write("-" * 40 + "\n")

            if result["open_ports"]:
                f.write(f"  {'PORT':<8} {'SERVICE':<15} {'BANNER'}\n")
                for p in result["open_ports"]:
                    f.write(f"  {p['port']:<8} {p['service']:<15} {p['banner']}\n")
            else:
                f.write("  No open ports found.\n")

            f.write("\n")

        f.write("=" * 55 + "\n")
        f.write("  END OF REPORT\n")
        f.write("=" * 55 + "\n")

    print(f"  [+] TXT saved  → {os.path.abspath(filename)}")


# ============================================================
# MAIN MENU
# ============================================================

def show_menu():
    print("\n  What do you want to scan?")
    print("  1. Single IP address")
    print("  2. Range of IP addresses")
    print()
    return input("  Enter 1 or 2: ").strip()


def get_ports_choice():
    print("\n  Which ports to scan?")
    print("  1. Common ports only (20 well-known ports) — Fast")
    print("  2. Top 1000 ports — Thorough")
    print("  3. Enter custom ports manually")
    print()
    choice = input("  Enter 1, 2 or 3: ").strip()

    if choice == "1":
        return list(COMMON_PORTS.keys())

    elif choice == "2":
        # Ports 1–1000
        return list(range(1, 1001))

    elif choice == "3":
        raw = input("  Enter ports separated by spaces (e.g. 22 80 443 8080): ").strip()
        try:
            return [int(p) for p in raw.split()]
        except ValueError:
            print("  Invalid input, using common ports instead.")
            return list(COMMON_PORTS.keys())

    else:
        print("  Invalid choice, using common ports.")
        return list(COMMON_PORTS.keys())


# ============================================================
# MAIN PROGRAM
# ============================================================

if __name__ == "__main__":

    print("=" * 55)
    print("   Advanced Python Port Scanner")
    print("   By: Your Name")
    print("=" * 55)
    print()
    print("  Features:")
    print("  - Scan single IP or IP range")
    print("  - Multi-threaded (fast!)")
    print("  - OS detection")
    print("  - Live progress bar")
    print("  - Saves to CSV + TXT")
    print()
    print("  ⚠️  Only scan systems you own or have permission to test!")

    # ── Step 1: Get target(s) ──
    mode = show_menu()

    ip_list = []

    if mode == "1":
        target = input("\n  Enter IP or hostname: ").strip()
        try:
            ip = socket.gethostbyname(target)
            ip_list = [ip]
            print(f"  Resolved: {target} → {ip}")
        except socket.gaierror:
            print(f"  [!] Could not resolve: {target}")

    elif mode == "2":
        start = input("\n  Enter start IP (e.g. 192.168.1.1): ").strip()
        end   = input("  Enter end IP   (e.g. 192.168.1.20): ").strip()
        ip_list = get_ip_range(start, end)

        if ip_list:
            print(f"  IP range: {ip_list[0]} → {ip_list[-1]} ({len(ip_list)} hosts)")

    else:
        print("  Invalid choice.")

    if not ip_list:
        print("\n  No targets to scan. Exiting.")
        exit()

    # ── Step 2: Get ports to scan ──
    ports = get_ports_choice()
    print(f"\n  Scanning {len(ports)} port(s) on {len(ip_list)} host(s)...")
    print(f"  Using 100 threads for speed.\n")

    # ── Step 3: Scan each IP ──
    scanner    = PortScanner(num_threads=100)
    all_results = []

    for ip in ip_list:
        print(f"\n  {'─'*45}")

        open_ports = scanner.scan(ip, ports)
        os_guess   = detect_os([p["port"] for p in open_ports])
        scan_time  = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        all_results.append({
            "ip":         ip,
            "open_ports": open_ports,
            "os_guess":   os_guess,
            "scan_time":  scan_time,
        })

        # Show quick results in terminal
        print(f"  Host     : {ip}")
        print(f"  OS Guess : {os_guess}")
        print(f"  Open     : {len(open_ports)} port(s)")

        if open_ports:
            print(f"  {'Port':<8} {'Service':<15} {'Banner'}")
            print(f"  {'─'*45}")
            for p in open_ports:
                print(f"  {p['port']:<8} {p['service']:<15} {p['banner'][:40]}")

    # ── Step 4: Save results ──
    print(f"\n  {'─'*45}")
    print("  Saving results...")

    save_csv(all_results)
    save_txt(all_results)

    # ── Step 5: Final summary ──
    total_open = sum(len(r["open_ports"]) for r in all_results)
    print(f"\n  Scan complete!")
    print(f"  Hosts scanned : {len(all_results)}")
    print(f"  Open ports    : {total_open}")
    print(f"  Results saved : scan_results.csv + scan_results.txt")
    print("=" * 55)
