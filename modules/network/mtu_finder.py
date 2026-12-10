"""MTU Finder: find the largest packet that reaches a host without fragmentation."""
import re

from modules.network.common import IS_MAC, IS_WINDOWS, ask, clean_host, run_cmd

IP_ICMP_HEADERS = 28  # 20 bytes IPv4 header + 8 bytes ICMP header
TTL_RE = re.compile(r"ttl\s*=\s*\d+", re.I)


def ping_command(host, size, timeout=2):
    """One ping with the 'Do not fragment' flag and the given payload size."""
    if IS_WINDOWS:
        return ["ping", "-n", "1", "-f", "-l", str(size), "-w", str(timeout * 1000), host]
    if IS_MAC:
        return ["ping", "-c", "1", "-D", "-s", str(size), "-W", str(timeout * 1000), host]
    return ["ping", "-c", "1", "-M", "do", "-s", str(size), "-W", str(timeout), host]


def reply_ok(output):
    """True only for a real echo reply (not 'needs to be fragmented' or an error)."""
    if not output or "fragment" in output.lower():
        return False
    return bool(TTL_RE.search(output))


def find_max_payload(probe, low, high):
    """
    Binary search for the largest payload size where probe(size) is True.
    `low` is assumed to work already. Needs only about 10 probes.
    """
    if probe(high):
        return high
    while high - low > 1:
        middle = (low + high) // 2
        if probe(middle):
            low = middle
        else:
            high = middle
    return low


def mtu_finder():
    """Interactive MTU finder (to be called from the menu)."""
    host = clean_host(ask("Enter IP or Domain (e.g. 1.1.1.1): "))
    if not host:
        print("[!] Invalid host.")
        return

    def probe(size):
        return reply_ok(run_cmd(ping_command(host, size), timeout=8))

    print(f"\nTesting {host} ...")
    if not probe(32):
        print("[!] No reply. The host may block ping, or you are offline.")
        return

    payload = find_max_payload(probe, low=32, high=1472)
    mtu = payload + IP_ICMP_HEADERS
    print(f"\nLargest payload without fragmentation: {payload} bytes")
    print(f"Path MTU: {mtu} bytes" + ("  (or higher; 1500 is the normal Ethernet limit)" if payload == 1472 else ""))
    print(f"Suggested TCP MSS: {mtu - 40}")

    if mtu >= 1500:
        print("\n[+] Standard Ethernet MTU: no fragmentation problems on this path.")
    elif mtu >= 1480:
        print("\n[i] Slightly below 1500: typical for PPPoE connections (1492).")
    else:
        print("\n[!] Lower than normal: usually a VPN, tunnel or mobile network on the path.")
        print("    If some websites hang while others work, try setting your MTU to this value.")
