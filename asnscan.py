import re
import sys
import subprocess
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from ipaddress import ip_network, AddressValueError

import requests
from bs4 import BeautifulSoup

RANGES_FILE = "ranges.txt"
RDNS_FILE = "rDNS.txt"
LIVE_FILE = "live.txt"
MASSCAN_FILE = "masscan.gnmap"
WHOIS_HOST = "whois.radb.net"
DEFAULT_PORTS = "80,443,8080,8000,8443,8081"
DEFAULT_RATE = "10000"


def grab_asn(domain: str) -> list[str]:
    r = requests.get(
        f"https://bgp.he.net/dns/{domain}#_ipinfo",
        timeout=15,
        headers={"User-Agent": "Mozilla/5.0"},
    )
    r.raise_for_status()

    soup = BeautifulSoup(r.text, "html.parser")
    ipinfo = soup.find(id="ipinfo")
    if not ipinfo:
        return []

    seen: set[str] = set()
    asns: list[str] = []
    for tag in ipinfo.find_all("a", href=re.compile(r"^/AS\d+$")):
        m = re.search(r"AS(\d+)", tag.string or "")
        if m:
            asn = f"AS{m.group(1)}"
            if asn not in seen:
                seen.add(asn)
                asns.append(asn)

    return asns


def _fetch_cidrs(asn: str) -> list[str]:
    result = subprocess.run(
        ["whois", "-h", WHOIS_HOST, "--", f"-i origin {asn}"],
        capture_output=True,
        text=True,
        timeout=30,
    )

    networks: set[str] = set()
    for raw in re.findall(r"[\d.]+/\d+", result.stdout):
        try:
            net = ip_network(raw, strict=False)
            if net.version == 4:
                networks.add(str(net))
        except (ValueError, AddressValueError):
            continue

    return list(networks)


def get_cidrs(asns: list[str]) -> list[str]:
    all_networks: set[str] = set()

    with ThreadPoolExecutor(max_workers=min(len(asns), 10)) as pool:
        futures = {pool.submit(_fetch_cidrs, asn): asn for asn in asns}
        for future in as_completed(futures):
            asn = futures[future]
            try:
                nets = future.result()
                print(f"  {asn}: {len(nets)} CIDRs")
                all_networks.update(nets)
            except Exception as exc:
                print(f"  {asn}: whois failed — {exc}", file=sys.stderr)

    cidrs = sorted(all_networks)
    with open(RANGES_FILE, "w") as f:
        f.write("\n".join(cidrs) + "\n")

    return cidrs


def scan_cidrs(ports: str, rate: str) -> list[str]:
    subprocess.run(
        [
            "sudo", "masscan",
            "-iL", RANGES_FILE,
            "-p", ports,
            f"--rate={rate}",
            "-oG", MASSCAN_FILE,
        ],
        check=True,
    )

    ips: list[str] = []
    seen: set[str] = set()
    with open(MASSCAN_FILE) as f:
        for line in f:
            m = re.search(r"Host:\s*((?:\d{1,3}\.){3}\d{1,3})", line)
            if m:
                ip = m.group(1)
                if ip not in seen:
                    seen.add(ip)
                    ips.append(ip)

    return ips


def reverse_dns(ips: list[str]) -> list[str]:
    result = subprocess.run(
        ["dnsx", "-ptr", "-resp-only", "-o", RDNS_FILE],
        input="\n".join(ips),
        capture_output=True,
        text=True,
    )
    return [h.strip() for h in result.stdout.splitlines() if h.strip()]


def probe_live() -> None:
    subprocess.run(
        [
            "httpx",
            "-l", RDNS_FILE,
            "-status-code",
            "-title",
            "-tech-detect",
            "-o", LIVE_FILE,
            "-silent",
        ],
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="asnscan",
        description=(
            "ASN-based subdomain enumeration at scale. "
            "Discovers CIDRs from ASNs, scans for live hosts with masscan, "
            "and resolves hostnames via reverse DNS."
        ),
        epilog="Example: python asnscan.py example.com",
    )
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument("--ports", default=DEFAULT_PORTS, help=f"Ports to scan (default: {DEFAULT_PORTS})")
    parser.add_argument("--rate", default=DEFAULT_RATE, help=f"Masscan packet rate (default: {DEFAULT_RATE})")

    args = parser.parse_args()

    print(f"[*] Fetching ASNs for {args.domain} ...")
    asns = grab_asn(args.domain)
    if not asns:
        print("[-] No ASNs found.", file=sys.stderr)
        sys.exit(1)
    print(f"[+] {len(asns)} ASN(s): {' '.join(asns)}")

    print("[*] Fetching CIDRs from RADB (parallel) ...")
    cidrs = get_cidrs(asns)
    print(f"[+] {len(cidrs)} unique CIDRs → {RANGES_FILE}")

    print(f"[*] Scanning with masscan (ports: {args.ports}, rate: {args.rate}) ...")
    ips = scan_cidrs(args.ports, args.rate)
    print(f"[+] {len(ips)} hosts with open ports")

    print("[*] Reverse DNS lookup ...")
    hostnames = reverse_dns(ips)
    print(f"[+] {len(hostnames)} hostnames → {RDNS_FILE}")

    print("[*] Probing live hosts with httpx ...")
    probe_live()
    print(f"[+] Done → {LIVE_FILE}")


if __name__ == "__main__":
    main()
