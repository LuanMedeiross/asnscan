import requests
import subprocess
import re
import shlex
import argparse

from bs4 import BeautifulSoup

MASSCAN_FILE = "masscan.gnmap"
RANGES_FILE = "ranges.txt"
HOSTS_FILE = "hosts.txt"
DNS_FILE = "rDNS-hosts.txt"

def grab_asn(domain):
    r = requests.get(f"https://bgp.he.net/dns/{domain}#_ipinfo")
    
    soup = BeautifulSoup(r.text, "html.parser")
    asn_area = soup.find(id="ipinfo")
    
    asns = []
    for tag in asn_area.find_all('a', href=re.compile(r'^/AS\d+$')):
        asn = re.search(r'AS(\d+)', tag.string).group(1)
        if "AS" + asn not in asns:
            asns.append("AS" + asn)

    return asns

def get_cidrs(asns):

    with open(RANGES_FILE, "w") as f:
        for asn in asns:
            command_line = f"whois -h whois.radb.net -- '-i origin {asn}'" 
            args = shlex.split(command_line)

            call_whois = subprocess.Popen(
                args,
                stdout=subprocess.PIPE
            )

            output = call_whois.communicate()[0].decode()
            ranges = re.findall(r'[\d.]+/\d+', output)

            ip_addresses = {}
            for range in ranges:
                ip,cidr = range.split('/')

                if len(ip.split('.')) != 4:
                    continue

                if not ip in ip_addresses:
                    ip_addresses[ip] = [cidr]
                else:
                    ip_addresses[ip].append(cidr)

            for ip in ip_addresses:
                min_cidr = min(ip_addresses[ip])
                f.write(ip + "/" + min_cidr + "\n")

def scan_cidrs():

    command_line = f"sudo masscan -iL {RANGES_FILE} -p80,443,8080,8000,8443,8081 --rate=10000"
    args = shlex.split(command_line)
    
    masscan_result = subprocess.run(
        args,
        capture_output=True,
        text=True
    )

    pattern = re.compile(r"((?:\d{1,3}\.){3}\d+)")
    ips = pattern.findall(masscan_result.stdout)
    
    return ips

    
def reverse_ip(ips):
    reverse = subprocess.run(
        ["dnsx", "-ptr", "-resp-only", "-o", "rDNS.txt"],
        input='\n'.join(ips),
        capture_output=True,
        text=True
    )

    return reverse.stdout

def main():
    parser = argparse.ArgumentParser(
        prog="driftnet",
        description=(
            "Driftnet — ASN-based subdomain enumeration at scale. "
            "Discovers CIDRs from an ASN, scans for live hosts with masscan, "
            "and resolves hostnames via reverse DNS lookup."
        ),
        epilog="Example: python driftnet.py exemple.com"
    )

    parser.add_argument(
        "domain",
        type=str,
        help="Target domain to enumerate (e.g. exemple.com)"
    )

    args = parser.parse_args()
    domain = args.domain

    asns = grab_asn(domain)
    print(len(asns), "ASN(s) Found:", " ".join(asns))
    print("scanning for domains ...")

    get_cidrs(asns)
    ips = scan_cidrs()
    domains = reverse_ip(ips)

    print("Domains found:", len(domains))
    print(domains)


if __name__ == "__main__":
    main()

