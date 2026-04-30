# asnscan

ASN-based subdomain enumeration at scale. Given a domain, it discovers all associated ASNs, fetches their IP ranges from RADB, scans for live hosts, and resolves hostnames via reverse DNS.

## Pipeline

```
domain → ASNs (bgp.he.net) → CIDRs (RADB/whois) → live IPs (masscan) → hostnames (dnsx PTR) → live hosts (httpx)
```

## Requirements

```
pip install requests beautifulsoup4
```

Tools in `$PATH`: `masscan`, `dnsx`, `httpx`, `whois`

## Usage

```bash
python asnscan.py <domain> [--ports PORTS] [--rate N]
```

```
positional arguments:
  domain         Target domain (e.g. att.com)

options:
  --ports PORTS  Ports to scan (default: 80,443,8080,8000,8443,8081)
  --rate N       Masscan packet rate (default: 10000)
```

## Examples

```bash
python asnscan.py att.com
python asnscan.py att.com --rate 50000 --ports 80,443,8443
```

## Output

| File | Contents |
|------|----------|
| `ranges.txt` | Deduplicated CIDRs |
| `masscan.gnmap` | Raw masscan results |
| `rDNS.txt` | Resolved hostnames |
| `live.txt` | Live hosts with status, title and tech stack |
