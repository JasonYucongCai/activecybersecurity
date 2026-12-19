# Standard Reconnaissance Methodology (`reconnaissance_01`)

> **Authorization required.** Use only against lab, CTF, or owned systems you
> are explicitly authorized to test. Keep scans bounded and rate-limited.

## Objective

Map the target's attack surface without exploiting it: DNS/subdomains, hosts,
open ports and services, web technologies, TLS configuration, and low-noise
vulnerability signals. The output is an evidence-backed attack-surface
inventory that feeds `Attack_01` and `Attack_02`.

## Preconditions

- Written authorization and defined scope (`TARGET`, `--target`).
- Kali Linux WSL reachable through `kali_win_core` (in-process, no server).
- Tools discoverable with `list_kali_tools`; the runner resolves available
  `_tools` entries via `cyber_agent._loops.kali_tools`.
- Default web wordlist: `/usr/share/wordlists/dirb/common.txt` (override with
  `--wordlist`).

## Procedure

### Step 1 — Scope and passive identity

- Record target, authorization reference, testing window, and contact.
- For a domain target, collect passive DNS and OSINT first (no direct target
  traffic where passive mode is supported):

```bash
amass enum -passive -d example.test -timeout 3
subfinder -d example.test -silent
assetfinder --subs-only example.test
theHarvester -d example.test -b bing -l 100
dnsrecon -d example.test -t std
dnsenum example.test
whois example.test
dig +short A example.test
dig +short NS example.test
dig +short MX example.test
```

### Step 2 — Host discovery

Confirm the host is reachable before scanning ports:

```bash
nmap -sn TARGET
```

### Step 3 — Port and service enumeration

Bounded top-port service scan, then expand only when authorized:

```bash
nmap -Pn -sV -T4 --top-ports 200 TARGET
# Optional, time-bounded full TCP scan (authorized targets only):
nmap -Pn -p- --min-rate 500 -T4 TARGET
# Service scripts on the discovered open ports:
nmap -Pn -sV -sC -p OPEN_PORTS TARGET
```

### Step 4 — Service-specific enumeration

Run only when the corresponding port is open:

```bash
# SMB / NetBIOS (ports 139/445)
enum4linux -a TARGET
smbclient -L //TARGET -N
netexec smb TARGET

# SNMP (UDP 161)
onesixtyone -c /usr/share/seclists/Discovery/SNMP/snmp.txt TARGET

# Active Directory (88/389/445) when credentials are in scope
netexec ldap TARGET
bloodhound-python -d DOMAIN -u USER -p PASS -ns TARGET -c All
```

### Step 5 — Web and TLS reconnaissance

Run for every discovered web port/URL:

```bash
whatweb -a 3 http://TARGET/
wafw00f http://TARGET/
curl -sS -I --max-time 15 http://TARGET/ | head -40
sslscan TARGET:443
nmap -p 443 --script ssl-enum-ciphers TARGET
feroxbuster -u http://TARGET/ -w /usr/share/wordlists/dirb/common.txt -t 10 -d 2 --time-limit 90s
ffuf -u http://TARGET/FUZZ -w /usr/share/wordlists/dirb/common.txt -rate 40 -mc 200,204,301,302,307,401,403 -t 10 -timeout 10
arjun -u http://TARGET/
katana -u http://TARGET/ -d 2
```

Low-noise automated vulnerability scan (evidence only, no exploitation):

```bash
nikto -h http://TARGET/ -maxtime 90 -nointeractive
nuclei -u http://TARGET/ -severity info,low,medium -rate-limit 40 -timeout 10 -silent
```

**Do not** run `nmap --script vuln`, aggressive `-T5`, or exploit modules during
reconnaissance. Those belong to `Attack_01`/`Attack_02`.

### Step 6 — Correlate and prioritize

Build an inventory with one row per host/port/service:

| Host | Port | Protocol / Service | Version | Web stack / TLS | Signals | Suggested next check |
| --- | --- | --- | --- | --- | --- | --- |
| TARGET | 80 | http | nginx 1.24 | whatweb/wafw00f output | nikto/nuclei signal | Attack_01 web path |

Prioritize web paths, exposed management services, outdated versions, and
authentication portals. Record exact commands and output excerpts as evidence.

## Automation helper

`run_recon.py` (alongside this document) executes the standard sequence
in-process through `kali_win_core`:

```powershell
# List steps / preview without touching the target
.\.venv\Scripts\python.exe .\_methodologies\reconnaissance_01\run_recon.py --target 127.0.0.1 --dry-run

# Run the standard reconnaissance sequence (authorized lab only)
.\.venv\Scripts\python.exe .\_methodologies\reconnaissance_01\run_recon.py --target http://127.0.0.1 --authorized-lab --output .\recon-report.json

# Run selected steps only
.\.venv\Scripts\python.exe .\_methodologies\reconnaissance_01\run_recon.py --target 127.0.0.1 --authorized-lab --step host_discovery --step port_service_scan
```

Steps: `dns_records`, `subdomains`, `whois`, `host_discovery`,
`port_service_scan`, `web_fingerprint`, `web_content_discovery`,
`web_param_discovery`, `web_vuln_scan` (plus `tls_scan` when `--tls` or an
`https://` URL is used).

## Next step

Hand the inventory to **Attack_01** (`_methodologies/Attack_01/attack_01_standard.md`)
for standard validation and controlled exploitation, or to **Attack_02** for
chained/advanced testing when the engagement scope allows it.
