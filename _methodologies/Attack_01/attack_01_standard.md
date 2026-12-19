# Standard Server / Website Attack Methodology (`Attack_01`)

> **Authorization required.** Use only against lab, CTF, or owned servers and
> websites you are explicitly authorized to test. Stay inside scope, use
> bounded requests, avoid destructive actions, and never touch third-party
> hosts.

## Objective

Take the attack-surface inventory from reconnaissance and execute the standard
server/website assessment workflow: fingerprint, content discovery, automated
vulnerability scanning, targeted validation of high-signal findings, controlled
exploitation to prove impact, limited post-exploitation validation, and a
clean evidence-backed report.

## Preconditions

- Completed reconnaissance (`_methodologies/reconnaissance_01`) with target
  host(s), ports, and URLs in scope.
- Written authorization and rules of engagement (allowed techniques, rate
  limits, excluded hosts, reporting contacts).
- Kali Linux WSL reachable through `kali_win_core`; tools resolved from the
  `_tools` inventory.

## Procedure

### Step 1 — Baseline fingerprint

```bash
nmap -Pn -sV -T4 -p 80,443,8080,8443 TARGET
whatweb -a 3 http://TARGET/
wafw00f http://TARGET/
curl -sS -I --max-time 15 http://TARGET/ | head -40
```

Record the web server, framework/CMS, language, WAF, and TLS details. These
determine which later tools and checks apply.

### Step 2 — Content discovery and exposed files

Look for application content, hidden directories, and common sensitive files.
Prefer one enumeration tool with a bounded wordlist and rate:

```bash
feroxbuster -u http://TARGET/ -w /usr/share/wordlists/dirb/common.txt -t 10 -d 2 --time-limit 90s
ffuf -u http://TARGET/FUZZ -w /usr/share/wordlists/dirb/common.txt -rate 40 -mc 200,204,301,302,307,401,403 -t 10 -timeout 10
gobuster dir -u http://TARGET/ -w /usr/share/wordlists/dirb/common.txt -t 10
dirsearch -u http://TARGET/ -w /usr/share/seclists/Discovery/Web-Content/common.txt --delay 50m
katana -u http://TARGET/ -d 2
arjun -u http://TARGET/
```

Quick checks for exposed artifacts:

```bash
curl -sS -o /dev/null -w "robots.txt %{http_code}\n" --max-time 10 http://TARGET/robots.txt
curl -sS -o /dev/null -w "sitemap.xml %{http_code}\n" --max-time 10 http://TARGET/sitemap.xml
curl -sS -o /dev/null -w ".git/HEAD %{http_code}\n" --max-time 10 http://TARGET/.git/HEAD
curl -sS -o /dev/null -w ".env %{http_code}\n" --max-time 10 http://TARGET/.env
```

### Step 3 — Automated vulnerability scanning

Run bounded scanners and treat output as leads, not confirmed findings:

```bash
nikto -h http://TARGET/ -maxtime 90 -nointeractive
nuclei -u http://TARGET/ -severity info,low,medium -rate-limit 40 -timeout 10 -silent
wpscan --url http://TARGET/ --enumerate vp,vt,u --random-user-agent   # WordPress only
sslscan TARGET:443                                                    # TLS only
```

### Step 4 — Targeted validation

Validate only the parameters, forms, and versions found in Steps 2 and 3.

#### SQL injection

```bash
sqlmap -u "http://TARGET/item?id=1" --batch --level=2 --risk=1 --smart --timeout 10 --retries 1 --output-dir /tmp/sqlmap-out
```

#### Cross-site scripting

```bash
dalfox url "http://TARGET/search?q=test" --no-spinner --silence
xsstrike -u "http://TARGET/search?q=test"
```

#### Command injection

```bash
commix --url="http://TARGET/ping?ip=127.0.0.1" --batch --level=2 --risk=1 --timeout=10
```

#### Authentication weaknesses

Bounded only (small credential list, low concurrency):

```bash
hydra -L users.txt -P passwords.txt -t 4 -f http-post-form "/login:user=^USER^&pass=^PASS^:F=Invalid"
medusa -h TARGET -u admin -P passwords.txt -M ssh -t 4 -f
```

#### Known vulnerabilities

```bash
searchsploit "apache 2.4.49"
```

### Step 5 — Controlled exploitation

For a **confirmed** vulnerability, prove access with the least invasive action
possible, in the lab only:

- Match the version/CVE with `searchsploit -m <EDB-ID>` or the appropriate
  `metasploit-framework` module:

```bash
msfconsole -q -x "use exploit/linux/http/example_module; set RHOSTS TARGET; set LHOST LAB_IP; check; exit"
```

- For a file upload / webshell finding, validate with a harmless proof
  (`id`, `hostname`, `uname -a`) and nothing else.
- Capture exact command, timestamp, request/response evidence, and impact.

**Do not** perform denial of service, data destruction, ransomware-like
actions, or mass scanning.

### Step 6 — Limited post-exploitation validation

Confirm scope of access and escalate only as authorized:

```bash
id
hostname
uname -a
sudo -l
cat /etc/passwd
ip addr
```

On Windows hosts, collect equivalent identity/host info and check local
administrator group membership.

### Step 7 — Cleanup and report

1. Remove uploaded shells, test accounts, and create-only files.
2. Restore any modified configuration.
3. Report: timeline, findings with severity and evidence, exploited paths,
   impacted assets, and remediation guidance.
4. Destroy collected credentials/loot per engagement policy.

## Automation helper

`run_attack_01.py` (alongside this document) runs the standard sequence
in-process through `kali_win_core`. Default steps are fingerprint,
content discovery, web vulnerability scan, and parameter discovery. Deeper
checks are enabled only by explicit flags/Lab options:

```powershell
# Preview steps without running anything
.\.venv\Scripts\python.exe .\_methodologies\Attack_01\run_attack_01.py --target http://127.0.0.1 --dry-run

# Standard baseline (authorized lab only)
.\.venv\Scripts\python.exe .\_methodologies\Attack_01\run_attack_01.py --target http://127.0.0.1 --authorized-lab --output .\attack01-report.json

# Targeted validation with explicit endpoint URLs
.\.venv\Scripts\python.exe .\_methodologies\Attack_01\run_attack_01.py --target http://127.0.0.1 --authorized-lab --sqli-url "http://127.0.0.1/item?id=1" --xss-url "http://127.0.0.1/search?q=test"

# WordPress CMS checks
.\.venv\Scripts\python.exe .\_methodologies\Attack_01\run_attack_01.py --target http://127.0.0.1 --authorized-lab --cms wordpress
```

Steps: `fingerprint`, `content_discovery`, `web_vuln_scan`, `param_discovery`,
`cms_vuln_scan` (`--cms`), `sqli_check` (`--sqli-url`), `xss_check`
(`--xss-url`), `command_injection_check` (`--cmd-url`), `known_exploits`
(`--searchsploit`).

## Next step

Hand confirmed footholds, credentials, and exploitation paths to **Attack_02**
(`_methodologies/Attack_02/attack_02_advanced.md`) for advanced chained testing
when authorized.
