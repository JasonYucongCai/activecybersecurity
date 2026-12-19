# OWASP VWAD Resources

This folder contains the OWASP Vulnerable Web Applications Directory (VWAD)
resource registry captured from <https://vwad.owasp.org/?as=>, together with
the openly hosted vulnerable websites listed in `owasp.txt`.

## Files

| File | Purpose |
| --- | --- |
| `owasp.txt` | Source notes about openly hosted vulnerable websites. |
| `owasp_resources.json` | Structured registry: 227 VWAD apps/labs plus 5 hosted practice websites. |
| `owasp_resources.py` | Python loader, search/filter API and CLI (standard library only). |
| `owasp_resources.cpp` | C++ implementation with a self-contained JSON parser and matching CLI. |
| `README.md` | This document, including the full list of resources. |

## Usage

```powershell
# Python (single project venv or any Python 3)
.venv\Scripts\python.exe _spear\owasp\owasp_resources.py list --collection offline
.venv\Scripts\python.exe _spear\owasp\owasp_resources.py search juice
.venv\Scripts\python.exe _spear\owasp\owasp_resources.py collections
.venv\Scripts\python.exe _spear\owasp\owasp_resources.py hosted
```

```bash
# C++ (compile inside Kali or any machine with g++)
g++ -std=c++17 -O2 -Wall -Wextra -Werror owasp_resources.cpp -o owasp_resources
./owasp_resources --file owasp_resources.json --list --collection online
./owasp_resources --file owasp_resources.json --search sql
./owasp_resources --file owasp_resources.json --collections
./owasp_resources --file owasp_resources.json --hosted
```

The PySide6 UI in `_representations/ui` includes an **OWASP Resources** tab
that renders the same `owasp_resources.json` list with search and collection
filters.

# OWASP Vulnerable Web Applications Directory (VWAD) Resources

Source: [OWASP Vulnerable Web Applications Directory (VWAD)](https://vwad.owasp.org/?as=)
Data: `https://vwad.owasp.org/data/collection.json` (fetched 2026-12-19)

- Registry apps: **227**
- Hosted practice websites: **5**
- Collections: container (76), hosted (5), mobile (14), offline (157), online (46), platform (10)

## Openly hosted vulnerable websites

| Website | URL | Description |
| --- | --- | --- |
| Gin and Juice | [https://ginandjuice.shop](https://ginandjuice.shop) | Deliberately vulnerable website hosted by PortSwigger (makers of Burp Suite). PortSwigger explicitly says you can use it to practice their penetration testing tutorials. Live, internet-facing target designed to be attacked. |
| PortSwigger Web Security Academy | [https://portswigger.net/web-security](https://portswigger.net/web-security) | Browser-based labs hosted online. Each lab launches a vulnerable web application in a sandbox attacked directly through the browser, with no local installation required. |
| HackTheBox | [https://www.hackthebox.com](https://www.hackthebox.com) | HTB hosts vulnerable machines and web challenges on its own servers, accessed over VPN. The vulnerable applications are openly hosted by HTB for practice. |
| TryHackMe | [https://tryhackme.com](https://tryhackme.com) | Hosts guided rooms and labs online. Many are browser-based, and vulnerable targets run on TryHackMe infrastructure. |
| Root Me | [https://www.root-me.org](https://www.root-me.org) | Platform with hundreds of challenges, including online virtual machines that can be attacked directly. |

## Vulnerable applications and labs

| # | Name | Collections | Technologies | Stars | URL |
| ---: | --- | --- | --- | ---: | --- |
| 1 | [.NET Goat](https://github.com/jerryhoff/WebGoat.NET) | offline | .NET, C# | 260 | `https://github.com/jerryhoff/WebGoat.NET` |
| 2 | [AI-Goat](https://github.com/dhammon/ai-goat) | offline, container | Python, Vicuna LLM, LLaMA, AI | 378 | `https://github.com/dhammon/ai-goat` |
| 3 | [Allsafe (Android)](https://github.com/t0thkr1s/allsafe-android) | mobile | Android, apk | 450 | `https://github.com/t0thkr1s/allsafe-android` |
| 4 | [AndroGoat](https://github.com/satishpatnayak/AndroGoat) | mobile | Kotlin, Android | 423 | `https://github.com/satishpatnayak/AndroGoat` |
| 5 | [API Vulnerabilities Challenges](https://github.com/cerberauth/api-vulns-challenges) | online, offline, container | Golang, NodeJS, Apollo, GraphQL | 7 | `https://github.com/cerberauth/api-vulns-challenges` |
| 6 | [APISandbox](https://github.com/API-Security/APISandbox) | container, offline | Docker | 422 | `https://github.com/API-Security/APISandbox` |
| 7 | [Arcanum Labs](https://github.com/Arcanum-Sec/ai-sec-resources) | offline, online | AI, Python | 550 | `https://github.com/Arcanum-Sec/ai-sec-resources` |
| 8 | [AuthLab](https://github.com/digininja/authlab) | offline, online | Go | 99 | `https://github.com/digininja/authlab` |
| 9 | [AWS Infrastructure Pentest Lab](https://github.com/RhinoSecurityLabs/cloudgoat) | online | AWS | 3439 | `https://github.com/RhinoSecurityLabs/cloudgoat` |
| 10 | [AWS Security Workshop](https://wellarchitectedlabs.com/) | online | AWS |  | `https://wellarchitectedlabs.com/` |
| 11 | [Azure AD CTF Challenge](https://www.brokenazure.cloud/) | online | Azure |  | `https://www.brokenazure.cloud/` |
| 12 | [BakaCTF](https://bakactf.my.id) | platform | PHP, MySQL, JavaScript, HTML, ... |  | `https://bakactf.my.id` |
| 13 | [Basileak](https://github.com/OWASP/Basileak) | offline | Ollama, LLM, AI | 35 | `https://github.com/OWASP/Basileak` |
| 14 | [Bee-Box](https://sourceforge.net/projects/bwapp/files/bee-box/) | container | VMware, VirtualBox, PHP, MySQL |  | `https://sourceforge.net/projects/bwapp/files/bee-box/` |
| 15 | [BodgeIt Store](https://github.com/psiinon/bodgeit) | offline, container | Java | 288 | `https://github.com/psiinon/bodgeit` |
| 16 | [Breachloom](https://breachloom.com/) | online, platform | JavaScript (browser), Cloudflare Pages and Functions, D1 (SQLite) |  | `https://breachloom.com/` |
| 17 | [Bricks](https://sechow.com/bricks/index.html) | offline | PHP, MySQL |  | `https://sechow.com/bricks/index.html` |
| 18 | [Broken Crystals](https://github.com/BrightSec/brokencrystals#vulnerabilities-overview) | offline, online, container | React, Node.js, OpenAPI, Swagger, ... | 209 | `https://github.com/BrightSec/brokencrystals#vulnerabilities-overview` |
| 19 | [BugGPT](https://github.com/attacker-codeninja/BugGPT) | offline | Python, Flask, OpenAI API, GitHub Actions, ... | 1 | `https://github.com/attacker-codeninja/BugGPT` |
| 20 | [Burp Bounty Lab](http://burpbountylab.com/) | online |  |  | `http://burpbountylab.com/` |
| 21 | [Butterfly Security Project](https://sourceforge.net/projects/thebutterflytmp/files/ButterFly%20Project/) | offline | PHP, MySQL |  | `https://sourceforge.net/projects/thebutterflytmp/files/ButterFly%20Project/` |
| 22 | [BWA Dojo](https://github.com/Sebiu98/BWA_BrokenWebApplication) | offline, container | Next.js, Laravel, PostgreSQL, Docker |  | `https://github.com/Sebiu98/BWA_BrokenWebApplication` |
| 23 | [bWAPP](http://www.itsecgames.com/) | offline, container | PHP, MySQL |  | `http://www.itsecgames.com/` |
| 24 | [Caido labs](https://labs.caido.io/) | platform |  |  | `https://labs.caido.io/` |
| 25 | [CI/CD Goat](https://github.com/cider-security-research/cicd-goat) | container | Gitea, Jenkins, GitLab, Docker | 2336 | `https://github.com/cider-security-research/cicd-goat` |
| 26 | [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) | offline, container | Python, AWS | 3824 | `https://github.com/RhinoSecurityLabs/cloudgoat` |
| 27 | [commix-testbed](https://github.com/commixproject/commix-testbed) | offline, container | Python, PHP, Ruby, JavaScript, ... | 189 | `https://github.com/commixproject/commix-testbed` |
| 28 | [crAPI](https://owasp.org/projects/crapi) | offline, container | Go, nginx, REST, Docker | 1670 | `https://owasp.org/projects/crapi` |
| 29 | [CryptOMG](https://github.com/SpiderLabs/CryptOMG) | offline | PHP, MySQL | 195 | `https://github.com/SpiderLabs/CryptOMG` |
| 30 | [CTFLearn](https://ctflearn.com/) | online |  |  | `https://ctflearn.com/` |
| 31 | [CVE Lite Classroom](https://github.com/sonukapoor/cve-lite-classroom) | offline | JavaScript, Node.js, HTML, CSS | 4 | `https://github.com/sonukapoor/cve-lite-classroom` |
| 32 | [CVWA - Conviso Vulnerable Web Application](https://github.com/convisolabs/CVWA) | offline, container | PHP | 67 | `https://github.com/convisolabs/CVWA` |
| 33 | [Cyber Scavenger Hunt](https://cyberscavengerhunt.com) | online | JavaScript, React | 17 | `https://cyberscavengerhunt.com` |
| 34 | [Cyclone Transfers](https://github.com/thedeadrobots/bwa_cyclone_transfers) | offline | Ruby on Rails | 5 | `https://github.com/thedeadrobots/bwa_cyclone_transfers` |
| 35 | [c{api}tal](https://github.com/Checkmarx/capital) | container | Docker, PostgreSQL, OpenAPI, Python, ... | 339 | `https://github.com/Checkmarx/capital` |
| 36 | [Damn Small Vulnerable Web (DSVW)](https://github.com/stamparm/DSVW) | offline | Python | 887 | `https://github.com/stamparm/DSVW` |
| 37 | [Damn Vulnerable AI Bank (DVAIB)](https://www.dvaib.com) | online | React, LLM, Transformers, Vision Language Models, ... |  | `https://www.dvaib.com` |
| 38 | [Damn Vulnerable Application Scanner (DVAS)](https://github.com/AvalZ/DVAS) | offline | PHP | 7 | `https://github.com/AvalZ/DVAS` |
| 39 | [Damn Vulnerable Application Security Platform (DVASP)](https://github.com/rek7/DVASP) | online, offline, container, platform | Python, TypeScript, Docker | 0 | `https://github.com/rek7/DVASP` |
| 40 | [Damn Vulnerable Bank](https://github.com/rewanthtammana/Damn-Vulnerable-Bank) | mobile, container | Android | 772 | `https://github.com/rewanthtammana/Damn-Vulnerable-Bank` |
| 41 | [Damn Vulnerable C# Application (API)](https://github.com/appsecco/dvcsharp-api) | container, offline | Docker, C#, .NET | 87 | `https://github.com/appsecco/dvcsharp-api` |
| 42 | [Damn Vulnerable DeFi](https://github.com/theredguild/damn-vulnerable-defi) | offline | DeFi, Solidity | 1388 | `https://github.com/theredguild/damn-vulnerable-defi` |
| 43 | [Damn Vulnerable Drone](https://github.com/nicholasaleks/Damn-Vulnerable-Drone) | container | JavaScript, Python, ArduPilot, MAVLink, ... | 879 | `https://github.com/nicholasaleks/Damn-Vulnerable-Drone` |
| 44 | [Damn Vulnerable Electron App (DVEA)](https://github.com/Exfiltra/DVEA) | offline | Electron | 24 | `https://github.com/Exfiltra/DVEA` |
| 45 | [Damn Vulnerable File Upload - DVFU](https://github.com/LunaM00n/File-Upload-Lab) | offline | PHP | 105 | `https://github.com/LunaM00n/File-Upload-Lab` |
| 46 | [Damn Vulnerable Functions as a Service (DVFaaS)](https://github.com/we45/DVFaaS-Damn-Vulnerable-Functions-as-a-Service) | offline | Python, AWS, Chalice, Terraform | 140 | `https://github.com/we45/DVFaaS-Damn-Vulnerable-Functions-as-a-Service` |
| 47 | [Damn Vulnerable GraphQL Application (DVGA)](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application) | container, offline | Python, Flask, HTML, JavaScript, ... | 1721 | `https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application` |
| 48 | [Damn Vulnerable Infrastructure (DVI)](https://github.com/LBartolini/DVI) | offline | PHP, Java, MySQL, SCADA, ... | 11 | `https://github.com/LBartolini/DVI` |
| 49 | [Damn Vulnerable iOS App (DVIA-v2)](https://github.com/prateek147/DVIA-v2) | mobile | iOS, Swift, Xcode | 1138 | `https://github.com/prateek147/DVIA-v2` |
| 50 | [Damn Vulnerable Java Application (DVJA)](https://github.com/appsecco/dvja) | container, offline | Java, Maven, MySQL, Docker | 151 | `https://github.com/appsecco/dvja` |
| 51 | [Damn Vulnerable LLM Agent](https://github.com/ReversecLabs/damn-vulnerable-llm-agent) | offline, container | Python, Docker, LLM, Ollama, ... | 563 | `https://github.com/ReversecLabs/damn-vulnerable-llm-agent` |
| 52 | [Damn Vulnerable MCP Server (DVMCP)](https://github.com/harishsg993010/damn-vulnerable-MCP-server) | offline, container | Python, Docker, MCP, LLM, ... | 1392 | `https://github.com/harishsg993010/damn-vulnerable-MCP-server` |
| 53 | [Damn Vulnerable Micro Services](https://github.com/ne0z/DamnVulnerableMicroServices) | offline |  | 50 | `https://github.com/ne0z/DamnVulnerableMicroServices` |
| 54 | [Damn Vulnerable Mobile App (DVMA)](https://github.com/cpeoples/dvma) | mobile | Flutter, Dart, Android, iOS |  | `https://github.com/cpeoples/dvma` |
| 55 | [Damn Vulnerable NGINX Proxy (DVNP)](https://github.com/makarov05bm/dvnp) | offline, container | nginx, Python, Flask, Docker, ... | 20 | `https://github.com/makarov05bm/dvnp` |
| 56 | [Damn Vulnerable Node Application - DVNA](https://github.com/isp1r0/DVNA) | offline, container | Node.js | 20 | `https://github.com/isp1r0/DVNA` |
| 57 | [Damn Vulnerable NodeJS Application - DVNA](https://github.com/appsecco/dvna) | offline | Node.js, Express, MySQL, SQLite | 783 | `https://github.com/appsecco/dvna` |
| 58 | [Damn Vulnerable OAuth 2.0 Applications](https://github.com/koenbuyens/Vulnerable-OAuth-2.0-Applications) | offline | MEAN, Docker, OAuth 2.0 | 332 | `https://github.com/koenbuyens/Vulnerable-OAuth-2.0-Applications` |
| 59 | [Damn Vulnerable Python Web Application - DVPWA](https://github.com/anxolerd/dvpwa) | offline | Python, PostgreSQL, Redis, Docker | 196 | `https://github.com/anxolerd/dvpwa` |
| 60 | [Damn Vulnerable Restaurant](https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game) | offline | Python, FastAPI, Docker, OpenAPI, ... | 949 | `https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game` |
| 61 | [Damn Vulnerable RESTaurant (DV-REST)](https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game) | online, container | Python, FastAPI, PostgreSQL, Docker, ... | 949 | `https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game` |
| 62 | [Damn Vulnerable Serverless App (DVSA)](https://github.com/OWASP/DVSA) | offline | Node.js, AWS, Azure | 548 | `https://github.com/OWASP/DVSA` |
| 63 | [Damn Vulnerable Stateful WebApp](https://github.com/silentsignal/damn-vulnerable-stateful-web-app) | offline | PHP | 14 | `https://github.com/silentsignal/damn-vulnerable-stateful-web-app` |
| 64 | [Damn Vulnerable Web Application - DVWA](https://github.com/digininja/DVWA) | offline, container | PHP, MariaDB | 14164 | `https://github.com/digininja/DVWA` |
| 65 | [Damn Vulnerable Web Services](https://github.com/snoopysecurity/dvws-node) | offline | Web Services, Node.js, MongoDB, MySQL | 457 | `https://github.com/snoopysecurity/dvws-node` |
| 66 | [Damn Vulnerable Web Sockets](https://github.com/interference-security/DVWS) | offline | WebSockets, PHP, Apache, MySQL | 356 | `https://github.com/interference-security/DVWS` |
| 67 | [DeFi Hack Labs](https://github.com/SunWeb3Sec/DeFiHackLabs) | offline | DeFi, Solidity, Ethereum, Foundry | 6860 | `https://github.com/SunWeb3Sec/DeFiHackLabs` |
| 68 | [DIVA Android](https://github.com/payatu/diva-android) | mobile | Android, Java | 1186 | `https://github.com/payatu/diva-android` |
| 69 | [DIWA - Deliberately Insecure Web Application](https://github.com/snsttr/diwa) | offline, container | PHP, Docker | 74 | `https://github.com/snsttr/diwa` |
| 70 | [DjanGoat](https://github.com/Contrast-Security-OSS/DjanGoat) | offline | Python, Django, MySQL | 77 | `https://github.com/Contrast-Security-OSS/DjanGoat` |
| 71 | [DjangoGoat](https://github.com/red-and-black/DjangoGoat) | offline | Python, Django | 48 | `https://github.com/red-and-black/DjangoGoat` |
| 72 | [Duck Store](https://duck-store.escape.tech/) | online | React, FastAPI |  | `https://duck-store.escape.tech/` |
| 73 | [dvws-node](https://github.com/snoopysecurity/dvws-node) | offline, container | Web Services, Node.js, MongoDB, MySQL, ... | 527 | `https://github.com/snoopysecurity/dvws-node` |
| 74 | [EasyBuggy](https://github.com/k-tamura/easybuggy) | offline | Java | 260 | `https://github.com/k-tamura/easybuggy` |
| 75 | [EKS Goat](https://github.com/OWASP/www-project-eks-goat) | container, offline | Kubernetes, AWS, EKS | 54 | `https://github.com/OWASP/www-project-eks-goat` |
| 76 | [EntraGoat](https://github.com/Semperis/EntraGoat) | online | Azure, Entra ID | 1038 | `https://github.com/Semperis/EntraGoat` |
| 77 | [EVMCP](https://github.com/psiinon/evmcp) | offline, container | Python, Docker, MCP, LLM, ... | 1 | `https://github.com/psiinon/evmcp` |
| 78 | [Exploit.co.il Vuln Web App](https://sourceforge.net/projects/exploitcoilvuln/files/) | container | VMware, PHP, MySQL |  | `https://sourceforge.net/projects/exploitcoilvuln/files/` |
| 79 | [Extreme Vulnerable Node Application](https://github.com/vegabird/xvna) | offline | Node.js, Express, MongoDB | 95 | `https://github.com/vegabird/xvna` |
| 80 | [FaultShop](https://github.com/CesarBeltran/faultshop) | offline, container | Python, Flask, SQLite, Docker | 5 | `https://github.com/CesarBeltran/faultshop` |
| 81 | [FFUF.me](http://ffuf.me/) | online, offline, container | PHP, Docker | 81 | `http://ffuf.me/` |
| 82 | [Game of Active Directory](https://github.com/Orange-Cyberdefense/GOAD) | container | Windows, Active Directory | 8734 | `https://github.com/Orange-Cyberdefense/GOAD` |
| 83 | [GameOver](https://sourceforge.net/projects/null-gameover/) | container | VMware, PHP, MySQL, Linux |  | `https://sourceforge.net/projects/null-gameover/` |
| 84 | [Gandalf](https://play.lakera.ai/agent-breaker) | online | AI, LLM, Prompt Injection |  | `https://play.lakera.ai/agent-breaker` |
| 85 | [Generic University](https://github.com/InsiderPhD/Generic-University) | container, offline | PHP, Docker, API, GraphQL, ... | 424 | `https://github.com/InsiderPhD/Generic-University` |
| 86 | [Gin & Juice Shop](https://ginandjuice.shop/) | online | JavaScript, AngularJS, React, CSRF |  | `https://ginandjuice.shop/` |
| 87 | [GitHub - Secure Code Game](https://securitylab.github.com/secure-code-game/) | online | Python, C, GitHub Actions |  | `https://securitylab.github.com/secure-code-game/` |
| 88 | [Goatlin](https://github.com/Checkmarx/Goatlin/) | mobile | Kotlin, Android, API, REST | 38 | `https://github.com/Checkmarx/Goatlin/` |
| 89 | [Goof](https://github.com/snyk-labs/nodejs-goof) | offline, container | Node.js | 550 | `https://github.com/snyk-labs/nodejs-goof` |
| 90 | [Google Security Testbeds](https://github.com/google/security-testbeds) | platform, container | Docker | 66 | `https://github.com/google/security-testbeds` |
| 91 | [gRPC Goat](https://github.com/rootxjs/grpc-goat) | container, offline | Go, gRPC, Docker | 55 | `https://github.com/rootxjs/grpc-goat` |
| 92 | [Gruyere](http://google-gruyere.appspot.com/) | offline, online | Python |  | `http://google-gruyere.appspot.com/` |
| 93 | [Hacking Lab](https://hacking-lab.com/events/) | online |  |  | `https://hacking-lab.com/events/` |
| 94 | [HackingHub Labs](https://app.hackinghub.io) | platform |  |  | `https://app.hackinghub.io` |
| 95 | [HackTheBox](https://www.hackthebox.com) | online, platform | Various |  | `https://www.hackthebox.com` |
| 96 | [HackThisSite](https://www.hackthissite.org) | online | PHP, Perl, JavaScript, API, ... |  | `https://www.hackthissite.org` |
| 97 | [Hackxor](https://hackxor.net/) | offline, online, container | VMware |  | `https://hackxor.net/` |
| 98 | [HackXpert](https://labs.hackxpert.com/) | online | PHP |  | `https://labs.hackxpert.com/` |
| 99 | [HackYourselfFirst](https://hack-yourself-first.com/) | online | ASP.NET, .NET |  | `https://hack-yourself-first.com/` |
| 100 | [Hammer](https://github.com/iknowjason/hammer) | offline | Ruby on Rails, MySQL, Node.js, Yarn | 21 | `https://github.com/iknowjason/hammer` |
| 101 | [InjectArena (攻心)](https://github.com/Croesus-K/InjectArena) | offline, container | Node.js, Fastify, SQLite, Docker, ... | 2 | `https://github.com/Croesus-K/InjectArena` |
| 102 | [insecure-deserialisation-net-poc](https://github.com/omerlh/insecure-deserialisation-net-poc) | offline | .NET, JSON, ysoserial.net | 21 | `https://github.com/omerlh/insecure-deserialisation-net-poc` |
| 103 | [InsecureBankv2](https://github.com/dineshshetty/Android-InsecureBankv2) | mobile | Android, Java | 1493 | `https://github.com/dineshshetty/Android-InsecureBankv2` |
| 104 | [Jackpot](https://hego.red/jackpot) | online | AI, LLM, Prompt Injection |  | `https://hego.red/jackpot` |
| 105 | [jwtdemo](https://github.com/Sjord/jwtdemo/) | offline | PHP | 117 | `https://github.com/Sjord/jwtdemo/` |
| 106 | [Kubernetes Infrastructure Pentest Lab](https://github.com/raesene/kube_security_lab) | container | Kubernetes, Docker, Ansible | 290 | `https://github.com/raesene/kube_security_lab` |
| 107 | [Kubernetes Security Workshop](https://github.com/madhuakula/kubernetes-goat) | online | Kubernetes | 5974 | `https://github.com/madhuakula/kubernetes-goat` |
| 108 | [LAMPSecurity](https://sourceforge.net/projects/lampsecurity/) | container, offline | VMware, PHP, MySQL, Linux, ... |  | `https://sourceforge.net/projects/lampsecurity/` |
| 109 | [LLMForge](https://github.com/SasanLabs/LLMForge) | container | Python, Ollama, LLM, Docker |  | `https://github.com/SasanLabs/LLMForge` |
| 110 | [Log4Shell sample vulnerable application](https://github.com/christophetd/log4shell-vulnerable-app) | container | Spring Boot, Log4j, Java | 1144 | `https://github.com/christophetd/log4shell-vulnerable-app` |
| 111 | [Marathon](https://github.com/cschneider4711/Marathon) | offline | Java, Docker | 66 | `https://github.com/cschneider4711/Marathon` |
| 112 | [Metasploitable 2](https://docs.rapid7.com/metasploit/metasploitable-2-exploitability-guide/) | container | VMware, VirtualBox, Ubuntu |  | `https://docs.rapid7.com/metasploit/metasploitable-2-exploitability-guide/` |
| 113 | [Metasploitable 3](https://github.com/rapid7/metasploitable3/wiki/Vulnerabilities) | container | VMware, Vagrant, Packer | 5813 | `https://github.com/rapid7/metasploitable3/wiki/Vulnerabilities` |
| 114 | [Mobile Hacking Labs](https://www.mobilehackinglab.com/hacking-labs) | mobile, platform | Android, iOS |  | `https://www.mobilehackinglab.com/hacking-labs` |
| 115 | [MSTG CrackMes](https://github.com/OWASP/mastg/tree/master/Crackmes) | mobile | Android, iOS | 13410 | `https://github.com/OWASP/mastg/tree/master/Crackmes` |
| 116 | [MSTG Hacking Playground](https://github.com/OWASP/MASTG-Hacking-Playground) | mobile | Android, iOS, Java, Kotlin, ... | 711 | `https://github.com/OWASP/MASTG-Hacking-Playground` |
| 117 | [Mutillidae](https://www.irongeek.com/i.php?page=mutillidae/mutillidae-deliberately-vulnerable-php-owasp-top-10) | offline | PHP | 1537 | `https://www.irongeek.com/i.php?page=mutillidae/mutillidae-deliberately-vulnerable-php-owasp-top-10` |
| 118 | [Netsparker Test App .NET](http://aspnet.testsparker.com/) | online | ASP.NET, .NET |  | `http://aspnet.testsparker.com/` |
| 119 | [Netsparker Test App PHP](http://php.testsparker.com/) | online | PHP |  | `http://php.testsparker.com/` |
| 120 | [node-api-goat](https://github.com/layro01/node-api-goat) | offline | Node.js, Express | 29 | `https://github.com/layro01/node-api-goat` |
| 121 | [NodeGoat](https://wiki.owasp.org/index.php/OWASP_Node_js_Goat_Project) | offline | Node.js, MongoDB | 2096 | `https://wiki.owasp.org/index.php/OWASP_Node_js_Goat_Project` |
| 122 | [NodeVulnerable](https://github.com/cr0hn/vulnerable-node) | offline | Node.js, PostgreSQL | 496 | `https://github.com/cr0hn/vulnerable-node` |
| 123 | [NoSQL Injection Lab](https://digi.ninja/projects/nosqli_lab.php) | offline | PHP, MongoDB | 139 | `https://digi.ninja/projects/nosqli_lab.php` |
| 124 | [NoSQL Injection Vulnerable App (NIVA)](https://github.com/appsec-science/nosql-injection-vulnapp) | offline, container | Java, MongoDB, Spring | 19 | `https://github.com/appsec-science/nosql-injection-vulnapp` |
| 125 | [OopsSec Store](https://github.com/kOaDT/oss-oopssec-store) | offline | JavaScript, TypeScript, Node.js, React, ... | 66 | `https://github.com/kOaDT/oss-oopssec-store` |
| 126 | [OpenVault Bank](https://openvaultbank.com/) | online | OpenAPI |  | `https://openvaultbank.com/` |
| 127 | [OSTE-Vulnerable-Web-Application](https://github.com/OSTEsayed/OSTE-Vulnerable-Web-Application) | offline | PHP | 19 | `https://github.com/OSTEsayed/OSTE-Vulnerable-Web-Application` |
| 128 | [OversecuredVulnerableiOSApp](https://github.com/oversecured/OversecuredVulnerableiOSApp) | mobile | iOS, Swift, Xcode | 239 | `https://github.com/oversecured/OversecuredVulnerableiOSApp` |
| 129 | [OWASP Damn Vulnerable Web Sockets (DVWS)](https://owasp.org/projects/damn-vulnerable-web-sockets) | offline | PHP, HTML, JavaScript, WebSockets, ... | 369 | `https://owasp.org/projects/damn-vulnerable-web-sockets` |
| 130 | [OWASP Juice Shop](https://owasp.org/projects/juice-shop) | offline, online, container | TypeScript, JavaScript, Angular, Node.js, ... | 14748 | `https://owasp.org/projects/juice-shop` |
| 131 | [OWASP SKF Labs](https://secureby.design/) | online, offline | Python, HTML, JavaScript, GraphQL, ... | 467 | `https://secureby.design/` |
| 132 | [OWASP VulnerableApp](https://github.com/SasanLabs/VulnerableApp) | offline | Java, JavaScript, React, Spring Boot | 486 | `https://github.com/SasanLabs/VulnerableApp` |
| 133 | [OWASP VulnerableApp-facade](https://github.com/SasanLabs/VulnerableApp-facade) | offline | TypeScript, JavaScript, Docker, React, ... | 59 | `https://github.com/SasanLabs/VulnerableApp-facade` |
| 134 | [PAYGoat](https://github.com/stuxctf/PAYGoat) | offline, container | Node.js, Docker | 202 | `https://github.com/stuxctf/PAYGoat` |
| 135 | [Pentest-Ground](https://pentest-ground.com/) | online | PHP, Docker |  | `https://pentest-ground.com/` |
| 136 | [PentesterLab - The Exercises](https://pentesterlab.com/exercises) | container | ISO, PDF |  | `https://pentesterlab.com/exercises` |
| 137 | [Peruggia](https://sourceforge.net/projects/peruggia/) | offline | PHP, MySQL |  | `https://sourceforge.net/projects/peruggia/` |
| 138 | [Pixi](https://github.com/DevSlop/Pixi) | offline, container | Node.js, OpenAPI, Swagger, Docker | 143 | `https://github.com/DevSlop/Pixi` |
| 139 | [play-webgoat](https://github.com/playframework/play-webgoat) | offline | Java, Scala, Play Framework | 18 | `https://github.com/playframework/play-webgoat` |
| 140 | [Puzzlemall](https://code.google.com/archive/p/puzzlemall) | offline | Java, JSP, Tomcat, Apache Derby, ... |  | `https://code.google.com/archive/p/puzzlemall` |
| 141 | [PwnedNext - The OWASP Cornucopia LLM Companion Guide](https://github.com/owaspcornucopia/llm-companion-game-master-guide) | offline, mobile, container, platform | Java, .NET, TypeScript, Python, ... | 3 | `https://github.com/owaspcornucopia/llm-companion-game-master-guide` |
| 142 | [PwnzzAI](https://github.com/OWASP/PwnzzAI) | offline, container | Python, Flask, AI, LLM | 85 | `https://github.com/OWASP/PwnzzAI` |
| 143 | [PyGoat](https://github.com/adeyosemanputra/pygoat) | offline, online, container | Python | 357 | `https://github.com/adeyosemanputra/pygoat` |
| 144 | [Race The Web](https://github.com/TheHackerDev/race-the-web) | offline | Go, REST | 640 | `https://github.com/TheHackerDev/race-the-web` |
| 145 | [Rails Goat](https://github.com/OWASP/railsgoat) | offline | Ruby on Rails | 928 | `https://github.com/OWASP/railsgoat` |
| 146 | [Ratchet Station](https://ratchetstation.dev) | online, container | TypeScript, Node.js, Hono, SQLite, ... | 0 | `https://ratchetstation.dev` |
| 147 | [REST API Goat](https://github.com/optiv/rest-api-goat) | offline |  | 92 | `https://github.com/optiv/rest-api-goat` |
| 148 | [Root Me](https://www.root-me.org) | online |  |  | `https://www.root-me.org` |
| 149 | [Samurai WTF](https://www.samurai-wtf.org/) | container | Vagrant, Linux | 577 | `https://www.samurai-wtf.org/` |
| 150 | [Sauron](https://sg6-labs.blogspot.com/2007/12/secgame-1-sauron.html) | container | QEMU |  | `https://sg6-labs.blogspot.com/2007/12/secgame-1-sauron.html` |
| 151 | [ScopeLace Practice Labs](https://github.com/scopelace/scopelace/tree/main/labs) | offline | NodeJS |  | `https://github.com/scopelace/scopelace/tree/main/labs` |
| 152 | [Scriptease](https://github.com/alexcolb/scriptease) | offline | JavaScript, React, Webpack, Vite | 1 | `https://github.com/alexcolb/scriptease` |
| 153 | [SecDevLabs](https://github.com/globocom/secDevLabs) | offline | Go, Node.js, Python, PHP, ... | 982 | `https://github.com/globocom/secDevLabs` |
| 154 | [Secure Code Game](https://github.com/skills/secure-code-game) | offline | JavaScript | 2872 | `https://github.com/skills/secure-code-game` |
| 155 | [Security Labs & POCs](https://github.com/DataDog/security-labs-pocs) | container | Docker, Kubernetes, PyPI, OpenSSL, ... | 454 | `https://github.com/DataDog/security-labs-pocs` |
| 156 | [Security Shepherd](https://owasp.org/projects/security-shepherd) | offline | Java | 1472 | `https://owasp.org/projects/security-shepherd` |
| 157 | [ShopeVerse](https://github.com/albatroz001/ShopeVerse) | offline, container | Docker, Python, Nginx, PostgreSQL |  | `https://github.com/albatroz001/ShopeVerse` |
| 158 | [SighberBank](https://first-fibs-fortress.base44.app) | online | z/OS, JCL, REXX, COBOL, ... |  | `https://first-fibs-fortress.base44.app` |
| 159 | [Solyd - Introdução ao Hacking e Pentest](https://solyd.com.br/p/introducao-ao-hacking-e-pentest-3/) | online | PHP, Linux |  | `https://solyd.com.br/p/introducao-ao-hacking-e-pentest-3/` |
| 160 | [SQL injection test environment](https://github.com/sqlmapproject/testenv) | offline | PHP | 357 | `https://github.com/sqlmapproject/testenv` |
| 161 | [SQLI-labs](https://github.com/Audi-1/sqli-labs) | offline | PHP | 5883 | `https://github.com/Audi-1/sqli-labs` |
| 162 | [SSRF Vuln Lab](https://github.com/incredibleindishell/SSRF_Vulnerable_Lab) | offline | PHP | 801 | `https://github.com/incredibleindishell/SSRF_Vulnerable_Lab` |
| 163 | [Template Injection Playground](https://github.com/Hackmanit/template-injection-playground) | container | Docker, Various Template Engines | 68 | `https://github.com/Hackmanit/template-injection-playground` |
| 164 | [Testfire - AltoroJ](https://demo.testfire.net/) | online, offline | J2EE, Java, Apache Derby, OpenAPI, ... | 311 | `https://demo.testfire.net/` |
| 165 | [TicketMagpie](https://github.com/dhatanian/ticketmagpie) | offline | Java, Spring Boot, Maven | 20 | `https://github.com/dhatanian/ticketmagpie` |
| 166 | [Tiredful API](https://github.com/payatu/Tiredful-API) | offline | Python, Django, Django REST Framework, SQLite | 584 | `https://github.com/payatu/Tiredful-API` |
| 167 | [TryHackMe](https://tryhackme.com) | online, platform | Various |  | `https://tryhackme.com` |
| 168 | [UnSAFE Bank](https://github.com/lucideus-repo/UnSAFE_Bank) | offline | Docker | 176 | `https://github.com/lucideus-repo/UnSAFE_Bank` |
| 169 | [VAmPI](https://github.com/erev0s/VAmPI) | container | Python, Flask, Docker, OpenAPI, ... | 1365 | `https://github.com/erev0s/VAmPI` |
| 170 | [vAPI](https://github.com/roottusk/vapi) | offline | PHP, MySQL, Laravel | 1354 | `https://github.com/roottusk/vapi` |
| 171 | [Varnish HTTP/2 Request Smuggling](https://github.com/detectify/Varnish-H2-Request-Smuggling) | offline | Varnish, HTTP/2 | 55 | `https://github.com/detectify/Varnish-H2-Request-Smuggling` |
| 172 | [Virtual Hacking Lab](https://sourceforge.net/projects/virtualhacking/) | container | ZIP |  | `https://sourceforge.net/projects/virtualhacking/` |
| 173 | [vuln-node.js-express.js-app](https://github.com/SirAppSec/vuln-node.js-express.js-app) | container, offline | Node.js, Express, OpenAPI, Swagger, ... | 45 | `https://github.com/SirAppSec/vuln-node.js-express.js-app` |
| 174 | [vulnapi](https://github.com/tkisason/vulnapi) | offline |  | 55 | `https://github.com/tkisason/vulnapi` |
| 175 | [Vulnbank](https://github.com/Commando-X/vuln-bank) | online, container, mobile | Python, JavaScript, PostgreSQL, Docker, ... | 1018 | `https://github.com/Commando-X/vuln-bank` |
| 176 | [Vulnerable Java Web Application](https://github.com/CSPF-Founder/JavaVulnerableLab/) | offline | Java, Tomcat, MySQL | 279 | `https://github.com/CSPF-Founder/JavaVulnerableLab/` |
| 177 | [Vulnerable LLM Lab](https://github.com/cyberchecklists/vulnerable-llm-lab) | offline | Python, Flask, Ollama, AI |  | `https://github.com/cyberchecklists/vulnerable-llm-lab` |
| 178 | [Vulnerable MCP Servers Lab](https://github.com/appsecco/vulnerable-mcp-servers-lab) | offline | JavaScript, Python, MCP, LLM, ... | 289 | `https://github.com/appsecco/vulnerable-mcp-servers-lab` |
| 179 | [Vulnerable Node Express](https://github.com/kaakaww/vuln_node_express) | offline | Node.js, Express | 21 | `https://github.com/kaakaww/vuln_node_express` |
| 180 | [Vulnerable OTP App](https://github.com/mddanish/Vulnerable-OTP-Application) | offline | PHP, Google OTP, MySQL, MariaDB | 88 | `https://github.com/mddanish/Vulnerable-OTP-Application` |
| 181 | [Vulnerable SAML App](https://github.com/yogisec/VulnerableSAMLApp) | offline | Python, PHP, Docker, SAML | 57 | `https://github.com/yogisec/VulnerableSAMLApp` |
| 182 | [vulnerable-api](https://github.com/mattvaldes/vulnerable-api) | offline | Python, Bottle | 70 | `https://github.com/mattvaldes/vulnerable-api` |
| 183 | [vulnerable-graphql-api](https://github.com/ivision-research/vulnerable-graphql-api) | offline | GraphQL | 63 | `https://github.com/ivision-research/vulnerable-graphql-api` |
| 184 | [vulnerable-javascript](https://github.com/EyalSec/vulnerable-javascript) | online, offline | JavaScript | 2 | `https://github.com/EyalSec/vulnerable-javascript` |
| 185 | [vulnerable-python](https://github.com/EyalSec/vulnerable-python) | offline | Python, Flask, SQLite | 0 | `https://github.com/EyalSec/vulnerable-python` |
| 186 | [VulnerableApp4APISecurity](https://github.com/Erdemstar/VulnerableApp4APISecurity) | offline | .NET, C# | 59 | `https://github.com/Erdemstar/VulnerableApp4APISecurity` |
| 187 | [VulnerableLightApp](https://github.com/Aif4thah/VulnerableLightApp) | offline | .NET, C#, ASP.NET Core | 61 | `https://github.com/Aif4thah/VulnerableLightApp` |
| 188 | [VulnerableXsltConsoleApplication](https://github.com/ctxis/VulnerableXsltConsoleApplication) | offline | .NET, XSLT | 10 | `https://github.com/ctxis/VulnerableXsltConsoleApplication` |
| 189 | [VulnLab](https://github.com/Yavuzlar/VulnLab) | offline | PHP, Docker | 526 | `https://github.com/Yavuzlar/VulnLab` |
| 190 | [WackoPicko](https://github.com/adamdoupe/WackoPicko) | offline, container | PHP | 354 | `https://github.com/adamdoupe/WackoPicko` |
| 191 | [WattzGOAT](https://github.com/wattzgoat/wattzgoat-web) | offline, container | Python, Flask, SQLite, Docker | 3 | `https://github.com/wattzgoat/wattzgoat-web` |
| 192 | [WAVSEP - Web Application Vulnerability Scanner Evaluation Project](https://github.com/zaproxy/wavsep) | offline | Java | 17 | `https://github.com/zaproxy/wavsep` |
| 193 | [Wayfarer](https://github.com/samuraiwtf/wayfarer) | container | Docker, OAuth, React | 1 | `https://github.com/samuraiwtf/wayfarer` |
| 194 | [Web Security Dojo](https://www.mavensecurity.com/resources/web-security-dojo) | container | VMware, VirtualBox, Ubuntu |  | `https://www.mavensecurity.com/resources/web-security-dojo` |
| 195 | [web-security-fixtures](https://github.com/Excession-Labs/web-security-fixtures) | offline | Python |  | `https://github.com/Excession-Labs/web-security-fixtures` |
| 196 | [WebGoat](https://webgoat.github.io/WebGoat/) | offline | Java | 9528 | `https://webgoat.github.io/WebGoat/` |
| 197 | [WebGoatPHP](https://owasp.org/projects/webgoat) | offline | PHP, MySQL, SQLite | 168 | `https://owasp.org/projects/webgoat` |
| 198 | [websheep](https://github.com/marmicode/websheep) | offline | Angular, JavaScript, Node.js | 60 | `https://github.com/marmicode/websheep` |
| 199 | [WebSocket GOAT](https://github.com/makarov05bm/WSGoat) | offline, container | WebSocket, Docker, Node.js, PostgreSQL | 9 | `https://github.com/makarov05bm/WSGoat` |
| 200 | [Websploit](https://github.com/The-Art-of-Hacking/websploit) | offline | Python | 626 | `https://github.com/The-Art-of-Hacking/websploit` |
| 201 | [Weird Proxies - Labs](https://github.com/GrrrDog/weird_proxies/tree/master/labs) | offline, container | Python, Docker, PHP | 1890 | `https://github.com/GrrrDog/weird_proxies/tree/master/labs` |
| 202 | [WIVET- Web Input Vector Extractor Teaser](https://code.google.com/archive/p/wivet) | offline | PHP, Java |  | `https://code.google.com/archive/p/wivet` |
| 203 | [WrongSecrets](https://github.com/OWASP/wrongsecrets) | offline, online, container | JavaScript, Java, HashiCorp Vault, Kubernetes, ... | 1484 | `https://github.com/OWASP/wrongsecrets` |
| 204 | [XSSMaze](https://github.com/hahwul/xssmaze) | offline, container | Crystal, Docker | 42 | `https://github.com/hahwul/xssmaze` |
| 205 | [XXE](https://sourceforge.net/projects/xxe/) | container | VMware, Ubuntu |  | `https://sourceforge.net/projects/xxe/` |
| 206 | [XXE Lab](https://github.com/jbarone/xxelab) | container, offline | PHP, Docker, Vagrant | 231 | `https://github.com/jbarone/xxelab` |
| 207 | [ypreyAPINodeJS](https://yrprey.com) | offline | Node.js, PHP, MariaDB, Bootstrap, ... | 0 | `https://yrprey.com` |
| 208 | [ypreyAPIPython](https://yrprey.com) | offline | Python, PHP, MariaDB, Bootstrap, ... | 2 | `https://yrprey.com` |
| 209 | [ypreyPollsPHP](https://yrprey.com) | offline | PHP, MySQL, Materialize, Bootstrap | 1 | `https://yrprey.com` |
| 210 | [Yrprey](https://yrprey.com) | offline | PHP, TypeScript, Next.js | 2 | `https://yrprey.com` |
| 211 | [yrpreyASPC](https://yrprey.com) | offline | ASP, MySQL, C | 0 | `https://yrprey.com` |
| 212 | [yrpreyASPCPlus](https://yrprey.com) | offline | ASP, MySQL, C++ | 0 | `https://yrprey.com` |
| 213 | [YrpreyBlog](https://yrprey.com) | offline | PHP, CSS, Bootstrap, MySQL | 0 | `https://yrprey.com` |
| 214 | [YrpreyC](https://yrprey.com) | offline | C | 0 | `https://yrprey.com` |
| 215 | [YrpreyC++](https://yrprey.com) | offline | C++ | 0 | `https://yrprey.com` |
| 216 | [yrpreyFinance](https://yrprey.com) | offline | PHP, MySQL, Bootstrap | 0 | `https://yrprey.com` |
| 217 | [yrpreyLibrary](https://yrprey.com) | offline | PHP, MySQL, Bootstrap | 0 | `https://yrprey.com` |
| 218 | [YrpreyPathTraversal](https://yrprey.com) | offline | PHP, MySQL, Semantic UI, Bootstrap | 0 | `https://yrprey.com` |
| 219 | [YrpreyPHP](https://yrprey.com) | offline | PHP, CSS, Bootstrap, MySQL | 4 | `https://yrprey.com` |
| 220 | [yrpreyPollsNodeJS](https://yrprey.com) | offline | Node.js, PHP, MySQL, Materialize, ... | 0 | `https://yrprey.com` |
| 221 | [yrpreyPollsPerl](https://yrprey.com) | offline | Perl, PHP, MySQL, Materialize, ... | 0 | `https://yrprey.com` |
| 222 | [yrpreyPollsPython](https://yrprey.com) | offline | Python, PHP, MySQL, Materialize, ... | 1 | `https://yrprey.com` |
| 223 | [yrpreyTasks](https://yrprey.com) | offline | PHP, MySQL, Bootstrap | 0 | `https://yrprey.com` |
| 224 | [yrpreyTasksNodeJS](https://yrprey.com) | offline | Node.js, PHP, MySQL, Bootstrap | 0 | `https://yrprey.com` |
| 225 | [yrpreyTasksPython](https://yrprey.com) | offline | Python, PHP, MySQL, Bootstrap | 2 | `https://yrprey.com` |
| 226 | [Zero Bank](http://zero.webappsecurity.com/) | online |  |  | `http://zero.webappsecurity.com/` |
| 227 | [Zero Health](https://github.com/aligorithm/Zero-Health) | offline, container | React, Node.js, JavaScript, PostgreSQL, ... | 50 | `https://github.com/aligorithm/Zero-Health` |

