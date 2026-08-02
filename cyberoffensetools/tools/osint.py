"""
OSINT Enrichment Tool — Passive Intelligence on the Attacker
============================================================
Maps an attacker IP/domain using ONLY passive, legal sources:
  - DNS (dnspython, ISC)        → A / PTR / TXT records
  - RDAP/whois (ipwhois, BSD)   → org, country, CIDR, abuse contact
  - Shodan (MIT)                → open ports / services (if key set)
  - GreyNoise (MIT)             → is it internet noise or targeted?

No active scanning is performed against the attacker's systems.
"""

from __future__ import annotations

import re
import socket
from typing import Dict, Optional

from ..config import api_key

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def _normalize_host(target: str) -> str:
    """Strip scheme / path / query / fragment / port from a URL → bare host.

    'https://wenxin.baidu.com/search/123?enter_type=x' → 'wenxin.baidu.com'
    Keeps IPv4/IPv6 literals untouched.
    """
    t = target.strip()
    t = _SCHEME_RE.sub("", t)
    t = t.split("/")[0].split("?")[0].split("#")[0]
    if ":" in t:
        try:
            import ipaddress
            ipaddress.ip_address(t)   # IP literal (v4 or v6) — keep as-is
            return t
        except ValueError:
            t = t.rsplit(":", 1)[0]   # host:port → host
    return t


def resolve_target(target: str) -> dict:
    """Resolve a domain/URL to its IP(s); passthrough for raw IPs."""
    raw = target.strip()
    host = _normalize_host(raw)
    try:
        socket.inet_aton(host)
        return {"ok": True, "ip": host, "kind": "ip"}
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(host)
        return {"ok": True, "ip": ip, "kind": "domain", "domain": host,
                "target": raw}
    except OSError as e:
        return {"ok": False, "target": host, "error": str(e)}


def _dns_info(target: str) -> Dict:
    info: Dict = {}
    try:
        import dns.resolver
        import dns.reversename
        try:
            ip = socket.gethostbyname(target)
        except OSError:
            ip = target if target.replace(".", "").isdigit() else None
        if ip:
            try:
                ptr = dns.resolver.resolve(dns.reversename.from_address(ip), "PTR")
                info["ptr"] = str(ptr[0]).rstrip(".")
            except Exception:
                pass
        try:
            answers = dns.resolver.resolve(target, "A")
            info["a_records"] = sorted({str(r) for r in answers})[:8]
        except Exception:
            pass
        try:
            answers = dns.resolver.resolve(target, "TXT")
            info["txt"] = [str(r) for r in answers][:5]
        except Exception:
            pass
    except ImportError:
        info["_note"] = "dnspython not installed"
    return info


def _rdap_info(ip: str) -> Dict:
    try:
        from ipwhois import IPWhois
        obj = IPWhois(ip, timeout=8)
        rdap = obj.lookup_rdap(depth=1)
        net = rdap.get("network") or {}
        return {
            "org": net.get("name") or "",
            "country": net.get("country") or "",
            "cidr": net.get("cidr") or "",
            "range": net.get("range") or "",
            "asn": rdap.get("asn") or "",
            "asn_desc": rdap.get("asn_description") or "",
        }
    except Exception as e:
        return {"_error": str(e)}


def _shodan_info(ip: str) -> Dict:
    key = api_key("SHODAN_API_KEY")
    if not key:
        return {"_skipped": "no SHODAN_API_KEY"}
    try:
        from shodan import Shodan
        api = Shodan(key)
        h = api.host(ip)
        ports = [p for p in (h.get("ports") or [])][:20]
        services = []
        for d in (h.get("data") or [])[:5]:
            services.append({
                "port": d.get("port"),
                "transport": d.get("transport"),
                "product": d.get("product") or d.get("http", {}).get("title", ""),
            })
        return {"ports": ports, "services": services,
                "os": h.get("os", ""), "isp": h.get("isp", ""),
                "vulns": list((h.get("vulns") or {}).keys())[:10]}
    except Exception as e:
        return {"_error": str(e)}


def _greynoise_info(ip: str) -> Dict:
    key = api_key("GREYNOISE_API_KEY")
    if not key:
        return {"_skipped": "no GREYNOISE_API_KEY"}
    try:
        from greynoise import GreyNoise
        gn = GreyNoise(api_key=key, timeout=10)
        c = gn.ip(ip)
        return {
            "classification": c.get("classification"),
            "noise": c.get("noise"),
            "riot": c.get("riot"),
            "tags": (c.get("tags") or [])[:10],
            "last_seen": c.get("last_seen"),
        }
    except Exception as e:
        return {"_error": str(e)}


def enrich_target(target: str) -> dict:
    """Full passive OSINT enrichment of an attacker target."""
    resolved = resolve_target(target)
    ip = resolved.get("ip") or target
    host = resolved.get("domain") or target
    result: Dict = {
        "ok": resolved.get("ok", False),
        "target": target,
        "ip": ip,
        "kind": resolved.get("kind", "?"),
        "dns": _dns_info(host),
        "rdap": _rdap_info(ip),
        "shodan": _shodan_info(ip),
        "greynoise": _greynoise_info(ip),
    }
    return result


if __name__ == "__main__":
    import json, sys
    t = sys.argv[1] if len(sys.argv) > 1 else input("Attacker IP/domain: ")
    print(json.dumps(enrich_target(t), indent=2, default=str))
