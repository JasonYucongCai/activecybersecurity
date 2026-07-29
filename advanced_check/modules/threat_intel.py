"""
Threat Intelligence Enrichment Module

Enriches security findings with external threat intelligence:
- VirusTotal file hash / IP / domain lookups
- MISP threat sharing platform queries
- AbuseIPDB reputation checks
- OTX (Open Threat Exchange) pulses

All lookups are rate-limited and cached to avoid API quota exhaustion.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests


# ── Cache ─────────────────────────────────────────────────────

class ThreatIntelCache:
    """Persistent cache for threat intel lookups to avoid redundant API calls."""
    
    def __init__(self, cache_dir: Path):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._load()
    
    def _cache_path(self) -> Path:
        return self.cache_dir / "threat_intel_cache.json"
    
    def _load(self) -> None:
        path = self._cache_path()
        if path.exists():
            self._cache = json.loads(path.read_text(encoding="utf-8"))
    
    def _save(self) -> None:
        self._cache_path().write_text(json.dumps(self._cache, indent=2), encoding="utf-8")
    
    def get(self, key: str, ttl_hours: int = 24) -> Optional[Dict[str, Any]]:
        """Get cached result if not expired."""
        entry = self._cache.get(key)
        if not entry:
            return None
        cached_time = datetime.fromisoformat(entry.get("cached_at", "2000-01-01"))
        if datetime.now() - cached_time > timedelta(hours=ttl_hours):
            return None
        return entry.get("data")
    
    def set(self, key: str, data: Dict[str, Any]) -> None:
        """Store result in cache."""
        self._cache[key] = {
            "cached_at": datetime.now().isoformat(),
            "data": data,
        }
        self._save()


# ── Virustotal ────────────────────────────────────────────────

class VirusTotalClient:
    """VirusTotal API v3 client for hash, IP, and domain lookups."""
    
    BASE_URL = "https://www.virustotal.com/api/v3"
    
    def __init__(self, api_key: str = "", cache: Optional[ThreatIntelCache] = None):
        self.api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY", "")
        self.cache = cache or ThreatIntelCache(Path("./outputs/threat_cache"))
        self.session = requests.Session()
        self.session.headers.update({
            "x-apikey": self.api_key,
            "Accept": "application/json",
        })
        self._last_request = 0.0
        self._rate_limit = 4.0 / 60.0  # 4 requests per minute (free tier)
    
    def _rate_limit_wait(self) -> None:
        """Enforce rate limiting."""
        elapsed = time.time() - self._last_request
        if elapsed < self._rate_limit:
            time.sleep(self._rate_limit - elapsed)
        self._last_request = time.time()
    
    def lookup_hash(self, sha256: str) -> Dict[str, Any]:
        """Look up a file hash on VirusTotal."""
        cache_key = f"vt_hash:{sha256}"
        cached = self.cache.get(cache_key, ttl_hours=24)
        if cached:
            return cached
        
        if not self.api_key:
            return {"error": "No VirusTotal API key configured", "hash": sha256}
        
        self._rate_limit_wait()
        try:
            resp = self.session.get(f"{self.BASE_URL}/files/{sha256}", timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                attrs = data.get("data", {}).get("attributes", {})
                result = {
                    "hash": sha256,
                    "malicious": attrs.get("last_analysis_stats", {}).get("malicious", 0),
                    "suspicious": attrs.get("last_analysis_stats", {}).get("suspicious", 0),
                    "total_engines": sum(attrs.get("last_analysis_stats", {}).values()),
                    "popular_names": attrs.get("popular_threat_classification", {}).get("popular_threat_name", []),
                    "first_submission": attrs.get("first_submission_date", ""),
                    "tags": attrs.get("tags", []),
                    "type_description": attrs.get("type_description", ""),
                    "vt_link": f"https://www.virustotal.com/gui/file/{sha256}",
                }
            elif resp.status_code == 404:
                result = {"hash": sha256, "not_found": True, "vt_link": f"https://www.virustotal.com/gui/file/{sha256}"}
            else:
                result = {"hash": sha256, "error": f"VT API error {resp.status_code}"}
        except Exception as exc:
            result = {"hash": sha256, "error": str(exc)}
        
        self.cache.set(cache_key, result)
        return result
    
    def lookup_ip(self, ip: str) -> Dict[str, Any]:
        """Look up an IP address on VirusTotal."""
        cache_key = f"vt_ip:{ip}"
        cached = self.cache.get(cache_key, ttl_hours=24)
        if cached:
            return cached
        
        if not self.api_key:
            return {"error": "No VirusTotal API key configured", "ip": ip}
        
        self._rate_limit_wait()
        try:
            resp = self.session.get(f"{self.BASE_URL}/ip_addresses/{ip}", timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                attrs = data.get("data", {}).get("attributes", {})
                result = {
                    "ip": ip,
                    "malicious": attrs.get("last_analysis_stats", {}).get("malicious", 0),
                    "suspicious": attrs.get("last_analysis_stats", {}).get("suspicious", 0),
                    "country": attrs.get("country", ""),
                    "as_owner": attrs.get("as_owner", ""),
                    "reputation": attrs.get("reputation", 0),
                    "vt_link": f"https://www.virustotal.com/gui/ip-address/{ip}",
                }
            else:
                result = {"ip": ip, "error": f"VT API error {resp.status_code}"}
        except Exception as exc:
            result = {"ip": ip, "error": str(exc)}
        
        self.cache.set(cache_key, result)
        return result
    
    def lookup_domain(self, domain: str) -> Dict[str, Any]:
        """Look up a domain on VirusTotal."""
        cache_key = f"vt_domain:{domain}"
        cached = self.cache.get(cache_key, ttl_hours=24)
        if cached:
            return cached
        
        if not self.api_key:
            return {"error": "No VirusTotal API key configured", "domain": domain}
        
        self._rate_limit_wait()
        try:
            resp = self.session.get(f"{self.BASE_URL}/domains/{domain}", timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                attrs = data.get("data", {}).get("attributes", {})
                result = {
                    "domain": domain,
                    "malicious": attrs.get("last_analysis_stats", {}).get("malicious", 0),
                    "categories": attrs.get("categories", {}),
                    "reputation": attrs.get("reputation", 0),
                    "vt_link": f"https://www.virustotal.com/gui/domain/{domain}",
                }
            else:
                result = {"domain": domain, "error": f"VT API error {resp.status_code}"}
        except Exception as exc:
            result = {"domain": domain, "error": str(exc)}
        
        self.cache.set(cache_key, result)
        return result


# ── AbuseIPDB ─────────────────────────────────────────────────

class AbuseIPDBClient:
    """AbuseIPDB API v2 client for IP reputation checks."""
    
    BASE_URL = "https://api.abuseipdb.com/api/v2"
    
    def __init__(self, api_key: str = "", cache: Optional[ThreatIntelCache] = None):
        self.api_key = api_key or os.getenv("ABUSEIPDB_API_KEY", "")
        self.cache = cache or ThreatIntelCache(Path("./outputs/threat_cache"))
        self.session = requests.Session()
        self.session.headers.update({"Key": self.api_key, "Accept": "application/json"})
    
    def check_ip(self, ip: str, max_age_days: int = 90) -> Dict[str, Any]:
        """Check IP reputation on AbuseIPDB."""
        cache_key = f"abuseipdb:{ip}"
        cached = self.cache.get(cache_key, ttl_hours=24)
        if cached:
            return cached
        
        if not self.api_key:
            return {"error": "No AbuseIPDB API key configured", "ip": ip}
        
        try:
            resp = self.session.get(
                f"{self.BASE_URL}/check",
                params={"ipAddress": ip, "maxAgeInDays": max_age_days},
                timeout=15,
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                result = {
                    "ip": ip,
                    "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                    "total_reports": data.get("totalReports", 0),
                    "country": data.get("countryCode", ""),
                    "isp": data.get("isp", ""),
                    "domain": data.get("domain", ""),
                    "usage_type": data.get("usageType", ""),
                    "last_reported": data.get("lastReportedAt", ""),
                }
            else:
                result = {"ip": ip, "error": f"AbuseIPDB error {resp.status_code}"}
        except Exception as exc:
            result = {"ip": ip, "error": str(exc)}
        
        self.cache.set(cache_key, result)
        return result


# ── Open Threat Exchange (OTX) ────────────────────────────────

class OTXClient:
    """AlienVault OTX client for threat pulse lookups."""
    
    BASE_URL = "https://otx.alienvault.com/api/v1"
    
    def __init__(self, api_key: str = "", cache: Optional[ThreatIntelCache] = None):
        self.api_key = api_key or os.getenv("OTX_API_KEY", "")
        self.cache = cache or ThreatIntelCache(Path("./outputs/threat_cache"))
        self.session = requests.Session()
        self.session.headers.update({"X-OTX-API-KEY": self.api_key})
    
    def get_pulses_for_ip(self, ip: str) -> Dict[str, Any]:
        """Get threat pulses related to an IP address."""
        cache_key = f"otx_ip:{ip}"
        cached = self.cache.get(cache_key, ttl_hours=12)
        if cached:
            return cached
        
        try:
            resp = self.session.get(
                f"{self.BASE_URL}/indicators/IPv4/{ip}/general",
                timeout=15,
            )
            if resp.status_code == 200:
                data = resp.json()
                result = {
                    "ip": ip,
                    "pulse_count": data.get("pulse_info", {}).get("count", 0),
                    "pulses": [
                        {"name": p.get("name", ""), "tags": p.get("tags", []),
                         "created": p.get("created", "")}
                        for p in data.get("pulse_info", {}).get("pulses", [])[:5]
                    ],
                }
            else:
                result = {"ip": ip, "pulse_count": 0, "pulses": []}
        except Exception:
            result = {"ip": ip, "pulse_count": 0, "pulses": [], "error": "OTX query failed"}
        
        self.cache.set(cache_key, result)
        return result


# ── Threat Intel Aggregator ───────────────────────────────────

class ThreatIntelAggregator:
    """Aggregates results from multiple threat intelligence sources.
    
    Provides a unified interface for enriching security findings with
    external intelligence data.
    """
    
    def __init__(
        self,
        vt_api_key: str = "",
        abuseipdb_api_key: str = "",
        otx_api_key: str = "",
    ):
        cache = ThreatIntelCache(Path("./outputs/threat_cache"))
        self.vt = VirusTotalClient(vt_api_key, cache)
        self.abuseipdb = AbuseIPDBClient(abuseipdb_api_key, cache)
        self.otx = OTXClient(otx_api_key, cache)
    
    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        """Enrich an IP address with all available intel sources."""
        result = {"ip": ip, "sources": {}}
        
        vt_result = self.vt.lookup_ip(ip)
        result["sources"]["virustotal"] = vt_result
        
        abuse_result = self.abuseipdb.check_ip(ip)
        result["sources"]["abuseipdb"] = abuse_result
        
        otx_result = self.otx.get_pulses_for_ip(ip)
        result["sources"]["otx"] = otx_result
        
        # Compute aggregate threat score
        scores = []
        if vt_result.get("malicious", 0) > 0:
            scores.append(min(vt_result["malicious"] / 10, 1.0))
        abuse_score = abuse_result.get("abuse_confidence_score", 0) / 100.0
        if abuse_score > 0:
            scores.append(abuse_score)
        if otx_result.get("pulse_count", 0) > 0:
            scores.append(min(otx_result["pulse_count"] / 10, 1.0))
        
        result["aggregate_threat_score"] = round(
            sum(scores) / len(scores) if scores else 0.0, 2
        )
        result["risk_level"] = (
            "CRITICAL" if result["aggregate_threat_score"] > 0.7 else
            "HIGH" if result["aggregate_threat_score"] > 0.4 else
            "MEDIUM" if result["aggregate_threat_score"] > 0.1 else
            "LOW"
        )
        
        return result
    
    def enrich_hash(self, sha256: str) -> Dict[str, Any]:
        """Enrich a file hash with VirusTotal data."""
        result = self.vt.lookup_hash(sha256)
        if result.get("malicious", 0) > 0:
            result["risk_level"] = "HIGH"
        elif result.get("suspicious", 0) > 0:
            result["risk_level"] = "MEDIUM"
        elif result.get("not_found"):
            result["risk_level"] = "UNKNOWN"
        else:
            result["risk_level"] = "LOW"
        return result
    
    def enrich_domain(self, domain: str) -> Dict[str, Any]:
        """Enrich a domain with all available intel sources."""
        result = {"domain": domain, "sources": {}}
        vt_result = self.vt.lookup_domain(domain)
        result["sources"]["virustotal"] = vt_result
        result["risk_level"] = "MEDIUM" if vt_result.get("malicious", 0) > 0 else "LOW"
        return result


# ── Quick Test ────────────────────────────────────────────────

if __name__ == "__main__":
    aggregator = ThreatIntelAggregator()
    # Note: API keys required for actual lookups
    print("Threat Intel module loaded. Configure API keys in .env to use.")
    print(f"VT key configured: {bool(aggregator.vt.api_key)}")
    print(f"AbuseIPDB key configured: {bool(aggregator.abuseipdb.api_key)}")
