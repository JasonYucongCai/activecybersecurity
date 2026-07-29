"""
Sigma Rule Engine Module

Converts security findings into Sigma rules for portable detection across
SIEM platforms (Splunk, Elastic, Sentinel, ArcSight, etc.).

Sigma is the universal signature format for SIEM systems.
Reference: https://github.com/SigmaHQ/sigma

Also provides built-in Sigma rules for common threat patterns observed
in endpoint analysis.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


# ── Built-in Sigma Rules ──────────────────────────────────────

# Production-quality Sigma rules for common TTPs
BUILTIN_RULES = [
    {
        "title": "Suspicious PowerShell Encoded Command",
        "id": "acd-001",
        "status": "stable",
        "description": "Detects encoded PowerShell commands, commonly used to obfuscate malicious scripts",
        "references": ["https://attack.mitre.org/techniques/T1059/001/", "https://attack.mitre.org/techniques/T1027/"],
        "author": "ActiveCyberDefense",
        "date": "2026-07-28",
        "tags": ["attack.t1059.001", "attack.t1027", "attack.execution"],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection_img": {"Image|endswith": "\\powershell.exe"},
            "selection_cli": {"CommandLine|contains": ["-EncodedCommand", "-enc ", "-e ", "FromBase64String"]},
            "condition": "selection_img and selection_cli",
        },
        "falsepositives": ["Legitimate administrative scripts", "Configuration management tools"],
        "level": "medium",
    },
    {
        "title": "Process Started from Suspicious Folder",
        "id": "acd-002",
        "status": "stable",
        "description": "Detects processes starting from temporary, download, or public folders",
        "references": ["https://attack.mitre.org/techniques/T1070/004/"],
        "author": "ActiveCyberDefense",
        "date": "2026-07-28",
        "tags": ["attack.t1070.004", "attack.defense_evasion"],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "Image|contains": [
                    "\\Temp\\", "\\Tmp\\", "\\Downloads\\",
                    "\\AppData\\Local\\Temp\\", "\\Public\\",
                ],
            },
            "filter_defender": {"Image|contains": "Windows Defender"},
            "condition": "selection and not filter_defender",
        },
        "falsepositives": ["Some legitimate installers", "Browser downloads launched directly"],
        "level": "high",
    },
    {
        "title": "Credential Dumping via LSASS Access",
        "id": "acd-003",
        "status": "stable",
        "description": "Detects processes accessing LSASS memory, indicative of credential dumping",
        "references": ["https://attack.mitre.org/techniques/T1003/001/"],
        "author": "ActiveCyberDefense",
        "date": "2026-07-28",
        "tags": ["attack.t1003.001", "attack.credential_access"],
        "logsource": {"category": "process_access", "product": "windows"},
        "detection": {
            "selection": {
                "TargetImage|endswith": "\\lsass.exe",
                "GrantedAccess|contains": ["0x1fffff", "0x1f3fff", "0x143a", "0x1010"],
            },
            "filter_system": {"SourceImage|contains": ["\\System32\\", "Program Files", "Windows Defender"]},
            "condition": "selection and not filter_system",
        },
        "falsepositives": ["Security tools performing credentialed scans", "AV/EDR products"],
        "level": "high",
    },
    {
        "title": "Suspicious Network Connection to Unusual Port",
        "id": "acd-004",
        "status": "stable",
        "description": "Detects network connections to non-standard ports, often used for C2",
        "references": ["https://attack.mitre.org/techniques/T1571/"],
        "author": "ActiveCyberDefense",
        "date": "2026-07-28",
        "tags": ["attack.t1571", "attack.command_and_control"],
        "logsource": {"category": "network_connection", "product": "windows"},
        "detection": {
            "selection": {"DestinationPort": "not in (80, 443, 8080, 8443, 53)"},
            "filter_browser": {"Image|endswith": ["\\chrome.exe", "\\firefox.exe", "\\msedge.exe"]},
            "condition": "selection and not filter_browser",
        },
        "falsepositives": ["Legitimate applications using non-standard ports", "Development/debug tools"],
        "level": "low",
    },
    {
        "title": "Persistence via Registry Run Key",
        "id": "acd-005",
        "status": "stable",
        "description": "Detects new entries in Run/RunOnce registry keys pointing to suspicious paths",
        "references": ["https://attack.mitre.org/techniques/T1547/001/"],
        "author": "ActiveCyberDefense",
        "date": "2026-07-28",
        "tags": ["attack.t1547.001", "attack.persistence"],
        "logsource": {"category": "registry_event", "product": "windows"},
        "detection": {
            "selection_reg": {"TargetObject|contains": ["\\CurrentVersion\\Run", "\\CurrentVersion\\RunOnce"]},
            "selection_path": {"Details|contains": ["\\Temp\\", "\\Tmp\\", "\\Public\\", "\\Downloads\\", "\\AppData\\Local\\Temp\\"]},
            "condition": "selection_reg and selection_path",
        },
        "falsepositives": ["Rare: legitimate software using public temp paths for autorun"],
        "level": "high",
    },
    {
        "title": "Unsigned DLL Loaded from AppData",
        "id": "acd-006",
        "status": "stable",
        "description": "Detects unsigned or user-space DLLs loaded into processes",
        "references": ["https://attack.mitre.org/techniques/T1574/002/"],
        "author": "ActiveCyberDefense",
        "date": "2026-07-28",
        "tags": ["attack.t1574.002", "attack.persistence", "attack.privilege_escalation"],
        "logsource": {"category": "image_load", "product": "windows"},
        "detection": {
            "selection": {"ImageLoaded|contains": "\\Users\\"},
            "filter_signed": {"SignatureStatus": "Valid"},
            "condition": "selection and not filter_signed",
        },
        "falsepositives": ["Some legitimate applications store DLLs in user space"],
        "level": "medium",
    },
    {
        "title": "WMI Event Subscription Persistence",
        "id": "acd-007",
        "status": "stable",
        "description": "Detects creation of permanent WMI event subscriptions, a stealthy persistence mechanism",
        "references": ["https://attack.mitre.org/techniques/T1546/003/"],
        "author": "ActiveCyberDefense",
        "date": "2026-07-28",
        "tags": ["attack.t1546.003", "attack.persistence"],
        "logsource": {"category": "wmi_event", "product": "windows"},
        "detection": {
            "selection_filter": {"EventNamespace": "root/subscription"},
            "selection_consumer": {"Destination": "root/subscription"},
            "condition": "selection_filter or selection_consumer",
        },
        "falsepositives": ["Legitimate WMI monitoring tools", "System Center Configuration Manager"],
        "level": "high",
    },
    {
        "title": "Scheduled Task with Hidden Window",
        "id": "acd-008",
        "status": "stable",
        "description": "Detects scheduled tasks configured with hidden window, often used for stealthy persistence",
        "references": ["https://attack.mitre.org/techniques/T1053/005/", "https://attack.mitre.org/techniques/T1564/003/"],
        "author": "ActiveCyberDefense",
        "date": "2026-07-28",
        "tags": ["attack.t1053.005", "attack.t1564.003", "attack.persistence"],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection_cmd": {"Image|endswith": "\\schtasks.exe"},
            "selection_flags": {"CommandLine|contains": ["/hidden", "-window hidden", "windowstyle hidden"]},
            "condition": "selection_cmd and selection_flags",
        },
        "falsepositives": ["Some legitimate software updaters run hidden"],
        "level": "medium",
    },
]


class SigmaEngine:
    """Converts security findings to Sigma rules and manages rule library."""
    
    def __init__(self, rules_dir: Optional[Path] = None):
        self.rules_dir = Path(rules_dir or "./config/sigma_rules")
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self.rules: Dict[str, Dict[str, Any]] = {}
        self._load_builtin_rules()
    
    def _load_builtin_rules(self) -> None:
        """Load built-in Sigma rules."""
        for rule in BUILTIN_RULES:
            self.rules[rule["id"]] = rule
    
    def load_rules_from_directory(self, directory: Path) -> int:
        """Load Sigma rules from a directory of YAML/JSON files."""
        count = 0
        for f in directory.glob("*.y*ml"):
            try:
                import yaml
                rule = yaml.safe_load(f.read_text(encoding="utf-8"))
                self.rules[rule.get("id", f.stem)] = rule
                count += 1
            except Exception:
                pass
        for f in directory.glob("*.json"):
            try:
                rule = json.loads(f.read_text(encoding="utf-8"))
                self.rules[rule.get("id", f.stem)] = rule
                count += 1
            except Exception:
                pass
        return count
    
    def generate_rule_from_finding(
        self, finding: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Generate a Sigma rule from a security finding.
        
        Takes a structured finding and produces a Sigma rule YAML-compatible dict.
        """
        category = finding.get("category", "unknown")
        mitre_techniques = finding.get("mitre_techniques", [])
        
        # Rule template
        rule = {
            "title": f"Auto-Generated: {finding.get('name', finding.get('description', 'Unknown Finding'))}",
            "id": f"acd-auto-{hash(json.dumps(finding, sort_keys=True, default=str)) & 0xFFFFFFF:07x}",
            "status": "experimental",
            "description": finding.get("explanation", finding.get("description", "Auto-generated from security finding")),
            "references": [f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/" for t in mitre_techniques[:3]],
            "author": "ActiveCyberDefense-Auto",
            "date": datetime.now().strftime("%Y-%m-%d"),
            "tags": [f"attack.{t.lower()}" for t in mitre_techniques[:5]],
            "logsource": {"category": self._category_to_logsource(category), "product": "windows"},
            "detection": self._build_detection_block(finding),
            "falsepositives": ["Unknown - auto-generated rule, requires tuning"],
            "level": self._severity_to_level(finding.get("severity", "medium")),
        }
        
        return rule
    
    def _category_to_logsource(self, category: str) -> str:
        """Map finding category to Sigma logsource category."""
        mapping = {
            "process": "process_creation",
            "network": "network_connection",
            "persistence_run": "registry_event",
            "persistence_service": "process_creation",
            "persistence_wmi": "wmi_event",
            "persistence_task": "process_creation",
            "dll": "image_load",
            "dns": "dns_query",
            "file": "file_event",
            "security_event": "process_creation",
        }
        return mapping.get(category, "process_creation")
    
    def _build_detection_block(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Build the detection section of a Sigma rule."""
        detection: Dict[str, Any] = {}
        
        # Extract key indicators from finding
        name = finding.get("name", "")
        cmdline = finding.get("cmdline", finding.get("command", ""))
        path = finding.get("path", finding.get("exe", ""))
        flags = finding.get("flags", "")
        
        selections = {}
        idx = 1
        
        if path:
            selections[f"selection_{idx}"] = {"Image|endswith": f"\\\\{Path(path).name}" if path else ""}
            idx += 1
        
        if cmdline:
            keywords = []
            for pattern in ["encodedcommand", "frombase64string", "downloadstring",
                           "invoke-webrequest", "iex", "bypass", "hidden"]:
                if pattern in cmdline.lower():
                    keywords.append(pattern)
            if keywords:
                selections[f"selection_{idx}"] = {"CommandLine|contains": keywords}
                idx += 1
        
        if flags:
            flag_keywords = flags.replace("_", " ").split(";")
            flag_keywords = [f for f in flag_keywords if f.strip()]
            if flag_keywords:
                selections[f"selection_{idx}"] = {"flags": flag_keywords}
                idx += 1
        
        if not selections:
            selections["selection_1"] = {"Image": "*"}  # Catch-all
        
        detection.update(selections)
        detection["condition"] = " or ".join(selections.keys())
        
        return detection
    
    def _severity_to_level(self, severity: str) -> str:
        """Map severity to Sigma level."""
        mapping = {
            "CRITICAL": "critical",
            "HIGH": "high",
            "MEDIUM": "medium",
            "LOW": "low",
            "FALSE_POSITIVE": "low",
        }
        return mapping.get(severity.upper(), "medium")
    
    def find_matching_rules(
        self, finding: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Find existing Sigma rules that match a finding.
        
        Uses keyword matching to identify relevant rules from the library.
        """
        matching = []
        search_text = json.dumps(finding).lower()
        
        for rule_id, rule in self.rules.items():
            rule_text = json.dumps(rule).lower()
            # Check for keyword overlap
            matches = 0
            keywords = [
                rule.get("title", "").lower(),
                *[t.lower() for t in rule.get("tags", [])],
                *rule.get("description", "").lower().split(),
            ]
            for kw in keywords[:10]:  # Limit to first 10 keywords
                if len(kw) > 3 and kw in search_text:
                    matches += 1
            
            if matches >= 2:
                matching.append({
                    "rule_id": rule_id,
                    "title": rule.get("title", ""),
                    "level": rule.get("level", ""),
                    "match_score": matches,
                })
        
        return sorted(matching, key=lambda r: r["match_score"], reverse=True)
    
    def export_rules(self, output_dir: Path, format: str = "yaml") -> int:
        """Export all rules to a directory in Sigma format."""
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        
        count = 0
        for rule_id, rule in self.rules.items():
            filename = f"{rule_id}.{'yml' if format == 'yaml' else 'json'}"
            filepath = output_dir / filename
            
            if format == "yaml":
                try:
                    import yaml
                    filepath.write_text(
                        yaml.dump(rule, default_flow_style=False, allow_unicode=True, sort_keys=False),
                        encoding="utf-8",
                    )
                except ImportError:
                    filepath.write_text(json.dumps(rule, indent=2), encoding="utf-8")
            else:
                filepath.write_text(json.dumps(rule, indent=2), encoding="utf-8")
            
            count += 1
        
        return count
    
    def generate_detection_pack(
        self, findings: List[Dict[str, Any]], pack_name: str = "incident_response"
    ) -> Dict[str, Any]:
        """Generate a detection rule pack from multiple findings.
        
        Creates a collection of Sigma rules for a specific incident response case.
        """
        pack = {
            "pack_name": pack_name,
            "generated_at": datetime.now().isoformat(),
            "total_rules": len(findings),
            "rules": [],
        }
        
        for finding in findings:
            rule = self.generate_rule_from_finding(finding)
            pack["rules"].append(rule)
            
            # Also check existing rules
            matching = self.find_matching_rules(finding)
            rule["matching_existing_rules"] = matching
        
        return pack


# ── Quick Test ────────────────────────────────────────────────

if __name__ == "__main__":
    engine = SigmaEngine()
    
    print(f"Loaded {len(engine.rules)} built-in Sigma rules:")
    for rule_id, rule in engine.rules.items():
        print(f"  {rule_id}: {rule['title']} (Level: {rule['level']})")
    
    # Test finding-to-rule generation
    test_finding = {
        "category": "process",
        "name": "powershell.exe",
        "cmdline": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC...",
        "exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "flags": "suspicious_cmd_keyword",
        "severity": "HIGH",
        "mitre_techniques": ["T1059.001", "T1027"],
    }
    
    rule = engine.generate_rule_from_finding(test_finding)
    print(f"\nGenerated rule: {rule['title']}")
    
    matching = engine.find_matching_rules(test_finding)
    print(f"Matching existing rules: {len(matching)}")
