"""
PE (Portable Executable) Deep Analyzer Module

Analyzes Windows PE files for indicators of compromise beyond
simple signature checking. Examines:
- PE header anomalies (TimeDateStamp, Section alignment)
- Import table (suspicious API patterns)
- Section entropy (packed/encrypted code detection)
- Resource inspection (embedded payloads)
- Compilation characteristics

Uses the `pefile` library when available, with PowerShell fallback.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import struct
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

IS_WINDOWS = platform.system().lower() == "windows"

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


# ── Suspicious Import Patterns ────────────────────────────────

# API calls commonly abused by malware, mapped to ATT&CK techniques
SUSPICIOUS_IMPORTS = {
    # Process Injection
    "VirtualAllocEx": ("T1055.012", "Process Injection: Process Hollowing"),
    "VirtualAlloc": ("T1055", "Process Injection"),
    "WriteProcessMemory": ("T1055", "Process Injection"),
    "CreateRemoteThread": ("T1055", "Process Injection"),
    "NtCreateThreadEx": ("T1055", "Process Injection"),
    "QueueUserAPC": ("T1055.004", "Process Injection: APC Injection"),
    "SetThreadContext": ("T1055", "Process Injection"),
    "MapViewOfSection": ("T1055", "Process Injection"),
    "ResumeThread": ("T1055", "Process Injection"),
    
    # Credential Access
    "OpenProcess": ("T1003.001", "OS Credential Dumping: LSASS Memory"),
    "MiniDumpWriteDump": ("T1003.001", "OS Credential Dumping: LSASS Memory"),
    "LsaOpenPolicy": ("T1003", "OS Credential Dumping"),
    "SamOpenUser": ("T1003.002", "OS Credential Dumping: SAM"),
    "CredEnumerateW": ("T1003", "OS Credential Dumping"),
    
    # Defense Evasion
    "VirtualProtect": ("T1055", "Process Injection / Defense Evasion"),
    "NtProtectVirtualMemory": ("T1055", "Process Injection / Defense Evasion"),
    "SetWindowsHookEx": ("T1056.001", "Input Capture: Keylogging"),
    "GetAsyncKeyState": ("T1056.001", "Input Capture: Keylogging"),
    "RtlDecompressBuffer": ("T1140", "Deobfuscate/Decode Files or Information"),
    
    # Discovery
    "CreateToolhelp32Snapshot": ("T1057", "Process Discovery"),
    "Process32First": ("T1057", "Process Discovery"),
    "Process32Next": ("T1057", "Process Discovery"),
    "EnumProcesses": ("T1057", "Process Discovery"),
    "NetShareEnum": ("T1135", "Network Share Discovery"),
    "WNetEnumResourceW": ("T1135", "Network Share Discovery"),
    "RegOpenKeyEx": ("T1012", "Query Registry"),
    "RegQueryValueEx": ("T1012", "Query Registry"),
    
    # Command & Control
    "InternetOpen": ("T1071.001", "Application Layer Protocol: Web Protocols"),
    "InternetConnect": ("T1071.001", "Application Layer Protocol: Web Protocols"),
    "URLDownloadToFile": ("T1105", "Ingress Tool Transfer"),
    "WinHttpOpen": ("T1071.001", "Application Layer Protocol: Web Protocols"),
    "WSASocket": ("T1095", "Non-Application Layer Protocol"),
    "connect": ("T1071", "Application Layer Protocol"),
    "send": ("T1041", "Exfiltration Over C2 Channel"),
    "recv": ("T1071", "Application Layer Protocol"),
    
    # Persistence
    "CreateService": ("T1543.003", "Create or Modify System Process: Windows Service"),
    "RegCreateKeyEx": ("T1547.001", "Boot or Logon Autostart Execution"),
    "RegSetValueEx": ("T1547.001", "Boot or Logon Autostart Execution"),
    "WMI": ("T1047", "Windows Management Instrumentation"),
    
    # Hooking / Manipulation
    "SetWindowsHookExW": ("T1056.001", "Input Capture: Keylogging"),
    "NtSetInformationProcess": ("T1562.006", "Impair Defenses: Indicator Blocking"),
    "NtQuerySystemInformation": ("T1082", "System Information Discovery"),
    "OutputDebugString": ("T1055", "Process Injection (Debugger-based)"),
    
    # Cryptography (common in ransomware)
    "CryptAcquireContext": ("T1486", "Data Encrypted for Impact"),
    "CryptEncrypt": ("T1486", "Data Encrypted for Impact"),
    "CryptGenKey": ("T1486", "Data Encrypted for Impact"),
    "BCryptEncrypt": ("T1486", "Data Encrypted for Impact"),
}


class PEAnalyzer:
    """Deep PE file analysis for malware indicators."""
    
    def __init__(self):
        self.findings: List[Dict[str, Any]] = []
    
    def analyze(self, file_path: str) -> Dict[str, Any]:
        """Perform comprehensive PE analysis on a file.
        
        Returns a dict with all analysis results, or error info if
        the file cannot be analyzed.
        """
        path = Path(file_path)
        result = {
            "file": str(path),
            "filename": path.name,
            "exists": path.exists(),
            "size_bytes": path.stat().st_size if path.exists() else 0,
            "sha256": "",
        }
        
        if not path.exists():
            result["error"] = "File not found"
            return result
        
        # Compute hash
        result["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        
        if HAS_PEFILE:
            self._analyze_with_pefile(path, result)
        else:
            self._analyze_with_powershell(path, result)
        
        # Compute risk score
        result["risk_score"] = self._compute_risk_score(result)
        result["risk_level"] = self._risk_level(result["risk_score"])
        
        return result
    
    def _analyze_with_pefile(self, path: Path, result: Dict) -> None:
        """Use pefile library for deep analysis."""
        try:
            pe = pefile.PE(str(path))
            
            # ── Header Analysis ──
            result["pe_type"] = "PE32+" if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else "PE32"
            result["is_dll"] = pe.is_dll()
            result["is_exe"] = pe.is_exe()
            result["is_driver"] = pe.is_driver()
            
            # Compilation timestamp
            try:
                ts = pe.FILE_HEADER.TimeDateStamp
                compile_date = datetime.utcfromtimestamp(ts)
                result["compile_timestamp"] = compile_date.isoformat()
                result["compile_timestamp_anomaly"] = compile_date > datetime.utcnow()
            except Exception:
                result["compile_timestamp"] = "Unknown"
                result["compile_timestamp_anomaly"] = False
            
            # ── Section Analysis ──
            sections = []
            total_entropy = 0.0
            max_entropy = 0.0
            high_entropy_sections = 0
            
            for section in pe.sections:
                name = section.Name.decode("utf-8", errors="replace").rstrip("\x00")
                entropy = section.get_entropy()
                sec_info = {
                    "name": name,
                    "virtual_size": section.Misc_VirtualSize,
                    "raw_size": section.SizeOfRawData,
                    "entropy": round(entropy, 2),
                    "characteristics": section.Characteristics,
                    "is_executable": bool(section.Characteristics & 0x20000000),
                    "is_writable": bool(section.Characteristics & 0x80000000),
                    "is_readable": bool(section.Characteristics & 0x40000000),
                }
                
                # Flag suspicious sections
                if sec_info["is_executable"] and sec_info["is_writable"]:
                    sec_info["flags"] = "RWX_section"
                if name not in {".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc",
                                ".idata", ".edata", ".didat", ".tls", ".bss", ".00cfg",
                                ".CRT", ".xdata", ".gfids"}:
                    sec_info["flags"] = (sec_info.get("flags", "") + ";unusual_section_name").strip(";")
                if entropy > 7.0:
                    sec_info["flags"] = (sec_info.get("flags", "") + ";high_entropy_packed").strip(";")
                    high_entropy_sections += 1
                
                sections.append(sec_info)
                total_entropy += entropy
                max_entropy = max(max_entropy, entropy)
            
            result["sections"] = sections
            result["section_count"] = len(sections)
            result["mean_entropy"] = round(total_entropy / max(len(sections), 1), 2)
            result["max_entropy"] = round(max_entropy, 2)
            result["high_entropy_sections"] = high_entropy_sections
            
            # ── Import Analysis ──
            imports = []
            suspicious_imports = []
            
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode("utf-8", errors="replace")
                    for imp in entry.imports:
                        if imp.name:
                            func_name = imp.name.decode("utf-8", errors="replace")
                            imports.append({"dll": dll_name, "function": func_name})
                            
                            if func_name in SUSPICIOUS_IMPORTS:
                                tech_id, tech_name = SUSPICIOUS_IMPORTS[func_name]
                                suspicious_imports.append({
                                    "function": func_name,
                                    "dll": dll_name,
                                    "mitre_technique": tech_id,
                                    "mitre_name": tech_name,
                                })
            
            result["imports_count"] = len(imports)
            result["suspicious_imports"] = suspicious_imports
            result["suspicious_import_count"] = len(suspicious_imports)
            
            # ── Resource Analysis ──
            resources = []
            if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                    if resource_type.name:
                        res_name = resource_type.name.string.decode("utf-8", errors="replace") if hasattr(resource_type.name, "string") else str(resource_type.name)
                    else:
                        res_name = str(resource_type.struct.Id)
                    for resource in resource_type.directory.entries:
                        resources.append({
                            "type": res_name,
                            "id": resource.struct.Id,
                            "size": resource.data.struct.Size if hasattr(resource, "data") else 0,
                        })
            
            result["resource_count"] = len(resources)
            
            # ── Overall indicators ──
            indicators = []
            
            # High entropy = likely packed
            if max_entropy > 7.0:
                indicators.append({"type": "packed_binary", "description": f"High section entropy ({max_entropy:.1f}), likely packed", "confidence": 0.8})
            
            # RWX sections
            rwx_sections = [s for s in sections if s.get("is_executable") and s.get("is_writable")]
            if rwx_sections:
                indicators.append({"type": "rwx_sections", "description": f"{len(rwx_sections)} section(s) with RWX permissions", "confidence": 0.7})
            
            # Unusual section names
            unusual = [s for s in sections if "unusual_section_name" in s.get("flags", "")]
            if unusual:
                indicators.append({"type": "unusual_sections", "description": f"{len(unusual)} section(s) with non-standard names", "confidence": 0.5})
            
            # Suspicious imports
            if suspicious_imports:
                techniques = set(s["mitre_technique"] for s in suspicious_imports)
                indicators.append({"type": "suspicious_imports", "description": f"{len(suspicious_imports)} suspicious API imports across {len(techniques)} ATT&CK techniques", "confidence": 0.6})
            
            # Future timestamp
            if result.get("compile_timestamp_anomaly"):
                indicators.append({"type": "anomalous_timestamp", "description": "Compilation timestamp is in the future", "confidence": 0.4})
            
            result["indicators"] = indicators
            result["indicator_count"] = len(indicators)
            
            pe.close()
            
        except pefile.PEFormatError as exc:
            result["error"] = f"Not a valid PE file: {exc}"
        except Exception as exc:
            result["error"] = f"PE analysis failed: {exc}"
    
    def _analyze_with_powershell(self, path: Path, result: Dict) -> None:
        """Fallback PE analysis using PowerShell."""
        if not IS_WINDOWS:
            result["error"] = "PE analysis requires Windows (pefile not installed)"
            return
        
        try:
            ps_script = f'''
            $path = "{path}"
            if (-not (Test-Path $path)) {{
                Write-Error "File not found"
                exit 1
            }}
            
            $item = Get-Item $path
            $sig = Get-AuthenticodeSignature $path -EA SilentlyContinue
            $hash = (Get-FileHash $path -Algorithm SHA256).Hash
            
            $result = [PSCustomObject]@{{
                FileName = $item.Name
                Size = $item.Length
                SHA256 = $hash
                Created = $item.CreationTime.ToString("o")
                Modified = $item.LastWriteTime.ToString("o")
                SigStatus = $sig.Status.ToString()
                Signer = if ($sig.SignerCertificate) {{ $sig.SignerCertificate.Subject }} else {{ "None" }}
                Issuer = if ($sig.SignerCertificate) {{ $sig.SignerCertificate.Issuer }} else {{ "None" }}
                Product = $item.VersionInfo.ProductName
                Company = $item.VersionInfo.CompanyName
                Description = $item.VersionInfo.FileDescription
                FileVersion = $item.VersionInfo.FileVersion
                OriginalFilename = $item.VersionInfo.OriginalFilename
            }}
            $result | ConvertTo-Json -Compress -Depth 3
            '''
            
            import subprocess as sp
            proc_result = sp.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                capture_output=True, text=True, timeout=30,
            )
            
            if proc_result.returncode == 0:
                ps_data = json.loads(proc_result.stdout)
                result.update(ps_data)
                result["pe_type"] = "PE (PowerShell fallback - limited analysis)"
            else:
                result["error"] = f"PowerShell analysis failed: {proc_result.stderr[:200]}"
        except Exception as exc:
            result["error"] = f"PowerShell fallback failed: {exc}"
    
    def _compute_risk_score(self, result: Dict) -> float:
        """Compute a normalized risk score 0.0–1.0."""
        score = 0.0
        weights = {
            "suspicious_import_count": 0.05,  # Per import
            "high_entropy_sections": 0.15,     # Per section
            "indicator_count": 0.10,           # Per indicator  
            "rwx_section_count": 0.20,         # Per section
        }
        
        import_count = result.get("suspicious_import_count", 0)
        score += min(import_count * weights["suspicious_import_count"], 0.3)
        
        high_entropy = result.get("high_entropy_sections", 0)
        score += min(high_entropy * weights["high_entropy_sections"], 0.3)
        
        indicator_count = result.get("indicator_count", 0)
        score += min(indicator_count * weights["indicator_count"], 0.2)
        
        # RWX sections
        sections = result.get("sections", [])
        rwx_count = sum(1 for s in sections if s.get("is_executable") and s.get("is_writable"))
        score += min(rwx_count * weights["rwx_section_count"], 0.2)
        
        return min(score, 1.0)
    
    def _risk_level(self, score: float) -> str:
        if score >= 0.7: return "CRITICAL"
        if score >= 0.4: return "HIGH"
        if score >= 0.2: return "MEDIUM"
        return "LOW"
    
    def batch_analyze(self, file_paths: List[str]) -> List[Dict[str, Any]]:
        """Analyze multiple PE files."""
        return [self.analyze(fp) for fp in file_paths]
    
    def analyze_running_processes(self) -> List[Dict[str, Any]]:
        """Analyze PE files for all running processes."""
        import psutil
        
        paths = []
        seen = set()
        for proc in psutil.process_iter(["exe"]):
            try:
                exe = proc.info.get("exe")
                if exe and exe not in seen and os.path.exists(exe):
                    paths.append(exe)
                    seen.add(exe)
            except Exception:
                continue
        
        return self.batch_analyze(paths[:200])  # Limit to 200 processes


# ── Quick Test ────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    
    analyzer = PEAnalyzer()
    
    # Test with a known file
    if IS_WINDOWS:
        test_file = r"C:\Windows\System32\notepad.exe"
        if os.path.exists(test_file):
            result = analyzer.analyze(test_file)
            print(f"File: {result.get('filename')}")
            print(f"SHA256: {result.get('sha256')}")
            print(f"Sections: {result.get('section_count')}")
            print(f"Max Entropy: {result.get('max_entropy')}")
            print(f"Indicators: {result.get('indicator_count')}")
            print(f"Risk Score: {result.get('risk_score')}")
            print(f"Risk Level: {result.get('risk_level')}")
    else:
        print("PE Analyzer module loaded. Use analyze() method with a PE file path.")
