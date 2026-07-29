"""
Event Tracing for Windows (ETW) Consumer Module

ETW is the modern kernel-level telemetry source for Windows, providing
real-time events for process creation, thread creation, image loading,
network connections, and registry modifications.

This module uses Python to interact with ETW trace sessions.
When running on Windows, it leverages the built-in ETW infrastructure.
On non-Windows, it parses previously-captured ETL files.

Requirements (Windows):
    pip install pywintrace  # or use subprocess + logman

References:
    - https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing
    - Sysinternals SilkETW / KrabsETW for advanced scenarios
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

IS_WINDOWS = platform.system().lower() == "windows"

# ── ETW Providers ─────────────────────────────────────────────

# Key ETW providers for security monitoring
SECURITY_PROVIDERS = {
    "Microsoft-Windows-Kernel-Process": "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",
    "Microsoft-Windows-Kernel-File": "{EDD08927-9CC4-4E65-B970-C2560FB5C289}",
    "Microsoft-Windows-Kernel-Network": "{7DD42A49-5329-4832-8DFD-43D979153A88}",
    "Microsoft-Windows-Kernel-Registry": "{70EB4F03-C1DE-4F73-A051-33D13D5413BD}",
    "Microsoft-Windows-Threat-Intelligence": "{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}",
    "Microsoft-Windows-Sysmon": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
    "Microsoft-Windows-PowerShell": "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}",
    "Microsoft-Windows-DNS-Client": "{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}",
    "Microsoft-Windows-WinINet": "{43D1A55C-76D6-4F7E-995C-64C711E5CAFE}",
}

# Event ID mapping for key security events
KEY_EVENT_IDS = {
    1: "ProcessCreate",       # Sysmon / Kernel-Process
    2: "FileCreateTime",      # Sysmon
    3: "NetworkConnect",      # Sysmon / Kernel-Network
    5: "ProcessTerminate",    # Sysmon
    7: "ImageLoad",           # Sysmon (DLL loaded)
    8: "CreateRemoteThread",  # Sysmon
    10: "ProcessAccess",      # Sysmon
    11: "FileCreate",         # Sysmon
    12: "RegistryEvent",      # Sysmon (Object create/delete)
    13: "RegistrySetValue",   # Sysmon
    14: "RegistryRename",     # Sysmon
    22: "DNSEvent",           # Sysmon
    25: "ProcessTampering",   # Sysmon
}


class ETWConsumer:
    """ETW trace consumer for real-time and offline security event collection.
    
    On Windows, creates a trace session using logman/netsh.
    On other platforms, parses offline ETL files.
    """
    
    def __init__(self, output_dir: Optional[Path] = None):
        self.output_dir = Path(output_dir or "./outputs")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._session_name = "ActiveCyberDefense_ETW"
        self._is_running = False
        self._event_handlers: Dict[str, List[Callable]] = {}
        self._event_count = 0
    
    # ── Session Management ────────────────────────────────────
    
    def start_trace(
        self,
        providers: Optional[List[str]] = None,
        keywords: str = "0xFFFFFFFFFFFFFFFF",
    ) -> bool:
        """Start a real-time ETW trace session.
        
        Uses logman to create the trace and tracerpt for parsing.
        """
        if not IS_WINDOWS:
            print("ETW tracing requires Windows.")
            return False
        
        if self._is_running:
            print("ETW session already running.")
            return False
        
        provider_list = providers or list(SECURITY_PROVIDERS.keys())
        etl_path = self.output_dir / f"etw_trace_{datetime.now().strftime('%Y%m%d_%H%M%S')}.etl"
        
        try:
            # Stop any existing session
            subprocess.run(
                ["logman", "stop", self._session_name, "-ets"],
                capture_output=True, timeout=10,
            )
            
            # Create new trace session
            cmd = [
                "logman", "create", "trace", self._session_name,
                "-o", str(etl_path),
                "-p", f'"{provider_list[0]}"',  # Start with first provider
                "-ets",
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode != 0:
                print(f"logman create failed: {result.stderr[:200]}")
                return False
            
            self._is_running = True
            print(f"ETW trace started. ETL: {etl_path}")
            print(f"Session: {self._session_name}, Provider: {provider_list[0]}")
            return True
            
        except Exception as exc:
            print(f"ETW trace start failed: {exc}")
            return False
    
    def stop_trace(self) -> Optional[Path]:
        """Stop the ETW trace session and return the ETL file path."""
        if not self._is_running:
            return None
        
        try:
            result = subprocess.run(
                ["logman", "stop", self._session_name, "-ets"],
                capture_output=True, text=True, timeout=30,
            )
            self._is_running = False
            
            # Find the latest ETL file
            etl_files = sorted(
                self.output_dir.glob("etw_trace_*.etl"),
                key=lambda p: p.stat().st_mtime, reverse=True,
            )
            if etl_files:
                print(f"ETW trace stopped. ETL: {etl_files[0]}")
                return etl_files[0]
        except Exception as exc:
            print(f"ETW trace stop failed: {exc}")
        
        return None
    
    # ── ETL Parsing ───────────────────────────────────────────
    
    def parse_etl_file(self, etl_path: Path) -> List[Dict[str, Any]]:
        """Parse an ETL file into structured events.
        
        Uses tracerpt (built-in Windows tool) to convert ETL → CSV/XML.
        """
        events: List[Dict[str, Any]] = []
        
        if not etl_path.exists():
            print(f"ETL file not found: {etl_path}")
            return events
        
        # Use tracerpt for conversion
        output_base = self.output_dir / etl_path.stem
        
        try:
            result = subprocess.run(
                ["tracerpt", str(etl_path), "-o", f"{output_base}.csv",
                 "-of", "CSV", "-summary", f"{output_base}_summary.txt"],
                capture_output=True, text=True, timeout=120,
            )
            
            csv_path = Path(f"{output_base}.csv")
            if csv_path.exists():
                import csv
                with csv_path.open("r", encoding="utf-8-sig") as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        event = {
                            "timestamp": row.get("Time Created", ""),
                            "event_id": row.get("Event ID", ""),
                            "provider": row.get("Provider Name", ""),
                            "task": row.get("Task Name", ""),
                            "message": row.get("Message", "")[:500],
                        }
                        events.append(event)
        except Exception as exc:
            print(f"tracerpt parsing failed: {exc}")
        
        return events
    
    # ── Real-Time Event Collection (via PowerShell) ───────────
    
    def collect_live_events(
        self, duration_seconds: int = 30, max_events: int = 100
    ) -> List[Dict[str, Any]]:
        """Collect live events using PowerShell Get-WinEvent.
        
        This is a simpler alternative to full ETW trace sessions,
        useful for quick sampling of recent security-relevant events.
        """
        events: List[Dict[str, Any]] = []
        
        if not IS_WINDOWS:
            return events
        
        # Key channels for security monitoring
        channels = [
            ("Security", [4688, 4624, 4625, 4672, 4697, 4720, 5156, 5158]),
            ("Microsoft-Windows-PowerShell/Operational", [4104, 4105, 4106]),
            ("Microsoft-Windows-Sysmon/Operational", [1, 3, 7, 8, 10, 11, 22]),
            ("Microsoft-Windows-Windows Defender/Operational", [1116, 1117, 5001]),
        ]
        
        for channel, event_ids in channels:
            try:
                id_filter = ",".join(str(eid) for eid in event_ids)
                ps_cmd = (
                    f"Get-WinEvent -FilterHashtable @{{LogName='{channel}'; "
                    f"Id=@({id_filter}); StartTime=(Get-Date).AddDays(-1)}} "
                    f"-MaxEvents {max_events // len(channels)} "
                    f"-ErrorAction SilentlyContinue | "
                    f"Select-Object TimeCreated,Id,ProviderName,Message | "
                    f"ConvertTo-Json -Compress"
                )
                
                result = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps_cmd],
                    capture_output=True, text=True, timeout=30,
                )
                
                if result.returncode == 0 and result.stdout.strip():
                    try:
                        data = json.loads(result.stdout)
                        if isinstance(data, dict):
                            data = [data]
                        for entry in data:
                            entry["channel"] = channel
                            events.append(entry)
                    except json.JSONDecodeError:
                        pass
            except Exception:
                continue
        
        self._event_count += len(events)
        return events
    
    # ── Event Filtering & Analysis ────────────────────────────
    
    def filter_by_process_creation(self, events: List[Dict]) -> List[Dict]:
        """Extract process creation events (Event ID 4688 / Sysmon 1)."""
        return [e for e in events if str(e.get("event_id", e.get("Id", ""))) in ("4688", "1")]
    
    def filter_by_network_connection(self, events: List[Dict]) -> List[Dict]:
        """Extract network connection events."""
        return [e for e in events if str(e.get("event_id", e.get("Id", ""))) in ("5156", "3")]
    
    def filter_by_image_load(self, events: List[Dict]) -> List[Dict]:
        """Extract DLL/image load events (Sysmon 7)."""
        return [e for e in events if str(e.get("event_id", e.get("Id", ""))) == "7"]
    
    def flag_suspicious_events(self, events: List[Dict]) -> List[Dict]:
        """Flag events with suspicious characteristics."""
        flagged = []
        suspicious_keywords = [
            "mimikatz", "procdump", "lsass", "credential", "dump",
            "encodedcommand", "frombase64string", "downloadstring",
            "iex ", "invoke-expression", "hidden", "bypass",
        ]
        
        for event in events:
            message = str(event.get("message", event.get("Message", ""))).lower()
            for keyword in suspicious_keywords:
                if keyword in message:
                    event["suspicious_flag"] = keyword
                    flagged.append(event)
                    break
        
        return flagged


# ── Sysmon Log Parser ─────────────────────────────────────────

class SysmonParser:
    """Parser for Sysmon event logs, extracting structured fields.
    
    Sysmon (System Monitor) is a Windows system service and device driver
    that logs system activity to the Windows event log. It provides detailed
    information about process creations, network connections, and changes to
    file creation time.
    """
    
    def parse_process_creation(self, event: Dict) -> Dict[str, Any]:
        """Parse a Sysmon Event ID 1 (Process Creation) into structured data."""
        message = event.get("message", event.get("Message", ""))
        
        fields = {}
        # Common Sysmon field extraction patterns
        field_patterns = {
            "process_id": r"ProcessId:\s*(\d+)",
            "image": r"Image:\s*(.+?)(?:\r?\n|$)",
            "command_line": r"CommandLine:\s*(.+?)(?:\r?\n|$)",
            "user": r"User:\s*(.+?)(?:\r?\n|$)",
            "parent_process_id": r"ParentProcessId:\s*(\d+)",
            "parent_image": r"ParentImage:\s*(.+?)(?:\r?\n|$)",
            "hashes": r"Hashes:\s*(.+?)(?:\r?\n|$)",
            "integrity_level": r"IntegrityLevel:\s*(.+?)(?:\r?\n|$)",
            "utc_time": r"UtcTime:\s*(.+?)(?:\r?\n|$)",
        }
        
        import re
        for field, pattern in field_patterns.items():
            match = re.search(pattern, message)
            if match:
                fields[field] = match.group(1).strip()
        
        return fields
    
    def parse_network_connection(self, event: Dict) -> Dict[str, Any]:
        """Parse a Sysmon Event ID 3 (Network Connection)."""
        message = event.get("message", event.get("Message", ""))
        import re
        
        fields = {}
        patterns = {
            "process_id": r"ProcessId:\s*(\d+)",
            "image": r"Image:\s*(.+?)(?:\r?\n|$)",
            "source_ip": r"SourceIp:\s*(.+?)(?:\r?\n|$)",
            "source_port": r"SourcePort:\s*(\d+)",
            "destination_ip": r"DestinationIp:\s*(.+?)(?:\r?\n|$)",
            "destination_port": r"DestinationPort:\s*(\d+)",
            "protocol": r"Protocol:\s*(.+?)(?:\r?\n|$)",
        }
        
        for field, pattern in patterns.items():
            match = re.search(pattern, message)
            if match:
                fields[field] = match.group(1).strip()
        
        return fields


# ── Quick Test ────────────────────────────────────────────────

if __name__ == "__main__":
    consumer = ETWConsumer()
    if IS_WINDOWS:
        print("Collecting live security events (last 24h)...")
        events = consumer.collect_live_events(duration_seconds=10, max_events=50)
        print(f"Collected {len(events)} events")
        
        process_events = consumer.filter_by_process_creation(events)
        print(f"Process creation events: {len(process_events)}")
        
        suspicious = consumer.flag_suspicious_events(events)
        print(f"Suspicious events: {len(suspicious)}")
    else:
        print("ETW module requires Windows. Module loaded for offline ETL parsing.")
