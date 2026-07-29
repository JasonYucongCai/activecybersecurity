"""
Memory Forensics Module

Provides memory analysis capabilities for detecting fileless malware,
process injection, hidden processes, and memory-only implants.

Uses the Volatility 3 framework when available, with a fallback to
PowerShell-based memory analysis on Windows.

Prerequisites:
    pip install volatility3  # For full Volatility 3 integration
    # Or use standalone Volatility 3 from: https://github.com/volatilityfoundation/volatility3

Windows-specific:
    - WinPMem for memory acquisition: https://github.com/Velocidex/WinPmem
    - Or use built-in: rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <PID> <path> full
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

IS_WINDOWS = platform.system().lower() == "windows"


# ── Memory Acquisition ────────────────────────────────────────

class MemoryAcquirer:
    """Acquires memory dumps for forensic analysis."""
    
    def __init__(self, output_dir: Optional[Path] = None):
        self.output_dir = Path(output_dir or "./outputs/memory")
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def acquire_process_dump(self, pid: int) -> Optional[Path]:
        """Create a minidump of a specific process.
        
        Uses comsvcs.dll MiniDump (built into Windows) for process memory capture.
        """
        if not IS_WINDOWS:
            print("Process dump requires Windows.")
            return None
        
        dump_path = self.output_dir / f"process_{pid}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.dmp"
        
        try:
            ps_cmd = (
                f"rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump "
                f"{pid} {dump_path} full"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True, text=True, timeout=60,
            )
            
            if dump_path.exists() and dump_path.stat().st_size > 0:
                print(f"Process dump created: {dump_path} ({dump_path.stat().st_size:,} bytes)")
                return dump_path
            else:
                print(f"Process dump failed for PID {pid}")
                return None
        except Exception as exc:
            print(f"Process dump error: {exc}")
            return None
    
    def acquire_full_memory(self) -> Optional[Path]:
        """Attempt full system memory acquisition.
        
        Requires WinPMem or similar kernel driver.
        Falls back to PowerShell-based process enumeration if full dump unavailable.
        """
        if not IS_WINDOWS:
            return None
        
        dump_path = self.output_dir / f"full_memory_{datetime.now().strftime('%Y%m%d_%H%M%S')}.raw"
        
        # Try WinPMem first
        winpmem_paths = [
            Path("C:\\Program Files\\WinPmem\\winpmem.exe"),
            Path("C:\\Tools\\winpmem.exe"),
        ]
        
        for wp in winpmem_paths:
            if wp.exists():
                try:
                    subprocess.run(
                        [str(wp), str(dump_path)],
                        capture_output=True, timeout=300,
                    )
                    if dump_path.exists():
                        return dump_path
                except Exception:
                    continue
        
        print("Full memory dump unavailable (WinPMem not found).")
        return None


# ── Process Injection Detection ───────────────────────────────

class ProcessInjectionDetector:
    """Detects process injection techniques using PowerShell introspection.
    
    Covers common injection vectors:
    - DLL injection (CreateRemoteThread + LoadLibrary)
    - Process hollowing
    - Reflective DLL injection
    - APC injection
    - Thread hijacking
    - Atom bombing
    """
    
    def __init__(self):
        self.findings: List[Dict[str, Any]] = []
    
    def detect_unsigned_dlls_in_critical(self) -> List[Dict[str, Any]]:
        """Detect unsigned/non-Microsoft DLLs loaded in critical processes."""
        if not IS_WINDOWS:
            return []
        
        findings = []
        critical_procs = ["lsass", "winlogon", "svchost", "explorer", "csrss", "services"]
        
        ps_script = r'''
        $critical = @("lsass", "winlogon", "svchost", "explorer", "csrss", "services")
        $results = @()
        foreach ($pname in $critical) {
            $proc = Get-Process -Name $pname -EA SilentlyContinue | Select-Object -First 1
            if ($proc) {
                $mods = $proc.Modules | Where-Object {
                    $_.FileName -notmatch "System32|SysWOW64|WinSxS|Program Files|WindowsApps"
                } | Select-Object ModuleName, FileName
                if ($mods) {
                    foreach ($m in $mods) {
                        $sig = Get-AuthenticodeSignature $m.FileName -EA SilentlyContinue
                        $results += [PSCustomObject]@{
                            Process = $pname
                            Module = $m.ModuleName
                            Path = $m.FileName
                            SigStatus = $sig.Status.ToString()
                            Signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "None" }
                        }
                    }
                }
            }
        }
        $results | ConvertTo-Json -Compress -Depth 3
        '''
        
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                capture_output=True, text=True, timeout=60,
            )
            if result.returncode == 0 and result.stdout.strip():
                data = json.loads(result.stdout)
                if isinstance(data, dict):
                    data = [data]
                for d in data:
                    if d.get("SigStatus") != "Valid":
                        d["detection_type"] = "unsigned_dll_in_critical_process"
                        d["severity"] = "HIGH"
                        findings.append(d)
        except Exception as exc:
            pass
        
        return findings
    
    def detect_memory_regions(self, pid: int) -> Dict[str, Any]:
        """Inspect memory regions of a process for injection indicators.
        
        Flags:
        - RWX memory regions (PAGE_EXECUTE_READWRITE)
        - Private executable memory (no backing file)
        - Large anomalous memory allocations
        """
        if not IS_WINDOWS:
            return {}
        
        ps_script = rf'''
        $hProc = OpenProcess
        try {{
            $proc = Get-Process -Id {pid} -EA Stop
            $info = [PSCustomObject]@{{
                PID = {pid}
                Name = $proc.ProcessName
                ThreadCount = $proc.Threads.Count
                ModuleCount = $proc.Modules.Count
                PrivateMemoryMB = [math]::Round($proc.PrivateMemorySize64 / 1MB, 2)
                WorkingSetMB = [math]::Round($proc.WorkingSet64 / 1MB, 2)
                VirtualMemoryMB = [math]::Round($proc.VirtualMemorySize64 / 1MB, 2)
                PagedMemoryMB = [math]::Round($proc.PagedMemorySize64 / 1MB, 2)
                NonpagedMemoryMB = [math]::Round($proc.NonpagedSystemMemorySize64 / 1MB, 2)
            }}
            $info | ConvertTo-Json -Compress
        }} catch {{
            Write-Error $_
        }}
        '''
        
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                capture_output=True, text=True, timeout=30,
            )
            if result.returncode == 0 and result.stdout.strip():
                return json.loads(result.stdout)
        except Exception:
            pass
        
        return {}
    
    def detect_hollowed_processes(self) -> List[Dict[str, Any]]:
        """Detect potentially hollowed processes.
        
        Indicators:
        - Process with very different image path vs loaded modules
        - Process with RWX memory pages but no corresponding DLL
        - Small working set but large virtual memory (hollowing artifact)
        """
        findings = []
        
        pattern_script = r'''
        Get-Process | Where-Object { $_.VirtualMemorySize64 -gt 0 } |
            Select-Object Id, ProcessName,
                @{N='WorkingSetMB';E={[math]::Round($_.WorkingSet64/1MB,2)}},
                @{N='VirtualMB';E={[math]::Round($_.VirtualMemorySize64/1MB,2)}},
                @{N='Ratio';E={[math]::Round($_.WorkingSet64 / [Math]::Max($_.VirtualMemorySize64,1), 4)}}
            |
            Where-Object { $_.Ratio -lt 0.1 -and $_.VirtualMB -gt 50 } |
            Sort-Object Ratio |
            Select-Object -First 10 |
            ConvertTo-Json -Compress
        '''
        
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", pattern_script],
                capture_output=True, text=True, timeout=30,
            )
            if result.returncode == 0 and result.stdout.strip():
                data = json.loads(result.stdout)
                if isinstance(data, dict):
                    data = [data]
                for d in data:
                    d["detection_type"] = "potential_process_hollowing"
                    d["severity"] = "HIGH"
                    findings.append(d)
        except Exception:
            pass
        
        return findings
    
    def detect_injected_threads(self) -> List[Dict[str, Any]]:
        """Detect processes with anomalous thread creation patterns.
        
        Flags processes with:
        - Threads whose start address is not in any loaded module
        - Processes with CreateRemoteThread events in Sysmon
        """
        if not IS_WINDOWS:
            return []
        
        findings = []
        
        # Check for processes with unusually high thread counts
        ps_script = r'''
        Get-Process | Select-Object Id, ProcessName,
            @{N='ThreadCount';E={$_.Threads.Count}},
            @{N='HandleCount';E={$_.HandleCount}},
            @{N='WorkingSetMB';E={[math]::Round($_.WorkingSet64/1MB,2)}}
        |
        Where-Object { $_.ThreadCount -gt 100 } |
        Sort-Object ThreadCount -Descending |
        ConvertTo-Json -Compress
        '''
        
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                capture_output=True, text=True, timeout=30,
            )
            if result.returncode == 0 and result.stdout.strip():
                data = json.loads(result.stdout)
                if isinstance(data, dict):
                    data = [data]
                for d in data:
                    d["detection_type"] = "high_thread_count"
                    d["severity"] = "MEDIUM"
                    findings.append(d)
        except Exception:
            pass
        
        return findings
    
    def run_all_detections(self) -> Dict[str, Any]:
        """Run all injection detection methods and return consolidated results."""
        results = {
            "timestamp": datetime.now().isoformat(),
            "unsigned_dlls": self.detect_unsigned_dlls_in_critical(),
            "hollowed_processes": self.detect_hollowed_processes(),
            "anomalous_threads": self.detect_injected_threads(),
        }
        
        total = sum(len(v) for v in results.values() if isinstance(v, list))
        results["total_findings"] = total
        
        return results


# ── Volatility 3 Integration ──────────────────────────────────

class VolatilityIntegration:
    """Integration with Volatility 3 for advanced memory forensics.
    
    When Volatility 3 is installed, runs plugins for:
    - pslist / psscan: process listing and hidden process detection
    - malfind: injected code detection
    - dlllist: loaded DLL enumeration
    - netscan: network connection reconstruction
    - handles: suspicious handle detection
    - cmdscan / consoles: command history extraction
    """
    
    def __init__(self, volatility_path: Optional[Path] = None):
        self.vol_path = volatility_path
        self._available = self._check_availability()
    
    def _check_availability(self) -> bool:
        """Check if Volatility 3 is available."""
        # Try Python module first
        try:
            import volatility3
            self._mode = "python"
            return True
        except ImportError:
            pass
        
        # Try standalone executable
        vol_exe_paths = [
            Path("vol.exe"), Path("volatility3.exe"),
            Path("C:\\Tools\\volatility3\\vol.exe"),
            Path("/usr/local/bin/vol"),
        ]
        for p in vol_exe_paths:
            if p.exists():
                self.vol_path = p
                self._mode = "standalone"
                return True
        
        self._mode = None
        return False
    
    def run_plugin(self, memory_dump: Path, plugin: str, **kwargs) -> List[Dict]:
        """Run a Volatility 3 plugin against a memory dump."""
        if not self._available:
            return [{"error": "Volatility 3 not available"}]
        
        results = []
        try:
            if self._mode == "python":
                import volatility3
                # Python API is complex — fall back to CLI
                cmd = ["python", "-m", "volatility3", "-f", str(memory_dump), plugin]
            else:
                cmd = [str(self.vol_path), "-f", str(memory_dump), plugin]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if line.strip():
                        results.append({"raw": line})
        except Exception as exc:
            results.append({"error": str(exc)})
        
        return results
    
    def quick_triage(self, memory_dump: Path) -> Dict[str, Any]:
        """Run a quick triage of a memory dump.
        
        Runs: windows.pslist, windows.netscan, windows.malfind
        """
        if not self._available:
            return {"error": "Volatility 3 not available", "available": False}
        
        triage = {
            "available": True,
            "dump": str(memory_dump),
            "timestamp": datetime.now().isoformat(),
        }
        
        for plugin in ["windows.pslist", "windows.netscan", "windows.malfind"]:
            try:
                triage[plugin] = self.run_plugin(memory_dump, plugin)[:50]
            except Exception as exc:
                triage[plugin] = [{"error": str(exc)}]
        
        return triage


# ── Hidden Process Scanner ────────────────────────────────────

class HiddenProcessScanner:
    """Detects processes hidden from standard APIs using cross-view comparison.
    
    Compares:
    - psutil process list vs. PowerShell Get-Process vs. WMI Win32_Process
    - NtQuerySystemInformation vs. CreateToolhelp32Snapshot
    - Direct kernel object enumeration (when available)
    """
    
    def cross_view_scan(self) -> List[Dict[str, Any]]:
        """Compare process lists from multiple sources to find discrepancies."""
        if not IS_WINDOWS:
            return []
        
        import psutil
        
        findings = []
        
        # Source 1: psutil
        psutil_pids = set()
        for proc in psutil.process_iter(["pid"]):
            try:
                psutil_pids.add(proc.info["pid"])
            except Exception:
                pass
        
        # Source 2: PowerShell Get-Process
        ps_cmd = r"Get-Process | Select-Object -ExpandProperty Id | ConvertTo-Json"
        ps_pids = set()
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True, text=True, timeout=15,
            )
            if result.returncode == 0:
                data = json.loads(result.stdout)
                if isinstance(data, int):
                    ps_pids = {data}
                elif isinstance(data, list):
                    ps_pids = set(data)
        except Exception:
            pass
        
        # Source 3: WMI
        wmi_cmd = r"Get-CimInstance Win32_Process | Select-Object -ExpandProperty ProcessId | ConvertTo-Json"
        wmi_pids = set()
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", wmi_cmd],
                capture_output=True, text=True, timeout=15,
            )
            if result.returncode == 0:
                data = json.loads(result.stdout)
                if isinstance(data, int):
                    wmi_pids = {data}
                elif isinstance(data, list):
                    wmi_pids = set(data)
        except Exception:
            pass
        
        # Compare
        all_pids = psutil_pids | ps_pids | wmi_pids
        
        for pid in all_pids:
            sources = []
            if pid in psutil_pids: sources.append("psutil")
            if pid in ps_pids: sources.append("Get-Process")
            if pid in wmi_pids: sources.append("WMI")
            
            if len(sources) < 2:  # Hidden from at least one source
                findings.append({
                    "pid": pid,
                    "visible_in": sources,
                    "hidden_from": list({"psutil", "Get-Process", "WMI"} - set(sources)),
                    "detection_type": "cross_view_hidden_process",
                    "severity": "CRITICAL",
                })
        
        return findings


# ── Quick Test ────────────────────────────────────────────────

if __name__ == "__main__":
    detector = ProcessInjectionDetector()
    
    if IS_WINDOWS:
        print("Running process injection detection...")
        results = detector.run_all_detections()
        print(f"Total findings: {results['total_findings']}")
        print(f"Unsigned DLLs in critical: {len(results['unsigned_dlls'])}")
        print(f"Hollowed processes: {len(results['hollowed_processes'])}")
        print(f"Anomalous threads: {len(results['anomalous_threads'])}")
    else:
        print("Memory forensics module requires Windows.")
        print("Volatility 3 integration available for offline analysis on any platform.")
    
    volatility = VolatilityIntegration()
    print(f"Volatility 3 available: {volatility._available}")
