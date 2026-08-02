"""Pluggable Status Panel — Real-time system security posture overview."""

from __future__ import annotations

import json
import os
import platform
import socket
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False


class StatusPanel:
    """Real-time security posture overview panel.

    Displays:
    - System health (CPU, RAM, disk, uptime)
    - Last scan timestamps per tier
    - Flagged finding counts
    - API key status (DeepSeek, VT, AbuseIPDB)
    - Quick-links to launch scans

    Designed as a plug-in: accepts a `context` dict for
    integration into larger host applications.
    """

    def __init__(self, context: Optional[Dict[str, Any]] = None):
        self.context = context or {}
        self.project_root = self._resolve_root()

    def _resolve_root(self) -> Path:
        """Resolve project root from this file's location or context."""
        if "project_root" in self.context:
            return Path(self.context["project_root"])
        # ui/components/status_panel.py → 3 levels up = project root
        return Path(__file__).resolve().parent.parent.parent

    def _system_health(self) -> Dict[str, Any]:
        """Gather real-time system metrics."""
        if not HAS_PSUTIL:
            return {"status": "psutil not installed"}

        try:
            mem = psutil.virtual_memory()
            return {
                "hostname": socket.gethostname(),
                "os": platform.platform(),
                "python": platform.python_version(),
                "boot_time": datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M"),
                "cpu_percent": psutil.cpu_percent(interval=0.5),
                "cpu_count": psutil.cpu_count(logical=True),
                "memory_total_gb": round(mem.total / (1024**3), 1),
                "memory_used_gb": round(mem.used / (1024**3), 1),
                "memory_percent": mem.percent,
                "disk_usage": self._disk_info(),
                "process_count": len(list(psutil.process_iter())),
            }
        except Exception as exc:
            return {"error": str(exc)}

    def _disk_info(self) -> List[Dict[str, Any]]:
        disks = []
        if not HAS_PSUTIL:
            return disks
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                disks.append({
                    "device": part.device,
                    "mount": part.mountpoint,
                    "total_gb": round(usage.total / (1024**3), 1),
                    "free_gb": round(usage.free / (1024**3), 1),
                    "percent": usage.percent,
                })
            except Exception:
                pass
        return disks

    def _last_scan_info(self) -> Dict[str, Any]:
        """Check for last scan outputs per tier."""
        scans = {}
        for tier, dir_name in [
            ("standard", "standard_check_and_defense/cyber_defense_outputs"),
            ("agentic", "agentic_check/cyber_defense_outputs"),
            ("advanced", "advanced_check/outputs"),
        ]:
            output_dir = self.project_root / dir_name
            if output_dir.exists():
                files = sorted(output_dir.glob("*summary*.csv"), reverse=True)
                if files:
                    try:
                        df = pd.read_csv(files[0])
                        scans[tier] = {
                            "last_run": datetime.fromtimestamp(
                                files[0].stat().st_mtime
                            ).strftime("%Y-%m-%d %H:%M"),
                            "findings": df.to_dict("records") if len(df.columns) <= 5 else f"{len(df)} rows",
                        }
                    except Exception:
                        scans[tier] = {"last_run": "unparseable", "findings": "error"}
                else:
                    scans[tier] = {"last_run": "never", "findings": "—"}
            else:
                scans[tier] = {"last_run": "no output dir", "findings": "—"}
        return scans

    def _api_status(self) -> Dict[str, str]:
        """Check which API keys are configured."""
        env_path = self.project_root / "agentic_check" / ".env"
        keys = {
            "DEEPSEEK_API_KEY": "not set",
            "VIRUSTOTAL_API_KEY": "not set",
            "ABUSEIPDB_API_KEY": "not set",
            "OTX_API_KEY": "not set",
        }
        if env_path.exists():
            for line in env_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    k, _, v = line.partition("=")
                    k = k.strip()
                    if k in keys and v.strip():
                        keys[k] = "✓ configured" if len(v.strip()) > 10 else "invalid"
        return keys

    def _build_html(self, health: Dict, scans: Dict, apis: Dict) -> str:
        """Build the status panel as an HTML widget."""
        css = """
        <style>
        .acd-panel{font-family:'Segoe UI',Arial,sans-serif;background:#0d1117;color:#c9d1d9;
                   border:1px solid #30363d;border-radius:8px;padding:20px;margin:12px 0;max-width:860px}
        .acd-panel h2{color:#58a6ff;margin:0 0 12px 0;font-size:18px}
        .acd-panel h3{color:#f0883e;font-size:14px;margin:16px 0 8px 0;border-bottom:1px solid #30363d;padding-bottom:4px}
        .acd-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px}
        .acd-card{background:#161b22;border:1px solid #30363d;border-radius:6px;padding:10px}
        .acd-card .label{color:#8b949e;font-size:11px;text-transform:uppercase}
        .acd-card .value{font-size:16px;font-weight:600;margin:4px 0}
        .acd-ok{color:#3fb950}.acd-warn{color:#d29922}.acd-danger{color:#f85149}.acd-info{color:#58a6ff}
        .acd-bar{height:6px;border-radius:3px;background:#21262d;margin:4px 0;overflow:hidden}
        .acd-bar-fill{height:100%;border-radius:3px}
        .acd-table{width:100%;border-collapse:collapse;font-size:12px}
        .acd-table th{background:#161b22;color:#8b949e;text-align:left;padding:4px 8px}
        .acd-table td{padding:4px 8px;border-bottom:1px solid #21262d}
        .acd-badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:10px;font-weight:600}
        .acd-badge-ready{background:#0d4429;color:#3fb950}.acd-badge-missing{background:#3d1f1f;color:#f85149}
        </style>
        """

        # System health cards
        health_cards = ""
        if isinstance(health, dict) and "error" not in health:
            health_cards = f"""
            <div class="acd-grid">
              <div class="acd-card"><div class="label">Host</div><div class="value">{health['hostname']}</div></div>
              <div class="acd-card"><div class="label">CPU</div><div class="value">{health['cpu_percent']}%</div>
                <div class="acd-bar"><div class="acd-bar-fill" style="width:{health['cpu_percent']}%;background:#{'f85149' if health['cpu_percent'] > 80 else 'd29922' if health['cpu_percent'] > 50 else '3fb950'}"></div></div>
              </div>
              <div class="acd-card"><div class="label">RAM</div><div class="value">{health['memory_used_gb']} / {health['memory_total_gb']} GB</div>
                <div class="acd-bar"><div class="acd-bar-fill" style="width:{health['memory_percent']}%;background:#{'f85149' if health['memory_percent'] > 90 else 'd29922' if health['memory_percent'] > 70 else '3fb950'}"></div></div>
              </div>
              <div class="acd-card"><div class="label">Processes</div><div class="value">{health['process_count']}</div></div>
            </div>
            """

        # Scan status table
        scan_rows = ""
        for tier, info in scans.items():
            last = info.get("last_run", "—")
            findings = info.get("findings", "—")
            status_cls = "acd-ok" if last != "never" and last != "no output dir" else "acd-warn"
            scan_rows += f'<tr><td style="font-weight:600">{tier}</td><td class="{status_cls}">{last}</td><td>{findings}</td></tr>'

        # API badges
        api_badges = ""
        for api, status in apis.items():
            label = api.replace("_API_KEY", "")
            ready = "✓ configured" in status
            api_badges += f'<span class="acd-badge acd-badge-{"ready" if ready else "missing"}">{label}: {"OK" if ready else "—"}</span> '

        return f"""{css}
        <div class="acd-panel">
          <h2>🛡️ ActiveCyberDefense Status</h2>
          <p style="color:#8b949e;font-size:12px;margin:0 0 16px 0">
            {health.get('os', 'Unknown')} &nbsp;|&nbsp; Boot: {health.get('boot_time', '—')}
            &nbsp;|&nbsp; Plug-in mode: {self.context.get('mode', 'standalone')}
          </p>
          {health_cards}
          <h3>📊 Last Scan Results</h3>
          <table class="acd-table">
            <tr><th>Tier</th><th>Last Run</th><th>Findings</th></tr>
            {scan_rows}
          </table>
          <h3>🔑 API Keys</h3>
          <p>{api_badges}</p>
          <p style="color:#8b949e;font-size:10px;margin-top:12px">
            ActiveCyberDefense UI v0.2 &nbsp;|&nbsp; {datetime.now().strftime('%Y-%m-%d %H:%M')}
          </p>
        </div>
        """

    def render(self) -> None:
        """Render the status panel. Works in Jupyter, or as an HTML string."""
        from IPython.display import display, HTML
        health = self._system_health()
        scans = self._last_scan_info()
        apis = self._api_status()
        html = self._build_html(health, scans, apis)
        display(HTML(html))

    def to_html(self) -> str:
        """Return raw HTML for embedding in external applications."""
        health = self._system_health()
        scans = self._last_scan_info()
        apis = self._api_status()
        return self._build_html(health, scans, apis)

    def to_dict(self) -> Dict[str, Any]:
        """Return structured JSON for programmatic consumption."""
        return {
            "health": self._system_health(),
            "scans": self._last_scan_info(),
            "apis": self._api_status(),
            "context": self.context,
        }
