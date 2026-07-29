""".env Configuration Viewer & Validator."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Optional


class ConfigEditor:
    """View and validate the .env configuration.

    Shows which keys are set, validates DeepSeek API key format,
    and provides quick-set instructions.
    """

    def __init__(self, context: Optional[Dict[str, Any]] = None):
        self.context = context or {}
        self.project_root = Path(self.context["project_root"]) if "project_root" in self.context else Path(__file__).resolve().parent.parent.parent
        self.env_path = self.project_root / "agentic_check" / ".env"

    def _parse_env(self) -> Dict[str, Any]:
        """Parse .env into a structured dict."""
        result: Dict[str, Any] = {"path": str(self.env_path), "exists": self.env_path.exists(), "keys": {}}
        if not self.env_path.exists():
            return result

        for line in self.env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip().strip('"').strip("'")
            if not key:
                continue

            # Determine status
            if not value or value in ("", "sk-your-key-here"):
                status = "missing"
            elif key == "DEEPSEEK_API_KEY" and not value.startswith("sk-"):
                status = "invalid_format"
            elif key == "DEEPSEEK_MAX_TOKENS":
                try:
                    v = int(value)
                    status = "valid" if 1 <= v <= 384000 else "out_of_range"
                except ValueError:
                    status = "invalid_format"
            else:
                status = "valid"

            result["keys"][key] = {
                "value": value[:8] + "..." if status == "valid" and len(value) > 12 else value,
                "status": status,
            }

        # Also check environment (os.environ fallback)
        for key in ("DEEPSEEK_API_KEY", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY"):
            env_val = os.getenv(key, "")
            if env_val and key not in result["keys"]:
                result["keys"][key] = {"value": env_val[:8] + "...", "status": "valid", "source": "environment"}

        return result

    def _build_html(self) -> str:
        data = self._parse_env()
        css = """
        <style>
        .acd-config{font-family:'Segoe UI',Arial,sans-serif;background:#0d1117;color:#c9d1d9;
                    border:1px solid #30363d;border-radius:8px;padding:20px;margin:12px 0;max-width:860px}
        .acd-config h2{color:#58a6ff;margin:0 0 8px 0;font-size:18px}
        .acd-config .env-path{color:#8b949e;font-size:11px;font-family:monospace;margin-bottom:16px}
        .acd-config-row{display:flex;justify-content:space-between;padding:6px 8px;
                         border-bottom:1px solid #21262d;font-size:13px}
        .acd-config-key{font-weight:600;font-family:monospace}
        .acd-config-val{color:#8b949e;font-family:monospace}
        .acd-badge-set{color:#3fb950}.acd-badge-missing{color:#f85149}.acd-badge-warn{color:#d29922}
        </style>
        """

        rows = ""
        for key, info in data.get("keys", {}).items():
            status = info["status"]
            badge = {"valid": "✓ set", "missing": "✗ missing", "invalid_format": "⚠ bad format", "out_of_range": "⚠ bad range"}.get(status, "?")
            badge_cls = {"valid": "acd-badge-set", "missing": "acd-badge-missing", "invalid_format": "acd-badge-warn", "out_of_range": "acd-badge-warn"}.get(status, "")
            rows += f'<div class="acd-config-row"><span class="acd-config-key">{key}</span><span class="acd-config-val">{info["value"]}</span><span class="{badge_cls}">{badge}</span></div>'

        env_status = "✅ Found" if data["exists"] else "❌ Not found"
        return f"""{css}
        <div class="acd-config">
          <h2>⚙️ Configuration</h2>
          <div class="env-path">{data['path']} — {env_status}</div>
          {rows}
          <p style="color:#8b949e;font-size:11px;margin-top:12px">
            Edit <code>agentic_check/.env</code> to configure API keys.
          </p>
        </div>
        """

    def render(self) -> None:
        from IPython.display import display, HTML
        display(HTML(self._build_html()))

    def to_html(self) -> str:
        return self._build_html()

    def to_dict(self) -> Dict[str, Any]:
        return self._parse_env()
