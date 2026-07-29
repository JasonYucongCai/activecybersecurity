"""Pluggable Tier Launcher — One-click launch for any analysis tier."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional


class TierLauncher:
    """Launch any of the three analysis tiers from a unified panel.

    Designed as a plug-in: accepts a `context` dict with
    project root path and UI mode.
    """

    def __init__(self, context: Optional[Dict[str, Any]] = None):
        self.context = context or {}
        self.project_root = Path(self.context["project_root"]) if "project_root" in self.context else Path(__file__).resolve().parent.parent.parent

    def _notebook_path(self, tier: str) -> Optional[Path]:
        """Resolve notebook path for a tier."""
        paths = {
            "standard": self.project_root / "standard_check_and_defense" / "ActiveCybersecurity_Defense_Check.ipynb",
            "agentic": self.project_root / "agentic_check" / "DeepSecurity_Baseline_Analysis.ipynb",
            "advanced": self.project_root / "advanced_check" / "Advanced_ActiveCyber_Defense.ipynb",
        }
        p = paths.get(tier)
        return p if p and p.exists() else None

    def _tier_info(self) -> List[Dict[str, Any]]:
        """Get metadata about each tier."""
        tiers = []
        for tier_id, name, desc, icon in [
            ("standard", "Standard Check", "Quick 5-layer hygiene — ~2 min", "🛡️"),
            ("agentic", "Agentic Check", "7-layer audit + orchestrator — ~5 min", "🤖"),
            ("advanced", "Advanced Check", "AI + forensics + threat intel — ~10 min", "🚀"),
        ]:
            nb = self._notebook_path(tier_id)
            tiers.append({
                "id": tier_id,
                "name": name,
                "description": desc,
                "icon": icon,
                "available": nb is not None,
                "path": str(nb) if nb else None,
            })
        return tiers

    def launch(self, tier: str) -> Dict[str, Any]:
        """Launch a tier notebook in Jupyter.

        Returns a dict with status — the notebook opens in a new browser tab.
        """
        nb_path = self._notebook_path(tier)
        if not nb_path:
            return {"status": "not_found", "tier": tier}

        try:
            subprocess.Popen(
                [sys.executable, "-m", "jupyter", "notebook", str(nb_path)],
                cwd=str(nb_path.parent),
            )
            return {"status": "launched", "tier": tier, "path": str(nb_path)}
        except Exception as exc:
            return {"status": "error", "tier": tier, "error": str(exc)}

    def _build_html(self) -> str:
        """Build the launcher panel as an HTML widget with buttons."""
        tiers = self._tier_info()

        tier_cards = ""
        for t in tiers:
            color = {"standard": "#58a6ff", "agentic": "#f0883e", "advanced": "#3fb950"}.get(t["id"], "#8b949e")
            status = "✅ Available" if t["available"] else "❌ Missing notebook"
            status_cls = "acd-ok" if t["available"] else "acd-danger"
            tier_cards += f"""
            <div class="acd-tier-card" onclick="window.open('{t['path'] or '#'}','_blank')" 
                 style="cursor:{'pointer' if t['available'] else 'not-allowed'};opacity:{'1' if t['available'] else '0.5'}">
              <div class="acd-tier-icon">{t['icon']}</div>
              <div class="acd-tier-name" style="color:{color}">{t['name']}</div>
              <div class="acd-tier-desc">{t['description']}</div>
              <div class="acd-tier-status {status_cls}">{status}</div>
            </div>
            """

        return f"""
        <style>
        .acd-launcher{{font-family:'Segoe UI',Arial,sans-serif;background:#0d1117;color:#c9d1d9;
                      border:1px solid #30363d;border-radius:8px;padding:20px;margin:12px 0;max-width:860px}}
        .acd-launcher h2{{color:#58a6ff;margin:0 0 8px 0;font-size:18px}}
        .acd-launcher .subtitle{{color:#8b949e;font-size:12px;margin-bottom:16px}}
        .acd-tier-grid{{display:flex;gap:12px;flex-wrap:wrap}}
        .acd-tier-card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;
                        flex:1;min-width:220px;transition:border-color 0.2s}}
        .acd-tier-card:hover{{border-color:#58a6ff}}
        .acd-tier-icon{{font-size:28px;margin-bottom:8px}}
        .acd-tier-name{{font-size:15px;font-weight:600;margin-bottom:6px}}
        .acd-tier-desc{{font-size:12px;color:#8b949e;margin-bottom:10px}}
        .acd-tier-status{{font-size:11px;font-weight:600}}
        .acd-ok{{color:#3fb950}}.acd-danger{{color:#f85149}}
        </style>
        <div class="acd-launcher">
          <h2>⚡ Launch Analysis</h2>
          <p class="subtitle">Click a tier to open its notebook. Standard = quick scan, Agentic = orchestrator, Advanced = forensics.</p>
          <div class="acd-tier-grid">
            {tier_cards}
          </div>
        </div>
        """

    def render(self) -> None:
        """Render the launcher panel."""
        from IPython.display import display, HTML
        display(HTML(self._build_html()))

    def to_html(self) -> str:
        """Return raw HTML for embedding."""
        return self._build_html()
