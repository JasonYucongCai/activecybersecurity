"""Past Run Report Browser — View historical scan results."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd


class ReportViewer:
    """Browse and display past run outputs from all three tiers."""

    def __init__(self, context: Optional[Dict[str, Any]] = None):
        self.context = context or {}
        self.project_root = Path(self.context["project_root"]) if "project_root" in self.context else Path(__file__).resolve().parent.parent.parent

    def _scan_outputs(self) -> Dict[str, List[Dict[str, Any]]]:
        """Discover all past run outputs."""
        reports: Dict[str, List[Dict[str, Any]]] = {}
        dirs = {
            "standard": self.project_root / "standard_check_and_defense" / "cyber_defense_outputs",
            "agentic": self.project_root / "agentic_check" / "cyber_defense_outputs",
            "advanced": self.project_root / "advanced_check" / "outputs",
        }
        for tier, d in dirs.items():
            if not d.exists():
                continue
            tier_reports = []
            # Group by run ID prefix
            seen_runs = set()
            for f in sorted(d.glob("*"), reverse=True):
                # Run IDs are like 20260727_132907
                run_id = f.stem.split("_defense")[0].split("_")[0] + "_" + f.stem.split("_defense")[0].split("_")[1] if "_" in f.stem else f.stem[:15]
                run_key = f"{tier}:{run_id}"
                if run_key not in seen_runs:
                    seen_runs.add(run_key)
                    tier_reports.append({
                        "run_id": run_id,
                        "file": f.name,
                        "path": str(f),
                        "size_kb": round(f.stat().st_size / 1024, 1),
                        "modified": datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
                    })
            reports[tier] = tier_reports[:20]  # Last 20 runs
        return reports

    def _build_html(self) -> str:
        reports = self._scan_outputs()
        total = sum(len(v) for v in reports.values())

        css = """
        <style>
        .acd-reports{font-family:'Segoe UI',Arial,sans-serif;background:#0d1117;color:#c9d1d9;
                     border:1px solid #30363d;border-radius:8px;padding:20px;margin:12px 0;max-width:860px}
        .acd-reports h2{color:#58a6ff;margin:0 0 4px 0;font-size:18px}
        .acd-reports .subtitle{color:#8b949e;font-size:12px;margin-bottom:16px}
        .acd-reports h3{color:#f0883e;font-size:13px;margin:12px 0 6px 0}
        .acd-report-row{display:flex;justify-content:space-between;padding:4px 8px;
                         border-bottom:1px solid #21262d;font-size:12px}
        .acd-report-id{font-family:monospace;color:#58a6ff}
        .acd-report-file{color:#8b949e}
        .acd-report-date{color:#8b949e}
        .acd-empty{color:#8b949e;font-style:italic;padding:8px}
        </style>
        """

        sections = ""
        for tier, items in reports.items():
            tier_name = {"standard": "Standard Check", "agentic": "Agentic Check", "advanced": "Advanced Check"}.get(tier, tier)
            if not items:
                sections += f'<h3>{tier_name}</h3><div class="acd-empty">No past runs.</div>'
            else:
                rows = ""
                for item in items[:5]:
                    rows += f'<div class="acd-report-row"><span class="acd-report-id">{item["run_id"]}</span><span class="acd-report-file">{item["file"]}</span><span class="acd-report-date">{item["modified"]}</span></div>'
                sections += f'<h3>{tier_name} ({len(items)} runs)</h3>{rows}'

        return f"""{css}
        <div class="acd-reports">
          <h2>📁 Past Run Reports</h2>
          <p class="subtitle">{total} output files across 3 tiers</p>
          {sections}
        </div>
        """

    def render(self) -> None:
        from IPython.display import display, HTML
        display(HTML(self._build_html()))

    def to_html(self) -> str:
        return self._build_html()
