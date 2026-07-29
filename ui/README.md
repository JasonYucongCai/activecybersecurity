# 🖥️ ActiveCyberDefense UI

**Pluggable Dashboard Components**

All components support three output modes: `.render()`, `.to_html()`, `.to_dict()`.

## Components

| Component | File | Purpose |
|-----------|------|---------|
| StatusPanel | `components/status_panel.py` | Real-time system health + API key status |
| TierLauncher | `components/tier_launcher.py` | One-click tier launch |
| ConfigEditor | `components/config_editor.py` | .env viewer & validator |
| ReportViewer | `components/report_viewer.py` | Past run report browser |

## Plug-in Usage

```python
from ui import StatusPanel
StatusPanel(context={"mode": "embedded"}).render()
```

## Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-28 | 1.0.0 | Initial 4 UI components |
| 2026-07-28 | 1.1.0 | Fixed None-context bug, 3-level path resolution |
| 2026-07-29 | 1.2.0 | README updated with final architecture |
