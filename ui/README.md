# 🖥️ UI — Dashboard Layer

The `ui` package is the **dashboard layer** of the platform. It is NOT
just the widget library anymore — since the flatten it also hosts the
tier aggregation the dashboard runs on.

## Layout

```
ui/
├── __init__.py         lazy loader (widgets resolve on first use)
├── tiers/              ← everything tiers-related
│   ├── __init__.py       aggregation: standard_once / agentic_once /
│   │                     advanced_once + monitor/stop (imported by run_ui.py)
│   └── README.md         three-tier architecture docs
├── components/         plug-in widgets (notebook / embedded use)
│   ├── status_panel.py
│   ├── tier_launcher.py
│   ├── config_editor.py
│   └── report_viewer.py
└── assets/             shared static assets (monitor status, screenshots)
```

## What each piece does

| Piece | Role |
|-------|------|
| `tiers/__init__.py` | The aggregation — what `run_ui.py` imports (`from ui.tiers import standard_once, ...`) |
| `tiers/README.md` | Three-tier architecture documentation |
| `components/*.py` | 4 plug-in widgets: `StatusPanel`, `TierLauncher`, `ConfigEditor`, `ReportViewer` (lazy-loaded) |
| `__init__.py` | Lazy loader — keeps `from ui.tiers import ...` free of heavy widget deps |

## Plug-in Usage (widgets)

```python
from ui import StatusPanel, TierLauncher
StatusPanel(context={"mode": "embedded"}).render()
```

## Dashboard Usage (tiers)

```python
from ui.tiers import standard_once, agentic_once, advanced_once
```

## Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-28 | 0.1.0 | Initial 4 UI components |
| 2026-07-28 | 0.1.1 | Fixed None-context bug, 3-level path resolution |
| 2026-07-29 | 0.1.2 | README updated with final architecture |
| 2026-08-02 | 0.2.0 | Flatten: `ui/tiers/` package added; widgets lazy-loaded; `ui` is now the dashboard layer (not just widgets) |
| 2026-08-02 | 0.2.1 | `ui/agent_stream.py` — streaming agent jobs for both portals |
