"""
ActiveCyberDefense UI — Dashboard Layer
=======================================
The `ui` package is the dashboard layer of the platform. It contains:

  • tiers/           — the three-tier aggregation (`ui/tiers/__init__.py`
                       re-exports standard_once / agentic_once /
                       advanced_once + monitor/stop for run_ui.py) plus
                       the three-tier architecture docs (README.md)
  • components/      — plug-in widget components (StatusPanel,
                       TierLauncher, ConfigEditor, ReportViewer) for
                       embedding in notebooks / larger projects
  • assets/          — shared static assets (monitor status, screenshots)

The widgets are LAZY-loaded so `from ui.tiers import ...` (used by the
dashboard) does not pull in heavy widget dependencies (pandas/matplotlib).

Usage (within a Jupyter notebook):
    from ui import StatusPanel, TierLauncher
    StatusPanel().render()
    TierLauncher().render()

Usage (as a plug-in in a larger project):
    import sys; sys.path.append("path/to/activecybersecurity")
    from ui import StatusPanel
    panel = StatusPanel(context={"project": "MyApp", "mode": "embedded"})
    panel.render()
"""

__version__ = "0.2.0"
__all__ = ["StatusPanel", "TierLauncher", "ConfigEditor", "ReportViewer"]

# Lazy component imports — keeps `from ui.tiers import ...` free of
# heavy widget dependencies (pandas/matplotlib) for the dashboard.
_LAZY = {
    "StatusPanel": "ui.components.status_panel",
    "TierLauncher": "ui.components.tier_launcher",
    "ConfigEditor": "ui.components.config_editor",
    "ReportViewer": "ui.components.report_viewer",
}


def __getattr__(name):
    mod_path = _LAZY.get(name)
    if mod_path:
        import importlib
        mod = importlib.import_module(mod_path)
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
