"""
ActiveCyberDefense UI — Pluggable Dashboard Components

This package provides plug-in UI components for the ActiveCyberDefense system.
Designed to be embedded into larger projects as a drop-in security monitoring pane.

Components:
- StatusPanel:  Real-time system security posture overview
- TierLauncher: One-click launch for any of the three analysis tiers
- ConfigEditor: .env configuration viewer and validator
- ReportViewer: Past run report browser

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

__version__ = "1.0.0"
__all__ = ["StatusPanel", "TierLauncher", "ConfigEditor", "ReportViewer"]

from ui.components.status_panel import StatusPanel
from ui.components.tier_launcher import TierLauncher
from ui.components.config_editor import ConfigEditor
from ui.components.report_viewer import ReportViewer
