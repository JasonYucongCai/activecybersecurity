#!/usr/bin/env python3
"""PySide6 special UI for the ARTEX-style dual-graph agent.

Demonstrates the `cyber_agent/_loops/artex_agent` engine and the dual-graph
store from `cyber_agent/_special_tools/artex_graph.py`:

- exploration graph (goal / intent / fact / finding / hint + lineage edges)
- asset graph (root_domain / subdomain / ip / service / app / endpoint with
  tested / has-finding coverage coloring)
- durable todolist and node-scoped subagent runs
- shared searchable worker traces
- live `_tools` Kali tool inventory search (agents use the same inventory)
- event log and node inspector

Run:
    .\\.venv\\Scripts\\python.exe .\\_representations\\ui\\artex_ui.py
    .\\.venv\\Scripts\\python.exe .\\_representations\\ui\\artex_ui.py --smoke-test
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QObject, QPointF, QRectF, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsPolygonItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cyber_agent._loops import kali_tools  # noqa: E402
from cyber_agent._loops.artex_agent.engine import ArtexEngine, EngineResult  # noqa: E402
from cyber_agent._loops.artex_agent.subagents import list_subagents, run_graph_subagent  # noqa: E402
from cyber_agent._loops.llm_config import load_settings  # noqa: E402
from cyber_agent._special_tools.artex_graph import ASSET_TYPES, ArtExGraphStore  # noqa: E402

STYLE = """
QMainWindow, QWidget { background-color: #0f1419; color: #d9e2ec; font-family: 'Segoe UI', sans-serif; font-size: 10pt; }
QFrame#Header { background-color: #151d26; border: 1px solid #243140; border-radius: 8px; }
QLabel#Title { font-size: 18pt; font-weight: 700; color: #f4f9ff; }
QLabel#Subtitle { color: #8fa3b8; }
QLabel#StatusOnline { background-color: #103b2a; color: #6ee7b7; border: 1px solid #1f6f4f; border-radius: 10px; padding: 4px 12px; font-weight: 600; }
QLabel#StatusOffline { background-color: #4a1616; color: #fca5a5; border: 1px solid #7f1d1d; border-radius: 10px; padding: 4px 12px; font-weight: 600; }
QLabel#StatusRunning { background-color: #3b2f0b; color: #fde68a; border: 1px solid #926c15; border-radius: 10px; padding: 4px 12px; font-weight: 600; }
QLabel#StatValue { font-size: 15pt; font-weight: 700; color: #7dd3fc; }
QLabel#StatCaption { color: #8fa3b8; font-size: 9pt; }
QLineEdit, QPlainTextEdit { background-color: #151d26; border: 1px solid #2b3b4d; border-radius: 6px; padding: 6px; color: #e6eef7; selection-background-color: #2563eb; }
QLineEdit:focus { border-color: #38bdf8; }
QPlainTextEdit { font-family: 'Cascadia Code', 'Consolas', monospace; font-size: 9pt; }
QTableWidget { background-color: #121a22; alternate-background-color: #161f2a; border: 1px solid #243140; border-radius: 6px; gridline-color: #1f2c3a; selection-background-color: #1e3a5f; selection-color: #ffffff; }
QTableWidget::item:selected { background-color: #1e3a5f; color: #ffffff; }
QHeaderView::section { background-color: #1a2531; color: #9fb3c8; padding: 6px; border: none; border-right: 1px solid #243140; font-weight: 600; }
QPushButton { background-color: #1d4ed8; color: white; border: none; border-radius: 6px; padding: 7px 14px; font-weight: 600; }
QPushButton:hover { background-color: #2563eb; }
QPushButton:disabled { background-color: #334155; color: #94a3b8; }
QPushButton#Secondary { background-color: #243140; border: 1px solid #36485c; }
QPushButton#Secondary:hover { background-color: #2f4053; }
QPushButton#Danger { background-color: #7f1d1d; }
QPushButton#Danger:hover { background-color: #991b1b; }
QGroupBox { border: 1px solid #243140; border-radius: 6px; margin-top: 10px; padding-top: 10px; font-weight: 600; }
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: #9fb3c8; }
QSplitter::handle { background-color: #243140; }
QCheckBox { spacing: 6px; color: #b8c7d9; }
QTabWidget::pane { border: 1px solid #243140; border-radius: 6px; background-color: #0f1419; }
QTabBar::tab { background-color: #151d26; color: #9fb3c8; padding: 8px 18px; border: 1px solid #243140; border-bottom: none; border-top-left-radius: 6px; border-top-right-radius: 6px; margin-right: 4px; font-weight: 600; }
QTabBar::tab:selected { background-color: #1e3a5f; color: #ffffff; }
QTabBar::tab:hover { color: #ffffff; }
QComboBox { background-color: #151d26; border: 1px solid #2b3b4d; border-radius: 6px; padding: 6px 10px; color: #e6eef7; }
QComboBox QAbstractItemView { background-color: #151d26; color: #e6eef7; selection-background-color: #1e3a5f; }
QSpinBox { background-color: #151d26; border: 1px solid #2b3b4d; border-radius: 6px; padding: 5px; color: #e6eef7; }
QGraphicsView { background-color: #0b1016; border: 1px solid #243140; border-radius: 6px; }
QLabel#Legend { color: #8fa3b8; font-size: 9pt; }
"""

NODE_W = 214
NODE_H = 66
COLUMN_GAP = 262
ROW_GAP = 20
MARGIN = 30


def _id_number(identifier: str) -> int:
    digits = ""
    for char in reversed(str(identifier)):
        if char.isdigit():
            digits = char + digits
        else:
            break
    return int(digits) if digits else 0


def _elide(text: Any, limit: int = 46) -> str:
    value = " ".join(str(text or "").split())
    if len(value) <= limit:
        return value
    return value[: max(1, limit - 1)] + "…"


def add_arrow(scene: QGraphicsScene, start: tuple[float, float], end: tuple[float, float], color: str, width: float = 1.5, dashed: bool = False) -> None:
    path = QPainterPath(QPointF(*start))
    path.lineTo(QPointF(*end))
    pen = QPen(QColor(color), width)
    if dashed:
        pen.setStyle(Qt.PenStyle.DashLine)
    edge_item = QGraphicsPathItem(path)
    edge_item.setPen(pen)
    edge_item.setZValue(-1)
    scene.addItem(edge_item)
    dx = end[0] - start[0]
    dy = end[1] - start[1]
    length = (dx * dx + dy * dy) ** 0.5 or 1.0
    ux, uy = dx / length, dy / length
    px, py = -uy, ux
    size = 10.0
    left = QPointF(end[0] - ux * size + px * size * 0.5, end[1] - uy * size + py * size * 0.5)
    right = QPointF(end[0] - ux * size - px * size * 0.5, end[1] - uy * size - py * size * 0.5)
    head = QGraphicsPolygonItem(QPolygonF([QPointF(*end), left, right]))
    head.setBrush(QBrush(QColor(color)))
    head.setPen(QPen(QColor(color)))
    head.setZValue(-1)
    scene.addItem(head)


class NodeItem(QGraphicsRectItem):
    def __init__(self, node_id: str, x: float, y: float, width: float, height: float, lines: list[str], fill: str, border: str) -> None:
        super().__init__(0, 0, width, height)
        self.node_id = node_id
        self.setPos(x, y)
        self.setBrush(QBrush(QColor(fill)))
        self.setPen(QPen(QColor(border), 1.6))
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setZValue(2)
        self.setToolTip(f"{node_id}\n" + "\n".join(lines))
        text_item = QGraphicsSimpleTextItem("\n".join(lines), self)
        text_item.setBrush(QBrush(QColor("#e8f1fb")))
        font = QFont("Segoe UI", 8)
        font.setBold(False)
        text_item.setFont(font)
        bounds = text_item.boundingRect()
        text_item.setPos(10.0, max(4.0, (height - bounds.height()) / 2.0))


class GraphView(QGraphicsView):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setScene(QGraphicsScene(self))
        self.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.setMinimumHeight(210)


class ApiThread(QThread):
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, call: Callable[[], Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._call = call

    def run(self) -> None:  # noqa: D401
        try:
            self.succeeded.emit(self._call())
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


class EngineThread(QThread):
    result = Signal(object)
    failed = Signal(str)

    def __init__(self, engine: ArtexEngine, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.engine = engine

    def run(self) -> None:  # noqa: D401
        try:
            self.result.emit(self.engine.run())
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


class EventBridge(QObject):
    event = Signal(str, object)


class MainWindow(QMainWindow):
    def __init__(self, *, persist: bool = True) -> None:
        super().__init__()
        self.setWindowTitle("ARTEX Agent • Dual-Graph Exploration (PySide6)")
        self.resize(1540, 960)
        self.persist_enabled = persist
        self._closing = False
        self._running = False
        self._suppress_dialogs = False
        self.store: ArtExGraphStore | None = None
        self.engine: ArtexEngine | None = None
        self._state: dict[str, Any] | None = None
        self._engine_thread: EngineThread | None = None
        self._threads: list[ApiThread] = []
        self._last_result: EngineResult | None = None
        self._engine_error: str | None = None
        self._selected_node_id: str | None = None
        self._exploration_items: dict[str, NodeItem] = {}
        self._asset_items: dict[str, NodeItem] = {}
        self._trace_rows: list[dict[str, Any]] = []
        self._last_graph_sig: tuple[Any, ...] | None = None
        self._tools_error: str | None = None
        self._subagent_specs = list_subagents()
        self._bridge = EventBridge(self)
        self._bridge.event.connect(self._on_engine_event)
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setSingleShot(True)
        self._refresh_timer.setInterval(180)
        self._refresh_timer.timeout.connect(self._refresh_from_store)
        self._build_ui()
        self._update_controls()
        QTimer.singleShot(250, self._load_kali_categories)

    # -------------------------------------------------------------------- UI
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(14, 12, 14, 8)
        root_layout.setSpacing(10)

        header = QFrame(objectName="Header")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(16, 12, 16, 12)
        title_box = QVBoxLayout()
        title_box.addWidget(QLabel("ARTEX Agent • Dual-Graph Autonomous Pentest", objectName="Title"))
        title_box.addWidget(
            QLabel(
                "planner -> intents -> workers -> write-back  •  asset graph + exploration graph  •  "
                "durable todolist  •  shared trace memory  •  node subagents",
                objectName="Subtitle",
            )
        )
        header_layout.addLayout(title_box, 1)

        stats = QHBoxLayout()
        stats.setSpacing(18)
        self.stat_goals = self._stat(stats, "Goals")
        self.stat_intents = self._stat(stats, "Intents")
        self.stat_facts = self._stat(stats, "Facts")
        self.stat_findings = self._stat(stats, "Findings")
        self.stat_assets = self._stat(stats, "Assets")
        self.stat_traces = self._stat(stats, "Traces")
        header_layout.addLayout(stats)

        self.status_label = QLabel("Idle", objectName="StatusOffline")
        header_layout.addWidget(self.status_label)
        root_layout.addWidget(header)

        controls = QFrame(objectName="Header")
        controls_layout = QHBoxLayout(controls)
        controls_layout.setContentsMargins(12, 8, 12, 8)
        controls_layout.setSpacing(8)
        controls_layout.addWidget(QLabel("Target:"))
        self.target_edit = QLineEdit("http://127.0.0.1")
        self.target_edit.setMaximumWidth(220)
        controls_layout.addWidget(self.target_edit)
        controls_layout.addWidget(QLabel("Task:"))
        self.task_edit = QLineEdit()
        self.task_edit.setPlaceholderText("Optional task text (defaults to assessing the target)")
        controls_layout.addWidget(self.task_edit, 1)
        controls_layout.addWidget(QLabel("Rounds:"))
        self.rounds_spin = QSpinBox()
        self.rounds_spin.setRange(1, 20)
        self.rounds_spin.setValue(6)
        controls_layout.addWidget(self.rounds_spin)
        self.subagents_check = QCheckBox("Node subagents")
        self.subagents_check.setChecked(True)
        controls_layout.addWidget(self.subagents_check)
        self.authorized_check = QCheckBox("Authorized lab/owned target")
        self.authorized_check.toggled.connect(self._update_controls)
        controls_layout.addWidget(self.authorized_check)
        self.demo_button = QPushButton("Run demo (offline)")
        self.demo_button.clicked.connect(lambda: self.start_run(use_llm=False))
        controls_layout.addWidget(self.demo_button)
        self.llm_button = QPushButton("Run ARTEX (LLM)")
        self.llm_button.clicked.connect(lambda: self.start_run(use_llm=True))
        controls_layout.addWidget(self.llm_button)
        self.cancel_button = QPushButton("Cancel", objectName="Danger")
        self.cancel_button.clicked.connect(self.cancel_run)
        controls_layout.addWidget(self.cancel_button)
        root_layout.addWidget(controls)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_graph_tab(), "Dual Graph")
        self.tabs.addTab(self._build_todolist_tab(), "Todolist & Subagents")
        self.tabs.addTab(self._build_traces_tab(), "Worker Traces")
        self.tabs.addTab(self._build_findings_tab(), "Findings & Facts")
        self.tabs.addTab(self._build_tools_tab(), "Kali Tools (_tools)")
        self.tabs.addTab(self._build_events_tab(), "Event Log")
        root_layout.addWidget(self.tabs, 1)

        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage("ARTEX dual-graph store in-process (no local HTTP server)")

    def _stat(self, layout: QHBoxLayout, caption: str) -> QLabel:
        box = QVBoxLayout()
        value = QLabel("0", objectName="StatValue")
        value.setAlignment(Qt.AlignmentFlag.AlignCenter)
        label = QLabel(caption, objectName="StatCaption")
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        box.addWidget(value)
        box.addWidget(label)
        layout.addLayout(box)
        return value

    # ------------------------------------------------------------- graph tab
    def _build_graph_tab(self) -> QWidget:
        tab = QWidget()
        layout = QHBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        graphs_splitter = QSplitter(Qt.Orientation.Vertical)
        exploration_box = QGroupBox("Exploration graph — goal / intent / fact / finding / hint (edges: spawns, yields, proves)")
        exploration_layout = QVBoxLayout(exploration_box)
        self.exploration_view = GraphView()
        self.exploration_scene = self.exploration_view.scene()
        self.exploration_scene.selectionChanged.connect(lambda: self._on_scene_selection(self.exploration_scene))
        exploration_layout.addWidget(self.exploration_view)
        graphs_splitter.addWidget(exploration_box)

        asset_box = QGroupBox("Asset graph — root_domain / subdomain / ip / service / app / endpoint (green=tested, red=has finding)")
        asset_layout = QVBoxLayout(asset_box)
        self.asset_view = GraphView()
        self.asset_scene = self.asset_view.scene()
        self.asset_scene.selectionChanged.connect(lambda: self._on_scene_selection(self.asset_scene))
        asset_layout.addWidget(self.asset_view)
        graphs_splitter.addWidget(asset_box)
        graphs_splitter.setSizes([420, 340])
        layout.addWidget(graphs_splitter, 3)

        inspector_box = QGroupBox("Node inspector / anchors / traces")
        inspector_layout = QVBoxLayout(inspector_box)
        self.selected_node_label = QLabel("Selected node: —")
        self.selected_node_label.setStyleSheet("color: #8fa3b8;")
        inspector_layout.addWidget(self.selected_node_label)
        self.inspector_text = QPlainTextEdit()
        self.inspector_text.setReadOnly(True)
        self.inspector_text.setPlaceholderText("Click a node in either graph to inspect its edges, anchors, coverage and traces.")
        inspector_layout.addWidget(self.inspector_text, 1)
        layout.addWidget(inspector_box, 2)
        return tab

    # --------------------------------------------------------- todolist tab
    def _build_todolist_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        self.todo_summary = QLabel("Durable planner todolist — recorded once, steps dispatched when prerequisites are satisfied by facts.")
        self.todo_summary.setStyleSheet("color: #8fa3b8;")
        layout.addWidget(self.todo_summary)
        self.todolist_table = QTableWidget(0, 6)
        self.todolist_table.setHorizontalHeaderLabels(["#", "Step", "Prerequisites", "Status", "Intent", "Phase"])
        self._setup_table(self.todolist_table, stretch_column=1)
        layout.addWidget(self.todolist_table, 2)

        sub_box = QGroupBox("Node-scoped subagents (work on one graph node)")
        sub_layout = QVBoxLayout(sub_box)
        sub_controls = QHBoxLayout()
        sub_controls.addWidget(QLabel("Subagent:"))
        self.subagent_combo = QComboBox()
        for spec in self._subagent_specs:
            self.subagent_combo.addItem(f"{spec['display_name']} ({spec['agent_id']})", spec["agent_id"])
        sub_controls.addWidget(self.subagent_combo)
        self.subagent_node_label = QLabel("Selected node: —")
        self.subagent_node_label.setStyleSheet("color: #8fa3b8;")
        sub_controls.addWidget(self.subagent_node_label, 1)
        self.subagent_llm_button = QPushButton("Run subagent (LLM)")
        self.subagent_llm_button.clicked.connect(lambda: self.run_selected_subagent(use_llm=True))
        sub_controls.addWidget(self.subagent_llm_button)
        self.subagent_demo_button = QPushButton("Run demo subagent", objectName="Secondary")
        self.subagent_demo_button.clicked.connect(lambda: self.run_selected_subagent(use_llm=False))
        sub_controls.addWidget(self.subagent_demo_button)
        sub_layout.addLayout(sub_controls)
        self.subagent_runs_table = QTableWidget(0, 6)
        self.subagent_runs_table.setHorizontalHeaderLabels(["Run", "Agent", "Node", "Status", "Summary", "Trace"])
        self._setup_table(self.subagent_runs_table, stretch_column=4)
        sub_layout.addWidget(self.subagent_runs_table, 1)
        layout.addWidget(sub_box, 1)
        return tab

    # ---------------------------------------------------------- traces tab
    def _build_traces_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)
        top_row = QHBoxLayout()
        self.trace_search_edit = QLineEdit()
        self.trace_search_edit.setPlaceholderText("Search all worker/subagent traces (e.g. hidden parameter, nginx, 403, banner)")
        self.trace_search_edit.returnPressed.connect(self.refresh_traces)
        top_row.addWidget(self.trace_search_edit, 1)
        search_button = QPushButton("Search traces")
        search_button.clicked.connect(self.refresh_traces)
        top_row.addWidget(search_button)
        layout.addLayout(top_row)
        self.trace_summary = QLabel("Shared worker memory — observations that never became formal facts stay searchable.")
        self.trace_summary.setStyleSheet("color: #8fa3b8;")
        layout.addWidget(self.trace_summary)
        splitter = QSplitter(Qt.Orientation.Vertical)
        self.traces_table = QTableWidget(0, 7)
        self.traces_table.setHorizontalHeaderLabels(["Trace", "Worker/Agent", "Intent", "Step", "Kind", "Tool", "Snippet / Summary"])
        self._setup_table(self.traces_table, stretch_column=6)
        self.traces_table.itemSelectionChanged.connect(self._trace_selected)
        splitter.addWidget(self.traces_table)
        self.trace_detail = QPlainTextEdit()
        self.trace_detail.setReadOnly(True)
        self.trace_detail.setPlaceholderText("Select a trace or search hit to inspect the full execution trace.")
        splitter.addWidget(self.trace_detail)
        splitter.setSizes([340, 300])
        layout.addWidget(splitter, 1)
        return tab

    # --------------------------------------------------------- findings tab
    def _build_findings_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)
        self.findings_table = QTableWidget(0, 7)
        self.findings_table.setHorizontalHeaderLabels(["Finding", "Severity", "Verification", "Title", "Source intent", "Assets", "Evidence"])
        self._setup_table(self.findings_table, stretch_column=6)
        layout.addWidget(self.findings_table, 2)
        facts_box = QGroupBox("Facts and hints written back into the exploration graph")
        facts_layout = QVBoxLayout(facts_box)
        self.facts_text = QPlainTextEdit()
        self.facts_text.setReadOnly(True)
        facts_layout.addWidget(self.facts_text)
        layout.addWidget(facts_box, 1)
        return tab

    # ------------------------------------------------------------ tools tab
    def _build_tools_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)
        row = QHBoxLayout()
        self.tools_search_edit = QLineEdit()
        self.tools_search_edit.setPlaceholderText("Search the _tools / Kali inventory (e.g. nmap, nikto, sqlmap, feroxbuster)")
        self.tools_search_edit.returnPressed.connect(self.search_kali_tools)
        row.addWidget(self.tools_search_edit, 1)
        self.tools_category_combo = QComboBox()
        self.tools_category_combo.addItem("All categories", None)
        self.tools_category_combo.currentIndexChanged.connect(self.search_kali_tools)
        row.addWidget(self.tools_category_combo)
        search_button = QPushButton("Search _tools")
        search_button.clicked.connect(self.search_kali_tools)
        row.addWidget(search_button)
        layout.addLayout(row)
        self.tools_summary = QLabel("Agents discover and run these tools via list_kali_tools / run_kali_tool (same layer as the worker loops).")
        self.tools_summary.setStyleSheet("color: #8fa3b8;")
        layout.addWidget(self.tools_summary)
        self.kali_tools_table = QTableWidget(0, 5)
        self.kali_tools_table.setHorizontalHeaderLabels(["Tool", "Package", "Executable", "Categories", "Description"])
        self._setup_table(self.kali_tools_table, stretch_column=4)
        layout.addWidget(self.kali_tools_table, 1)
        return tab

    # ----------------------------------------------------------- events tab
    def _build_events_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        self.events_text = QPlainTextEdit()
        self.events_text.setReadOnly(True)
        self.events_text.setMaximumBlockCount(2500)
        self.events_text.setPlaceholderText("Engine events: graph changes wake planner, workers execute intents, subagents validate nodes.")
        layout.addWidget(self.events_text, 1)
        return tab

    def _setup_table(self, table: QTableWidget, *, stretch_column: int) -> None:
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        header = table.horizontalHeader()
        for column in range(table.columnCount()):
            mode = QHeaderView.ResizeMode.Stretch if column == stretch_column else QHeaderView.ResizeMode.ResizeToContents
            header.setSectionResizeMode(column, mode)

    # ---------------------------------------------------------------- agents
    def _update_controls(self) -> None:
        authorized = self.authorized_check.isChecked()
        can_run = authorized and not self._running and not self._closing
        self.demo_button.setEnabled(can_run)
        self.llm_button.setEnabled(can_run)
        self.cancel_button.setEnabled(self._running)
        can_subagent = authorized and not self._running and self.store is not None and self._selected_node_id is not None
        self.subagent_llm_button.setEnabled(can_subagent)
        self.subagent_demo_button.setEnabled(can_subagent)

    def _set_status(self, text: str, mode: str) -> None:
        self.status_label.setText(text)
        object_name = {"online": "StatusOnline", "running": "StatusRunning", "offline": "StatusOffline"}.get(mode, "StatusOffline")
        self.status_label.setObjectName(object_name)
        self.status_label.style().unpolish(self.status_label)
        self.status_label.style().polish(self.status_label)

    def start_run(self, *, use_llm: bool) -> None:
        if self._running:
            return
        if not self.authorized_check.isChecked():
            self.statusBar().showMessage("Confirm the target is an authorized lab/owned system first.", 6000)
            return
        target = self.target_edit.text().strip() or "127.0.0.1"
        task = self.task_edit.text().strip() or f"Assess the authorized lab target {target}"
        settings = None
        if use_llm:
            try:
                settings = load_settings()
            except Exception as exc:  # noqa: BLE001
                self.statusBar().showMessage(f"LLM config error: {exc}", 8000)
                if not self._suppress_dialogs:
                    QMessageBox.warning(self, "LLM config error", str(exc))
                return
        try:
            engine = ArtexEngine(
                task,
                target,
                settings=settings,
                use_llm=use_llm,
                max_rounds=self.rounds_spin.value(),
                max_workers=2,
                max_planner_iterations=8,
                max_worker_iterations=8,
                max_subagent_iterations=6,
                enable_subagents=self.subagents_check.isChecked(),
                max_subagents=6,
                persist=self.persist_enabled,
                on_event=lambda event, data: self._bridge.event.emit(event, data),
            )
        except Exception as exc:  # noqa: BLE001
            self.statusBar().showMessage(f"Engine init error: {exc}", 8000)
            if not self._suppress_dialogs:
                QMessageBox.warning(self, "Engine init error", str(exc))
            return
        self.engine = engine
        self.store = engine.store
        self._last_result = None
        self._engine_error = None
        self._state = None
        self._selected_node_id = None
        self._last_graph_sig = None
        self._exploration_items.clear()
        self._asset_items.clear()
        self.exploration_scene.clear()
        self.asset_scene.clear()
        self.inspector_text.setPlainText("")
        self.selected_node_label.setText("Selected node: —")
        self.subagent_node_label.setText("Selected node: —")
        self.events_text.clear()
        self.traces_table.setRowCount(0)
        self.trace_detail.setPlainText("")
        self._trace_rows = []
        self._running = True
        self._set_status("Running..." if use_llm else "Running demo...", "running")
        self.statusBar().showMessage(f"ARTEX engine started: {'LLM' if use_llm else 'offline demo'} on {target}")
        self._update_controls()
        thread = EngineThread(engine, self)
        thread.result.connect(self._on_engine_result)
        thread.failed.connect(self._on_engine_failed)
        thread.finished.connect(self._on_engine_thread_finished)
        self._engine_thread = thread
        thread.start()

    def cancel_run(self) -> None:
        if self.engine is not None:
            self.engine.cancel()
            self.statusBar().showMessage("Cancellation requested; finishing current step...", 5000)
            self._append_event("ui", {"message": "cancel requested"})

    def _on_engine_result(self, result: EngineResult) -> None:
        self._last_result = result
        self._running = False
        self._refresh_from_store()
        mode = "online" if result.status == "done" else "offline"
        self._set_status(
            f"{result.status} • {result.rounds} rounds • {result.elapsed_seconds}s",
            mode,
        )
        self.statusBar().showMessage(f"ARTEX task {result.status} — {result.events} events")
        self._update_controls()

    def _on_engine_failed(self, message: str) -> None:
        self._engine_error = message
        self._running = False
        self._set_status("Engine error", "offline")
        self.statusBar().showMessage(f"ARTEX engine error: {message}", 9000)
        self._append_event("engine_error", {"error": message})
        self._update_controls()

    def _on_engine_thread_finished(self) -> None:
        thread = self._engine_thread
        self._engine_thread = None
        if thread is not None:
            thread.deleteLater()

    def run_selected_subagent(self, *, use_llm: bool) -> None:
        if self.store is None:
            self.statusBar().showMessage("Run a task first so the graphs exist.", 5000)
            return
        if not self._selected_node_id:
            self.statusBar().showMessage("Select a node in the exploration or asset graph first.", 6000)
            return
        if not self.authorized_check.isChecked():
            self.statusBar().showMessage("Confirm the target is an authorized lab/owned system first.", 6000)
            return
        agent_id = str(self.subagent_combo.currentData() or "finding_agent")
        node_id = self._selected_node_id
        store = self.store

        def call() -> dict[str, Any]:
            settings = None
            llm_enabled = use_llm
            if llm_enabled:
                try:
                    settings = load_settings()
                except Exception:  # noqa: BLE001
                    llm_enabled = False
            return run_graph_subagent(
                agent_id,
                node_id,
                store,
                settings=settings,
                use_llm=llm_enabled,
                max_iterations=6,
                fallback_heuristic=True,
                task="Manual dispatch from the ARTEX UI.",
            )

        def success(result: dict[str, Any]) -> None:
            self._append_event(
                "ui_subagent",
                {
                    "agent_id": result.get("agent_id"),
                    "node_id": result.get("node_id"),
                    "status": result.get("status"),
                    "summary": str(result.get("summary", ""))[:400],
                },
            )
            self.statusBar().showMessage(
                f"Subagent {result.get('agent_id')} on {result.get('node_id')}: {result.get('status')}", 7000
            )
            self._refresh_from_store()

        self._run_async(call, success, self._generic_error)

    # ----------------------------------------------------------- event flow
    def _on_engine_event(self, event: str, data: dict[str, Any]) -> None:
        if self._closing:
            return
        self._append_event(event, data)
        if event == "engine_start":
            self._set_status("Running..." if data.get("use_llm") else "Running demo...", "running")
        elif event == "round_start":
            self._set_status(f"Round {data.get('round')} / {self.rounds_spin.value()}", "running")
        elif event == "planner_start":
            self._set_status("Planner wake-up...", "running")
        elif event == "worker_start":
            self._set_status(f"Worker {data.get('worker_id')} executing {data.get('intent_id')}", "running")
        elif event == "subagent_start":
            self._set_status(f"Subagent {data.get('agent_id')} on {data.get('node_id')}", "running")
        elif event == "engine_stalled":
            self._set_status("Stalled", "offline")
        elif event == "llm_fallback":
            self.statusBar().showMessage(f"LLM fallback: {data.get('component')} — {data.get('reason')}", 8000)
        self._refresh_timer.start()

    def _append_event(self, event: str, data: dict[str, Any]) -> None:
        if event in ("graph_change", "trace_updated", "trace_started", "trace_finished", "anchors_linked", "edge_added"):
            return
        if event == "tool_result":
            payload = dict(data)
            payload["result"] = str(payload.get("result", ""))[:300]
            data = payload
        stamp = time.strftime("%H:%M:%S")
        role = data.get("role")
        who = data.get("agent_id") or data.get("worker_id")
        prefix = f"[{role}{':' + str(who) if who else ''}] " if role else ""
        text = json.dumps(data, ensure_ascii=False, default=str)
        if len(text) > 700:
            text = text[:700] + "…"
        self.events_text.appendPlainText(f"{stamp} {prefix}{event} {text}")

    def _schedule_refresh(self) -> None:
        if not self._closing:
            self._refresh_timer.start()

    # -------------------------------------------------------------- refresh
    def _refresh_from_store(self) -> None:
        if self.store is None or self._closing:
            return
        try:
            state = self.store.get_graph_state(include_assets=True, include_edges=True, include_traces=True)
        except Exception as exc:  # noqa: BLE001
            self.statusBar().showMessage(f"Graph read error: {exc}", 5000)
            return
        self._state = state
        stats = state.get("stats", {})
        self.stat_goals.setText(f"{stats.get('goals_proven', 0)}/{stats.get('goals', 0)}")
        self.stat_intents.setText(str(stats.get("intents", 0)))
        self.stat_facts.setText(str(stats.get("facts", 0)))
        self.stat_findings.setText(str(stats.get("findings", 0)))
        self.stat_assets.setText(str(stats.get("assets", 0)))
        self.stat_traces.setText(str(stats.get("traces", 0)))

        graph_sig = (
            stats.get("goals"),
            stats.get("goals_proven"),
            stats.get("intents"),
            stats.get("facts"),
            stats.get("findings"),
            stats.get("findings_verified"),
            stats.get("hints"),
            stats.get("assets"),
            stats.get("edges"),
            tuple((goal.get("id"), goal.get("status")) for goal in state.get("goals", [])),
            tuple((intent.get("id"), intent.get("status")) for intent in state.get("intents", [])),
            tuple((finding.get("id"), finding.get("verification_status")) for finding in state.get("findings", [])),
            tuple((asset.get("id"), asset.get("asset_type")) for asset in state.get("assets", [])),
        )
        if graph_sig != self._last_graph_sig:
            self._last_graph_sig = graph_sig
            self._render_exploration_graph(state)
            self._render_asset_graph(state)
        self._refresh_todolist(state)
        self._refresh_subagent_runs(state)
        self._refresh_findings(state)
        self.refresh_traces()
        if self._selected_node_id:
            self._show_node_context(self._selected_node_id)

    def _render_exploration_graph(self, state: dict[str, Any]) -> None:
        scene = self.exploration_scene
        scene.clear()
        self._exploration_items = {}
        nodes = [*state.get("goals", []), *state.get("intents", []), *state.get("facts", []), *state.get("findings", []), *state.get("hints", [])]
        if not nodes:
            placeholder = scene.addSimpleText("Run the offline demo or an ARTEX LLM task to populate the exploration graph.")
            placeholder.setBrush(QBrush(QColor("#8fa3b8")))
            placeholder.setPos(MARGIN, MARGIN)
            scene.setSceneRect(QRectF(0, 0, 900, 360))
            return
        columns = {"goal": 0, "intent": 1, "fact": 2, "hint": 2, "finding": 3}
        next_y = {0: MARGIN, 1: MARGIN, 2: MARGIN, 3: MARGIN}
        positions: dict[str, tuple[float, float]] = {}
        max_x = 0.0
        max_y = 0.0
        ordered = sorted(nodes, key=lambda node: (columns.get(node.get("type", "goal"), 0), _id_number(node.get("id", ""))))
        for node in ordered:
            node_type = node.get("type", "goal")
            column = columns.get(node_type, 0)
            x = MARGIN + column * COLUMN_GAP
            y = next_y[column]
            next_y[column] += NODE_H + ROW_GAP
            if node_type == "goal":
                fill, border = ("#064e3b", "#34d399") if node.get("status") == "proven" else ("#1e3a8a", "#60a5fa")
                lines = [f"GOAL {node['id']}  [{node.get('status')}]", _elide(node.get("title"), 42)]
            elif node_type == "intent":
                status = node.get("status", "pending")
                fill, border = {
                    "pending": ("#78350f", "#fbbf24"),
                    "claimed": ("#4c1d95", "#c084fc"),
                    "done": ("#064e3b", "#34d399"),
                    "failed": ("#7f1d1d", "#f87171"),
                    "blocked": ("#334155", "#94a3b8"),
                }.get(status, ("#334155", "#94a3b8"))
                lines = [f"INTENT {node['id']}  [{status}]", _elide(node.get("title"), 42)]
            elif node_type == "fact":
                fill, border = "#164e63", "#22d3ee"
                lines = [f"FACT {node['id']}  [{node.get('confidence')}]", _elide(node.get("content"), 42)]
            elif node_type == "finding":
                fill, border = "#7f1d1d", "#f87171"
                lines = [
                    f"FINDING {node['id']}  [{node.get('severity')}/{node.get('verification_status')}]",
                    _elide(node.get("title"), 42),
                ]
            else:
                fill, border = "#713f12", "#facc15"
                lines = [f"HINT {node['id']}", _elide(node.get("content"), 42)]
            item = NodeItem(node["id"], x, y, NODE_W, NODE_H, lines, fill, border)
            scene.addItem(item)
            self._exploration_items[node["id"]] = item
            positions[node["id"]] = (x + NODE_W / 2.0, y + NODE_H / 2.0)
            max_x = max(max_x, x + NODE_W)
            max_y = max(max_y, y + NODE_H)
        relation_colors = {"spawns": "#64748b", "yields": "#38bdf8", "proves": "#22c55e", "derived_from": "#475569"}
        has_yields = {(edge.get("source"), edge.get("target")) for edge in state.get("edges", []) if edge.get("relation") == "yields"}
        for edge in state.get("edges", []):
            relation = edge.get("relation", "yields")
            source_id, target_id = edge.get("source"), edge.get("target")
            if relation == "derived_from" and (target_id, source_id) in has_yields:
                continue
            if source_id in positions and target_id in positions:
                add_arrow(
                    scene,
                    positions[source_id],
                    positions[target_id],
                    relation_colors.get(relation, "#475569"),
                    width=2.0 if relation == "proves" else 1.4,
                    dashed=relation in ("proves", "derived_from"),
                )
        scene.setSceneRect(QRectF(0, 0, max_x + MARGIN + 40, max(max_y + MARGIN + 20, 380)))

    def _render_asset_graph(self, state: dict[str, Any]) -> None:
        scene = self.asset_scene
        scene.clear()
        self._asset_items = {}
        assets = state.get("assets", [])
        if not assets:
            placeholder = scene.addSimpleText("No assets yet — workers submit raw observations (root_domain/subdomain/ip/service/app/endpoint).")
            placeholder.setBrush(QBrush(QColor("#8fa3b8")))
            placeholder.setPos(MARGIN, MARGIN)
            scene.setSceneRect(QRectF(0, 0, 900, 300))
            return
        coverage = {row["asset_id"]: row for row in state.get("asset_coverage", [])}
        present_types = [asset_type for asset_type in ASSET_TYPES if any(asset.get("asset_type") == asset_type for asset in assets)]
        column_of = {asset_type: index for index, asset_type in enumerate(present_types)}
        next_y = {index: MARGIN for index in range(len(present_types))}
        positions: dict[str, tuple[float, float]] = {}
        max_x = 0.0
        max_y = 0.0
        ordered = sorted(assets, key=lambda asset: (column_of.get(asset.get("asset_type"), 0), _id_number(asset.get("id", ""))))
        for asset in ordered:
            asset_type = asset.get("asset_type", "endpoint")
            column = column_of.get(asset_type, 0)
            x = MARGIN + column * COLUMN_GAP
            y = next_y[column]
            next_y[column] += NODE_H + ROW_GAP
            row = coverage.get(asset["id"], {})
            if row.get("has_findings"):
                fill, border = "#450a0a", "#ef4444"
            elif row.get("tested"):
                fill, border = "#064e3b", "#34d399"
            else:
                fill, border = "#1e293b", "#64748b"
            lines = [f"{asset_type.upper()} {asset['id']}", _elide(asset.get("value"), 42)]
            item = NodeItem(asset["id"], x, y, NODE_W, NODE_H, lines, fill, border)
            scene.addItem(item)
            self._asset_items[asset["id"]] = item
            positions[asset["id"]] = (x + NODE_W / 2.0, y + NODE_H / 2.0)
            max_x = max(max_x, x + NODE_W)
            max_y = max(max_y, y + NODE_H)
        asset_ids = {asset["id"] for asset in assets}
        for asset in assets:
            for parent_id in asset.get("parent_ids") or ([asset["parent_id"]] if asset.get("parent_id") else []):
                if parent_id in asset_ids and parent_id in positions and asset["id"] in positions:
                    add_arrow(scene, positions[parent_id], positions[asset["id"]], "#475569", width=1.5)
        scene.setSceneRect(QRectF(0, 0, max_x + MARGIN + 40, max(max_y + MARGIN + 20, 320)))

    def _refresh_todolist(self, state: dict[str, Any]) -> None:
        steps = state.get("todolist", [])
        self.todolist_table.setRowCount(0)
        self.todolist_table.setRowCount(len(steps))
        for row, step in enumerate(steps):
            prereq_items = step.get("prerequisites", [])
            prereq_text = "; ".join(self._format_prereq(item) for item in prereq_items) or "—"
            values = [
                str(step.get("order", row + 1)),
                str(step.get("title", "")),
                prereq_text,
                str(step.get("status", "")),
                str(step.get("intent_id") or "—"),
                str(step.get("phase", "")),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 3:
                    color = {"done": "#6ee7b7", "dispatched": "#fbbf24", "failed": "#fca5a5"}.get(value, "#9fb3c8")
                    item.setForeground(QColor(color))
                self.todolist_table.setItem(row, column, item)
        stats = state.get("stats", {})
        self.todo_summary.setText(
            f"Durable planner todolist — {stats.get('todolist_done', 0)}/{stats.get('todolist', 0)} steps done • "
            "recorded once and retained across wake-ups; each step dispatches when its prerequisites are satisfied by facts."
        )

    @staticmethod
    def _format_prereq(prerequisite: Any) -> str:
        if isinstance(prerequisite, str):
            return f"fact contains '{prerequisite}'"
        if not isinstance(prerequisite, dict):
            return str(prerequisite)
        kind = prerequisite.get("type") or prerequisite.get("kind") or "prereq"
        if kind == "fact_contains":
            return f"fact contains '{prerequisite.get('value')}'"
        if kind == "finding_exists":
            extras = []
            if prerequisite.get("verified"):
                extras.append("verified")
            if prerequisite.get("severity_min"):
                extras.append(f">={prerequisite.get('severity_min')}")
            return "finding exists" + (f" ({', '.join(extras)})" if extras else "")
        if kind == "any_fact":
            return f"facts >= {prerequisite.get('min', 1)}"
        if kind == "asset_type":
            return f"asset type {prerequisite.get('value')}"
        if kind == "step_done":
            return f"step {prerequisite.get('value')} done"
        if kind == "intent_done":
            return f"intent {prerequisite.get('value')} done"
        if kind == "goal_proven":
            return "goal proven"
        return json.dumps(prerequisite, ensure_ascii=False)

    def _refresh_subagent_runs(self, state: dict[str, Any]) -> None:
        runs = state.get("subagent_runs", [])
        self.subagent_runs_table.setRowCount(0)
        self.subagent_runs_table.setRowCount(len(runs))
        for row, run in enumerate(reversed(runs[-60:])):
            values = [
                str(run.get("id", "")),
                str(run.get("agent_id", "")),
                str(run.get("node_id", "")),
                str(run.get("status", "")),
                str(run.get("summary", "")),
                str(run.get("trace_id") or "—"),
            ]
            for column, value in enumerate(values):
                self.subagent_runs_table.setItem(row, column, QTableWidgetItem(value))

    def _refresh_findings(self, state: dict[str, Any]) -> None:
        findings = state.get("findings", [])
        anchors = state.get("anchors", {})
        self.findings_table.setRowCount(0)
        self.findings_table.setRowCount(len(findings))
        for row, finding in enumerate(findings):
            asset_ids = anchors.get(finding.get("id"), [])
            values = [
                str(finding.get("id", "")),
                str(finding.get("severity", "")),
                str(finding.get("verification_status", "")),
                str(finding.get("title", "")),
                str(finding.get("source_intent_id") or "—"),
                ", ".join(asset_ids) or "—",
                str(finding.get("evidence", "")),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 1:
                    item.setForeground(QColor({"critical": "#f87171", "high": "#fb923c", "medium": "#fbbf24", "low": "#7dd3fc"}.get(value, "#9fb3c8")))
                if column == 2:
                    item.setForeground(QColor("#6ee7b7" if value == "verified" else "#fbbf24"))
                self.findings_table.setItem(row, column, item)
        lines: list[str] = []
        lines.append("=== FACTS ===")
        for fact in state.get("facts", []):
            lines.append(f"{fact.get('id')} [{fact.get('confidence')}] (intent {fact.get('source_intent_id')}) {fact.get('content')}")
        lines.append("")
        lines.append("=== HINTS ===")
        for hint in state.get("hints", []):
            lines.append(f"{hint.get('id')} (intent {hint.get('source_intent_id') or '—'}) {hint.get('content')}")
        lines.append("")
        lines.append("=== UNCOVERED DIRECTIONS ===")
        for direction in state.get("uncovered_directions", []):
            lines.append(f"- [{direction.get('kind')}] {direction.get('title') or direction.get('value')}: {direction.get('hint')}")
        self.facts_text.setPlainText("\n".join(lines))

    # --------------------------------------------------------------- traces
    def refresh_traces(self) -> None:
        if self.store is None or self._closing:
            return
        query = self.trace_search_edit.text().strip()
        try:
            if query:
                hits = self.store.search_all_worker_traces(query, limit=80)
                rows = [
                    {
                        "trace_id": hit.get("trace_id"),
                        "worker": hit.get("worker_id") or hit.get("agent_id") or "—",
                        "intent": hit.get("intent_id") or "—",
                        "step": str(hit.get("step_index")) if hit.get("step_index") is not None else "summary",
                        "kind": hit.get("step_kind") or "",
                        "tool": hit.get("tool") or "",
                        "snippet": hit.get("snippet") or hit.get("content") or "",
                    }
                    for hit in hits
                ]
                summary = f"Search '{query}' matched {len(hits)} hit(s) across all worker/subagent traces."
            else:
                traces = self.store.list_worker_traces(limit=80)
                rows = [
                    {
                        "trace_id": trace.get("trace_id"),
                        "worker": trace.get("worker_id") or trace.get("agent_id") or "—",
                        "intent": trace.get("intent_id") or "—",
                        "step": str(trace.get("steps", 0)),
                        "kind": trace.get("kind") or "",
                        "tool": "",
                        "snippet": trace.get("summary") or "",
                    }
                    for trace in traces
                ]
                summary = f"{len(traces)} worker/subagent trace(s). Enter a query to search observations across all traces."
        except Exception as exc:  # noqa: BLE001
            self.trace_summary.setText(f"Trace read error: {exc}")
            return
        self._trace_rows = rows
        self.trace_summary.setText(summary)
        self.traces_table.setRowCount(0)
        self.traces_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            values = [
                str(row["trace_id"]),
                str(row["worker"]),
                str(row["intent"]),
                str(row["step"]),
                str(row["kind"]),
                str(row["tool"]),
                str(row["snippet"]),
            ]
            for column, value in enumerate(values):
                self.traces_table.setItem(row_index, column, QTableWidgetItem(value))

    def _trace_selected(self) -> None:
        selected = self.traces_table.selectedItems()
        if not selected or self.store is None:
            return
        row_index = selected[0].row()
        if row_index < 0 or row_index >= len(self._trace_rows):
            return
        trace_id = self._trace_rows[row_index].get("trace_id")
        if not trace_id:
            return
        try:
            trace = self.store.get_worker_trace(str(trace_id))
        except Exception as exc:  # noqa: BLE001
            self.trace_detail.setPlainText(f"Could not load trace {trace_id}: {exc}")
            return
        lines = [
            f"Trace: {trace.get('id')}  kind={trace.get('kind')}  status={trace.get('status')}",
            f"Worker/agent: {trace.get('worker_id') or trace.get('agent_id')}  intent: {trace.get('intent_id')}  node: {trace.get('node_id')}",
            f"Started: {trace.get('started_at')}  finished: {trace.get('finished_at')}",
            f"Summary: {trace.get('summary')}",
            "",
            "Steps:",
        ]
        for step in trace.get("steps", []):
            lines.append(f"  [{step.get('index')}] {step.get('kind')} tool={step.get('tool')} args={json.dumps(step.get('arguments'), ensure_ascii=False, default=str)}")
            if step.get("observation"):
                lines.append(f"      observation: {step.get('observation')}")
            if step.get("content"):
                lines.append(f"      content: {step.get('content')}")
        self.trace_detail.setPlainText("\n".join(lines))

    # ------------------------------------------------------------- selection
    def _on_scene_selection(self, scene: QGraphicsScene) -> None:
        selected = scene.selectedItems()
        if not selected:
            return
        item = selected[0]
        node_id = getattr(item, "node_id", None)
        if not node_id:
            return
        self._select_node(str(node_id))

    def _select_node(self, node_id: str) -> None:
        self._selected_node_id = node_id
        self.selected_node_label.setText(f"Selected node: {node_id}")
        self.subagent_node_label.setText(f"Selected node: {node_id}")
        self._show_node_context(node_id)
        self._update_controls()

    def _show_node_context(self, node_id: str) -> None:
        if self.store is None:
            return
        try:
            context = self.store.get_node_context(node_id)
        except Exception as exc:  # noqa: BLE001
            self.inspector_text.setPlainText(f"Could not read node {node_id}: {exc}")
            return
        if context.get("error"):
            self.inspector_text.setPlainText(str(context["error"]))
            return
        self.inspector_text.setPlainText(json.dumps(context, indent=2, ensure_ascii=False, default=str))

    # ----------------------------------------------------------- Kali tools
    def _load_kali_categories(self) -> None:
        if self._closing:
            return

        def call() -> list[dict[str, Any]]:
            return kali_tools.list_categories()

        def success(categories: list[dict[str, Any]]) -> None:
            current = self.tools_category_combo.currentData()
            self.tools_category_combo.blockSignals(True)
            self.tools_category_combo.clear()
            self.tools_category_combo.addItem("All categories", None)
            for category in categories:
                self.tools_category_combo.addItem(
                    f"{category.get('id')} • {category.get('name', '')} ({category.get('available', 0)} avail)",
                    category.get("id"),
                )
            index = self.tools_category_combo.findData(current)
            self.tools_category_combo.setCurrentIndex(index if index >= 0 else 0)
            self.tools_category_combo.blockSignals(False)

        self._run_async(call, success, lambda _msg: None)

    def search_kali_tools(self) -> None:
        if self._closing:
            return
        category = self.tools_category_combo.currentData()
        query = self.tools_search_edit.text().strip() or None
        self._tools_error = None
        self.tools_summary.setText("Searching the _tools / Kali inventory...")

        def call() -> dict[str, Any]:
            return kali_tools.list_tools(category=category, search=query, available_only=True, limit=120)

        def success(payload: dict[str, Any]) -> None:
            tools = payload.get("tools", [])
            self.kali_tools_table.setRowCount(0)
            self.kali_tools_table.setRowCount(len(tools))
            for row, tool in enumerate(tools):
                values = [
                    str(tool.get("name", "")),
                    str(tool.get("package", "")),
                    str(tool.get("executable", "")),
                    ", ".join(tool.get("categories", [])),
                    str(tool.get("description", "")),
                ]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(value)
                    if column == 0:
                        font = QFont()
                        font.setBold(True)
                        item.setFont(font)
                    self.kali_tools_table.setItem(row, column, item)
            self.tools_summary.setText(
                f"Showing {len(tools)} of {payload.get('total', len(tools))} available tool(s) from _tools"
                + (f" • category {category}" if category else "")
                + (f" • search '{query}'" if query else "")
                + " — agents call list_kali_tools / run_kali_tool against this same inventory."
            )

        def failure(message: str) -> None:
            self._tools_error = message
            self.tools_summary.setText(f"Kali inventory error: {message}")

        self._run_async(call, success, failure)

    # -------------------------------------------------------------- threads
    def _run_async(self, call: Callable[[], Any], on_success: Callable[[Any], None], on_error: Callable[[str], None] | None = None) -> None:
        if self._closing:
            return
        thread = ApiThread(call, self)
        self._threads.append(thread)

        def cleanup(_result: Any = None) -> None:
            if thread in self._threads:
                self._threads.remove(thread)

        def guarded_success(result: Any) -> None:
            cleanup()
            if self._closing:
                return
            try:
                on_success(result)
            except Exception as exc:  # noqa: BLE001
                self._generic_error(str(exc))

        def guarded_failure(message: str) -> None:
            cleanup()
            if self._closing:
                return
            (on_error or self._generic_error)(message)

        thread.succeeded.connect(guarded_success)
        thread.failed.connect(guarded_failure)
        thread.finished.connect(thread.deleteLater)
        thread.start()

    def _generic_error(self, message: str) -> None:
        self.statusBar().showMessage(f"Error: {message}", 9000)
        self._append_event("ui_error", {"error": message})

    def wait_for_threads(self, timeout_ms: int = 6000) -> None:
        if self._engine_thread is not None and self._engine_thread.isRunning():
            self._engine_thread.wait(timeout_ms)
            if self._engine_thread.isRunning() and self.engine is not None:
                self.engine.cancel()
                self._engine_thread.wait(1500)
            if self._engine_thread.isRunning():
                self._engine_thread.terminate()
                self._engine_thread.wait(1000)
        for thread in list(self._threads):
            if thread.isRunning():
                thread.wait(timeout_ms)
            if thread.isRunning():
                thread.terminate()
                thread.wait(1000)
        self._threads = []

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        self._closing = True
        self._refresh_timer.stop()
        if self.engine is not None and self._running:
            self.engine.cancel()
        self.wait_for_threads(6000)
        super().closeEvent(event)


def smoke_test() -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    window = MainWindow(persist=False)
    window._suppress_dialogs = True
    window.authorized_check.setChecked(True)
    window.target_edit.setText("http://127.0.0.1")
    window.rounds_spin.setValue(6)
    window.show()
    window.start_run(use_llm=False)

    state = {"stage": "engine", "deadline": time.time() + 90.0, "tool_deadline": 0.0, "timed_out": False}

    def finish(timed_out: bool = False) -> None:
        state["timed_out"] = timed_out
        window.close()
        app.quit()

    def poll() -> None:
        if state["stage"] == "engine":
            if window._last_result is None and window._engine_error is None:
                if time.time() > state["deadline"]:
                    finish(timed_out=True)
                return
            if window._engine_error:
                finish(timed_out=False)
                return
            window._refresh_from_store()
            state["stage"] = "tools"
            state["tool_deadline"] = time.time() + 30.0
            window.tools_search_edit.setText("nmap")
            window.search_kali_tools()
            return
        if state["stage"] == "tools":
            if window.kali_tools_table.rowCount() > 0 or window._tools_error:
                finish(timed_out=False)
            elif time.time() > state["tool_deadline"]:
                finish(timed_out=True)

    timer = QTimer()
    timer.timeout.connect(poll)
    timer.start(200)
    app.exec()
    timer.stop()
    window._closing = True
    window.wait_for_threads(4000)

    result = window._last_result
    stats = (window._state or {}).get("stats", {})
    exploration_nodes = len(window._exploration_items)
    asset_nodes = len(window._asset_items)
    trace_hits: list[dict[str, Any]] = []
    if window.store is not None:
        try:
            trace_hits = window.store.search_all_worker_traces("nginx", limit=5)
        except Exception:  # noqa: BLE001
            trace_hits = []
    todo_rows = window.todolist_table.rowCount()
    finding_rows = window.findings_table.rowCount()
    subagent_rows = window.subagent_runs_table.rowCount()
    tools_rows = window.kali_tools_table.rowCount()
    events_lines = len(window.events_text.toPlainText().splitlines())
    ok = (
        result is not None
        and result.status == "done"
        and not state["timed_out"]
        and stats.get("goals_proven", 0) >= 1
        and stats.get("intents", 0) >= 1
        and stats.get("facts", 0) >= 1
        and stats.get("findings", 0) >= 1
        and stats.get("assets", 0) >= 1
        and stats.get("traces", 0) >= 1
        and stats.get("todolist_done", 0) >= 1
        and exploration_nodes > 0
        and asset_nodes > 0
        and bool(trace_hits)
        and todo_rows > 0
        and finding_rows > 0
        and subagent_rows > 0
        and tools_rows > 0
    )
    print(
        "ARTEX UI smoke test finished. "
        f"ok={ok} status={result.status if result else 'none'} timed_out={state['timed_out']} "
        f"stats={stats} exploration_nodes={exploration_nodes} asset_nodes={asset_nodes} "
        f"todo_rows={todo_rows} finding_rows={finding_rows} subagent_rows={subagent_rows} "
        f"trace_hits={len(trace_hits)} tools_rows={tools_rows} events={events_lines} "
        f"engine_error={window._engine_error} tools_error={window._tools_error}"
    )
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--smoke-test", action="store_true", help="Run the offline demo, validate graphs/traces/tools, then exit")
    parser.add_argument("--auto-demo", action="store_true", help="Launch and automatically run the offline demo")
    parser.add_argument("--auto-close-ms", type=int, default=0, help="Automatically close the window after this many milliseconds")
    parser.add_argument("--no-persist", action="store_true", help="Do not persist the graph JSON under runtime/artex/tasks")
    args = parser.parse_args(argv)

    if args.smoke_test:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        return smoke_test()

    app = QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    window = MainWindow(persist=not args.no_persist)
    window.show()
    if args.auto_demo:
        window.authorized_check.setChecked(True)
        QTimer.singleShot(350, lambda: window.start_run(use_llm=False))
    if args.auto_close_ms > 0:
        QTimer.singleShot(args.auto_close_ms, window.close)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
