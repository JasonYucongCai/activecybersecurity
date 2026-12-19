#!/usr/bin/env python3
"""PySide6 UI for the Kali WSL cybersecurity platform.

Connects to the running `_subsystem/kali_win_core` HTTP service and displays
the 16 Kali tool categories and the tools available inside the Kali WSL
distribution. The UI never talks to WSL/Kali directly; it only uses the core.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core_client import CoreClient, CoreError

REPO_ROOT = Path(__file__).resolve().parents[2]
CORE_SCRIPT = REPO_ROOT / "_subsystem" / "kali_win_core" / "python" / "kali_core.py"

STYLE = """
QMainWindow, QWidget { background-color: #0f1419; color: #d9e2ec; font-family: 'Segoe UI', sans-serif; font-size: 10pt; }
QFrame#Header { background-color: #151d26; border: 1px solid #243140; border-radius: 8px; }
QLabel#Title { font-size: 18pt; font-weight: 700; color: #f4f9ff; }
QLabel#Subtitle { color: #8fa3b8; }
QLabel#StatusOnline { background-color: #103b2a; color: #6ee7b7; border: 1px solid #1f6f4f; border-radius: 10px; padding: 4px 12px; font-weight: 600; }
QLabel#StatusOffline { background-color: #4a1616; color: #fca5a5; border: 1px solid #7f1d1d; border-radius: 10px; padding: 4px 12px; font-weight: 600; }
QLabel#StatValue { font-size: 16pt; font-weight: 700; color: #7dd3fc; }
QLabel#StatCaption { color: #8fa3b8; font-size: 9pt; }
QLineEdit, QPlainTextEdit { background-color: #151d26; border: 1px solid #2b3b4d; border-radius: 6px; padding: 6px; color: #e6eef7; selection-background-color: #2563eb; }
QLineEdit:focus { border-color: #38bdf8; }
QListWidget { background-color: #151d26; border: 1px solid #243140; border-radius: 6px; outline: 0; }
QListWidget::item { padding: 7px 8px; border-bottom: 1px solid #1c2733; }
QListWidget::item:selected { background-color: #1e3a5f; color: #ffffff; }
QTableWidget { background-color: #121a22; alternate-background-color: #161f2a; border: 1px solid #243140; border-radius: 6px; gridline-color: #1f2c3a; selection-background-color: #1e3a5f; selection-color: #ffffff; }
QTableWidget::item:selected { background-color: #1e3a5f; color: #ffffff; }
QHeaderView::section { background-color: #1a2531; color: #9fb3c8; padding: 6px; border: none; border-right: 1px solid #243140; font-weight: 600; }
QPushButton { background-color: #1d4ed8; color: white; border: none; border-radius: 6px; padding: 7px 14px; font-weight: 600; }
QPushButton:hover { background-color: #2563eb; }
QPushButton:disabled { background-color: #334155; color: #94a3b8; }
QPushButton#Secondary { background-color: #243140; border: 1px solid #36485c; }
QPushButton#Secondary:hover { background-color: #2f4053; }
QGroupBox { border: 1px solid #243140; border-radius: 6px; margin-top: 10px; padding-top: 10px; font-weight: 600; }
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: #9fb3c8; }
QSplitter::handle { background-color: #243140; }
QCheckBox { spacing: 6px; color: #b8c7d9; }
"""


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


class MainWindow(QMainWindow):
    def __init__(self, core_url: str) -> None:
        super().__init__()
        self.setWindowTitle("Kali Windows Cyber Security Platform")
        self.resize(1480, 920)
        self.client = CoreClient(core_url)
        self._threads: list[ApiThread] = []
        self._closing = False
        self._online = False
        self._categories: list[dict[str, Any]] = []
        self._selected_category: str | None = None
        self._current_tools: list[dict[str, Any]] = []
        self._filter_timer = QTimer(self)
        self._filter_timer.setSingleShot(True)
        self._filter_timer.setInterval(350)
        self._filter_timer.timeout.connect(self.refresh_tools)
        self._status_timer = QTimer(self)
        self._status_timer.setInterval(5000)
        self._status_timer.timeout.connect(self.poll_status)
        self._build_ui()
        self._set_online(False, "Connecting to kali_win_core...")
        QTimer.singleShot(100, self.poll_status)
        self._status_timer.start()

    # ------------------------------------------------------------------ UI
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
        title = QLabel("Kali Windows Cyber Security Platform", objectName="Title")
        subtitle = QLabel("Kali Linux on WSL • managed by kali_win_core (C++ bridge + Python service) • no Win-KeX dependency", objectName="Subtitle")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header_layout.addLayout(title_box, 1)

        stats = QGridLayout()
        stats.setHorizontalSpacing(22)
        self.stat_categories = self._stat(stats, 0, "Categories")
        self.stat_tools = self._stat(stats, 1, "Tools found")
        self.stat_available = self._stat(stats, 2, "Available")
        self.stat_installed = self._stat(stats, 3, "Installed")
        header_layout.addLayout(stats)

        self.status_label = QLabel("Core offline", objectName="StatusOffline")
        header_layout.addWidget(self.status_label)
        self.start_core_button = QPushButton("Start Core", objectName="Secondary")
        self.start_core_button.setToolTip("Launch _subsystem/kali_win_core/python/kali_core.py serve with this venv")
        self.start_core_button.clicked.connect(self.start_core_service)
        header_layout.addWidget(self.start_core_button)
        refresh_button = QPushButton("Refresh")
        refresh_button.clicked.connect(self.manual_refresh)
        header_layout.addWidget(refresh_button)
        root_layout.addWidget(header)

        splitter = QSplitter(Qt.Horizontal)
        sidebar = QWidget()
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)
        sidebar_layout.setSpacing(8)
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search tools, commands, packages...")
        self.search_box.textChanged.connect(self._schedule_filter)
        sidebar_layout.addWidget(self.search_box)
        self.available_only = QCheckBox("Show available tools only")
        self.available_only.toggled.connect(self._schedule_filter)
        sidebar_layout.addWidget(self.available_only)
        sidebar_layout.addWidget(QLabel("Kali tool categories"))
        self.category_list = QListWidget()
        self.category_list.currentItemChanged.connect(self._category_changed)
        sidebar_layout.addWidget(self.category_list, 1)
        splitter.addWidget(sidebar)

        right_splitter = QSplitter(Qt.Vertical)
        tools_box = QGroupBox("Tools")
        tools_layout = QVBoxLayout(tools_box)
        self.tools_summary = QLabel("Waiting for core...")
        self.tools_summary.setStyleSheet("color: #8fa3b8;")
        tools_layout.addWidget(self.tools_summary)
        self.tools_table = QTableWidget(0, 6)
        self.tools_table.setHorizontalHeaderLabels(["Tool", "Package", "Command", "Status", "Category", "Description"])
        self.tools_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tools_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tools_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tools_table.setAlternatingRowColors(True)
        self.tools_table.verticalHeader().setVisible(False)
        self.tools_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.tools_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.tools_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.tools_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.tools_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.tools_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.Stretch)
        self.tools_table.itemSelectionChanged.connect(self._tool_selected)
        tools_layout.addWidget(self.tools_table)
        right_splitter.addWidget(tools_box)

        bottom = QWidget()
        bottom_layout = QHBoxLayout(bottom)
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        detail_box = QGroupBox("Tool details")
        detail_layout = QGridLayout(detail_box)
        self.detail_labels: dict[str, QLabel] = {}
        rows = [("name", "Name"), ("package", "Package"), ("command", "Command"), ("exec", "Exec"), ("status", "Status"), ("categories", "Kali categories"), ("comment", "Description")]
        for row, (key, caption) in enumerate(rows):
            label = QLabel(caption)
            label.setStyleSheet("color: #8fa3b8;")
            value = QLabel("—")
            value.setWordWrap(True)
            value.setTextInteractionFlags(Qt.TextSelectableByMouse)
            detail_layout.addWidget(label, row, 0, Qt.AlignTop)
            detail_layout.addWidget(value, row, 1)
            self.detail_labels[key] = value
        detail_layout.setColumnStretch(1, 1)
        bottom_layout.addWidget(detail_box, 3)

        runner_box = QGroupBox("Kali command runner (executed via kali_win_core)")
        runner_layout = QVBoxLayout(runner_box)
        runner_row = QHBoxLayout()
        self.command_input = QLineEdit()
        self.command_input.setPlaceholderText("e.g. nmap --version")
        self.command_input.returnPressed.connect(self.run_command)
        self.run_button = QPushButton("Run")
        self.run_button.clicked.connect(self.run_command)
        runner_row.addWidget(self.command_input, 1)
        runner_row.addWidget(self.run_button)
        runner_layout.addLayout(runner_row)
        self.command_output = QPlainTextEdit()
        self.command_output.setReadOnly(True)
        self.command_output.setMaximumHeight(150)
        self.command_output.setPlaceholderText("Output from the core service appears here. Only run authorized commands.")
        runner_layout.addWidget(self.command_output)
        bottom_layout.addWidget(runner_box, 2)
        right_splitter.addWidget(bottom)
        right_splitter.setStretchFactor(0, 4)
        right_splitter.setStretchFactor(1, 2)
        splitter.addWidget(right_splitter)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([330, 1120])
        root_layout.addWidget(splitter, 1)
        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage(f"Core URL: {self.client.base_url}")

    def _stat(self, layout: QGridLayout, column: int, caption: str) -> QLabel:
        value = QLabel("—", objectName="StatValue")
        value.setAlignment(Qt.AlignCenter)
        caption_label = QLabel(caption, objectName="StatCaption")
        caption_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(value, 0, column)
        layout.addWidget(caption_label, 1, column)
        return value

    # --------------------------------------------------------------- threads
    def _run_async(self, call: Callable[[], Any], on_success: Callable[[Any], None], on_error: Callable[[str], None] | None = None) -> None:
        if self._closing:
            return
        thread = ApiThread(call, self)
        self._threads.append(thread)

        def cleanup(_result: Any = None) -> None:
            if thread in self._threads:
                self._threads.remove(thread)

        def guarded_success(result: Any) -> None:
            if self._closing:
                cleanup()
                return
            on_success(result)
            cleanup()

        def guarded_failure(message: str) -> None:
            if self._closing:
                cleanup()
                return
            (on_error or self._generic_error)(message)
            cleanup()

        thread.succeeded.connect(guarded_success)
        thread.failed.connect(guarded_failure)
        thread.finished.connect(thread.deleteLater)
        thread.start()

    def wait_for_threads(self, timeout_ms: int = 5000) -> None:
        for thread in list(self._threads):
            if thread.isRunning():
                thread.wait(timeout_ms)
            if thread.isRunning():
                thread.terminate()
                thread.wait(1000)
        self._threads = []

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        self._closing = True
        self._status_timer.stop()
        self._filter_timer.stop()
        self.wait_for_threads(4000)
        super().closeEvent(event)

    def _generic_error(self, message: str) -> None:
        self.statusBar().showMessage(f"Error: {message}", 8000)

    # ---------------------------------------------------------------- status
    def _set_online(self, online: bool, message: str = "") -> None:
        was_online = self._online
        self._online = online
        if online:
            self.status_label.setText("Core online • Kali reachable")
            self.status_label.setObjectName("StatusOnline")
            self.start_core_button.setVisible(False)
        else:
            self.status_label.setText("Core offline" if "Connecting" not in message else message)
            self.status_label.setObjectName("StatusOffline")
            self.start_core_button.setVisible(True)
        self.status_label.style().unpolish(self.status_label)
        self.status_label.style().polish(self.status_label)
        if online and not was_online:
            self.load_categories()
            self.refresh_tools()

    def poll_status(self) -> None:
        def call() -> dict[str, Any]:
            return self.client.status()

        def success(payload: dict[str, Any]) -> None:
            reachable = bool(payload.get("reachable"))
            if reachable:
                self._set_online(True)
                sysinfo = payload.get("sysinfo", {})
                self.stat_categories.setText(str(payload.get("categories", "—")))
                self.stat_tools.setText(str(payload.get("tools_total", "—")))
                self.stat_available.setText(str(payload.get("tools_available", "—")))
                self.stat_installed.setText(str(payload.get("tools_installed", "—")))
                self.statusBar().showMessage(
                    f"Core {payload.get('version')} • {sysinfo.get('distro', 'Kali')} • kernel {sysinfo.get('kernel', '')} • {sysinfo.get('user', '')}@{sysinfo.get('hostname', '')}"
                )
            else:
                self._set_online(False, "Core reachable, bridge unavailable")
                if payload.get("error"):
                    self.statusBar().showMessage(str(payload["error"]), 8000)
        self._run_async(call, success, self._status_failed)

    def _status_failed(self, message: str) -> None:
        self._set_online(False)
        self.tools_summary.setText("Core service is offline. Start it with the Start Core button or the command in the README.")
        self.statusBar().showMessage(f"{message} — expected core URL {self.client.base_url}", 8000)

    # ------------------------------------------------------------ categories
    def load_categories(self, refresh: bool = False) -> None:
        def call() -> dict[str, Any]:
            return self.client.categories(refresh=refresh)

        def success(payload: dict[str, Any]) -> None:
            self._categories = payload.get("categories", [])
            current = self._selected_category
            self.category_list.blockSignals(True)
            self.category_list.clear()
            total = int(payload.get("tools_total", sum(int(category.get("total", 0)) for category in self._categories)))
            all_item = QListWidgetItem(f"All tools  ({total})")
            all_item.setData(Qt.UserRole, None)
            self.category_list.addItem(all_item)
            selected_row = 0
            for row, category in enumerate(self._categories, start=1):
                item = QListWidgetItem(f"{category['id']}  •  {category.get('name', '')}  ({category.get('total', 0)})")
                item.setData(Qt.UserRole, category["id"])
                item.setToolTip(category.get("description", ""))
                self.category_list.addItem(item)
                if category["id"] == current:
                    selected_row = row
            self.category_list.setCurrentRow(selected_row)
            self.category_list.blockSignals(False)
            self.stat_categories.setText(str(len(self._categories)))
            self._selected_category = self.category_list.currentItem().data(Qt.UserRole) if self.category_list.currentItem() else None
        self._run_async(call, success, self._generic_error)

    def _category_changed(self, current: QListWidgetItem | None, _previous: QListWidgetItem | None) -> None:
        self._selected_category = current.data(Qt.UserRole) if current else None
        self.refresh_tools()

    def _schedule_filter(self, *_args: Any) -> None:
        self._filter_timer.start()

    # ----------------------------------------------------------------- tools
    def refresh_tools(self) -> None:
        if not self._online:
            return
        category = self._selected_category
        search = self.search_box.text().strip() or None
        available_only = self.available_only.isChecked()

        def call() -> dict[str, Any]:
            return self.client.tools(category=category, search=search, available_only=available_only)

        def success(payload: dict[str, Any]) -> None:
            tools = payload.get("tools", [])
            self._current_tools = tools
            self.tools_table.setRowCount(0)
            self.tools_table.setRowCount(len(tools))
            for row, tool in enumerate(tools):
                installed = bool(tool.get("installed"))
                available = bool(tool.get("available"))
                status = "installed" if installed else ("available" if available else "not installed")
                values = [
                    str(tool.get("name", "")),
                    str(tool.get("package", "")),
                    str(tool.get("command", "")),
                    status,
                    ", ".join(tool.get("category_ids", [])),
                    str(tool.get("comment", "")),
                ]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(value)
                    item.setData(Qt.UserRole, tool)
                    if column == 3:
                        item.setForeground(QColor("#6ee7b7" if available else "#7f8ea3"))
                    if column == 0:
                        font = QFont()
                        font.setBold(True)
                        item.setFont(font)
                    self.tools_table.setItem(row, column, item)
            self.tools_summary.setText(
                f"Showing {payload.get('total', 0)} tools • available {payload.get('available', 0)} • installed {payload.get('installed', 0)}"
                + (f" • category {category}" if category else "")
            )
            if tools:
                self.tools_table.selectRow(0)
            else:
                self._clear_details()
        self._run_async(call, success, self._generic_error)

    def _clear_details(self) -> None:
        for label in self.detail_labels.values():
            label.setText("—")

    def _tool_selected(self) -> None:
        selected = self.tools_table.selectedItems()
        if not selected:
            self._clear_details()
            return
        row = selected[0].row()
        item = self.tools_table.item(row, 0)
        tool = item.data(Qt.UserRole) if item else None
        if not isinstance(tool, dict):
            self._clear_details()
            return
        available = bool(tool.get("available"))
        installed = bool(tool.get("installed"))
        status = "installed" if installed else ("available" if available else "not installed")
        self.detail_labels["name"].setText(str(tool.get("name", "—")))
        self.detail_labels["package"].setText(str(tool.get("package") or "—"))
        self.detail_labels["command"].setText(str(tool.get("command") or "—"))
        self.detail_labels["exec"].setText(str(tool.get("exec") or "—"))
        self.detail_labels["status"].setText(status)
        self.detail_labels["categories"].setText(", ".join(tool.get("categories", [])) or "—")
        self.detail_labels["comment"].setText(str(tool.get("comment") or "—"))
        command = str(tool.get("command") or tool.get("name") or "").strip()
        if command and not self.command_input.text().strip():
            self.command_input.setPlaceholderText(f"e.g. {command} --version")

    # -------------------------------------------------------------- actions
    def manual_refresh(self) -> None:
        def call() -> dict[str, Any]:
            return self.client.refresh()

        def success(_payload: dict[str, Any]) -> None:
            self.poll_status()
            self.load_categories(refresh=True)
            self.refresh_tools()
        self._run_async(call, success, self._status_failed)

    def start_core_service(self) -> None:
        if not CORE_SCRIPT.exists():
            QMessageBox.warning(self, "Core missing", f"Core script not found:\n{CORE_SCRIPT}")
            return
        if self._online:
            return
        parsed = self.client.base_url.split("//", 1)[-1]
        host = parsed.split(":", 1)[0] or "127.0.0.1"
        port = parsed.split(":", 1)[1] if ":" in parsed else "8765"
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            subprocess.Popen(
                [sys.executable, str(CORE_SCRIPT), "serve", "--host", host, "--port", port],
                cwd=str(REPO_ROOT),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
        except OSError as exc:
            QMessageBox.warning(self, "Could not start core", str(exc))
            return
        self._set_online(False, "Starting kali_win_core...")
        self.statusBar().showMessage("Started kali_win_core process; waiting for it to become ready...")
        QTimer.singleShot(1500, self.poll_status)

    def run_command(self) -> None:
        command = self.command_input.text().strip()
        if not command:
            return
        if not self._online:
            QMessageBox.information(self, "Core offline", "Start the kali_win_core service first.")
            return
        self.run_button.setEnabled(False)
        self.command_output.setPlainText(f"$ {command}\nRunning inside Kali via kali_win_core...")

        def call() -> dict[str, Any]:
            return self.client.run(command, timeout=120.0)

        def success(payload: dict[str, Any]) -> None:
            self.run_button.setEnabled(True)
            output = []
            if payload.get("stdout"):
                output.append(payload["stdout"].rstrip())
            if payload.get("stderr"):
                output.append("[stderr]\n" + payload["stderr"].rstrip())
            output.append(f"[exit code {payload.get('exit_code')}]")
            if payload.get("truncated"):
                output.append("[output truncated]")
            self.command_output.setPlainText("\n".join(output))

        def failure(message: str) -> None:
            self.run_button.setEnabled(True)
            self.command_output.setPlainText(f"$ {command}\n[error]\n{message}")

        self._run_async(call, success, failure)


def smoke_test(core_url: str) -> int:
    import time

    app = QApplication.instance() or QApplication(sys.argv)
    window = MainWindow(core_url)
    deadline = time.time() + 90.0
    timed_out = False

    def check() -> None:
        nonlocal timed_out
        if window._online and window._current_tools:
            window.close()
            app.quit()
        elif time.time() > deadline:
            timed_out = True
            window.close()
            app.quit()

    poll = QTimer()
    poll.timeout.connect(check)
    poll.start(500)
    QTimer.singleShot(500, window.poll_status)
    app.exec()
    poll.stop()
    window._closing = True
    window._status_timer.stop()
    window._filter_timer.stop()
    window.wait_for_threads(4000)
    online = window._online
    tools = len(window._current_tools)
    print(f"UI smoke test finished. online={online} tools={tools} timed_out={timed_out}")
    return 0 if online and not timed_out else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-url", default=os.environ.get("KALI_CORE_URL", "http://127.0.0.1:8765"))
    parser.add_argument("--smoke-test", action="store_true", help="Connect, load tools, and exit (for validation)")
    args = parser.parse_args(argv)
    if args.smoke_test:
        return smoke_test(args.core_url)
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    window = MainWindow(args.core_url)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
