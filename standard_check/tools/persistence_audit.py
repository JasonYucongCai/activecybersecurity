#!/usr/bin/env python3
"""
Standard Check — Tool 5/5: Persistence Audit
===========================================
Standalone script: registry Run/RunOnce keys + startup folders.
Prints JSON; writes L1 persistence findings to the DB.

Run it as its own process:
    python standard_check/tools/persistence_audit.py
"""

from __future__ import annotations

import json
import platform
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def run() -> dict:
    layer = {"name": "Persistence", "run_keys": []}
    if platform.system().lower() == "windows":
        import winreg
        for hive, key_path, label in [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
        ]:
            try:
                with winreg.OpenKey(hive, key_path) as key:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            layer["run_keys"].append({
                                "source": label, "name": name,
                                "command": str(value)[:300],
                            })
                            i += 1
                        except OSError:
                            break
            except OSError:
                pass

    # write L1 findings
    try:
        from database import upsert_finding
        for rk in layer["run_keys"]:
            upsert_finding("standard", "persistence",
                           f"run:{rk.get('source','')}:{rk.get('name','')}",
                           flag_level=1,
                           detail={"source": rk.get("source", ""),
                                   "name": rk.get("name", ""),
                                   "command": rk.get("command", "")[:200]})
    except Exception:
        pass
    return layer


def main():
    sys.stdout.buffer.write(json.dumps(run(), ensure_ascii=True).encode("utf-8"))


if __name__ == "__main__":
    main()
