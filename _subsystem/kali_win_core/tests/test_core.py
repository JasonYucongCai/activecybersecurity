"""Focused tests for Kali core category mapping and tool filtering."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
CORE_PATH = ROOT / "_subsystem" / "kali_win_core" / "python" / "kali_core.py"
SPEC = importlib.util.spec_from_file_location("kali_core", CORE_PATH)
assert SPEC and SPEC.loader
kali_core = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(kali_core)

SAMPLE_TOOLS = {
    "total": 3,
    "available": 2,
    "installed": 1,
    "tools": [
        {
            "id": "kali-nmap",
            "name": "nmap",
            "comment": "network mapper",
            "exec": "/usr/bin/nmap",
            "command": "/usr/bin/nmap",
            "package": "nmap",
            "installed": True,
            "available": True,
            "categories": ["kali-network-information", "kali-reconnaissance"],
        },
        {
            "id": "kali-john",
            "name": "john",
            "comment": "password cracker",
            "exec": "/usr/bin/john",
            "command": "/usr/bin/john",
            "package": "john",
            "installed": True,
            "available": True,
            "categories": ["kali-password-cracking"],
        },
        {
            "id": "kali-ghidra",
            "name": "ghidra",
            "comment": "reverse engineering suite",
            "exec": "/usr/bin/ghidra",
            "command": "/usr/bin/ghidra",
            "package": "ghidra",
            "installed": False,
            "available": False,
            "categories": ["kali-resource-development"],
        },
    ],
}


class CoreMappingTests(unittest.TestCase):
    def setUp(self) -> None:
        kali_core.invalidate_cache()

    def test_categories_file_has_16_kali_categories(self) -> None:
        categories = kali_core.load_categories()
        self.assertEqual(len(categories), 16)
        self.assertEqual(categories[0]["id"], "01_reconnaissance")
        self.assertEqual(categories[-1]["id"], "16_services_and_other_tools")
        menu_names = {category["kali_menu_name"] for category in categories}
        self.assertIn("01 - Reconnaissance", menu_names)
        self.assertIn("16 - Services and Other Tools", menu_names)

    def test_inventory_maps_slack_subcategories_to_platform_categories(self) -> None:
        with patch.object(kali_core, "bridge_call", return_value=json.loads(json.dumps(SAMPLE_TOOLS))):
            inventory = kali_core.get_inventory(force=True)
        by_name = {tool["name"]: tool for tool in inventory["tools"]}
        self.assertEqual(by_name["nmap"]["category_ids"], ["01_reconnaissance"])
        self.assertEqual(by_name["john"]["category_ids"], ["08_credential_access"])
        self.assertEqual(by_name["ghidra"]["category_ids"], ["02_resource_development"])
        counts = inventory["category_counts"]
        self.assertEqual(counts["01_reconnaissance"]["available"], 1)
        self.assertEqual(counts["08_credential_access"]["total"], 1)

    def test_filters_and_search(self) -> None:
        with patch.object(kali_core, "bridge_call", return_value=json.loads(json.dumps(SAMPLE_TOOLS))):
            kali_core.invalidate_cache()
            payload = kali_core.get_tools(category="08_credential_access")
            self.assertEqual([tool["name"] for tool in payload["tools"]], ["john"])
            payload = kali_core.get_tools(search="reverse")
            self.assertEqual([tool["name"] for tool in payload["tools"]], ["ghidra"])
            payload = kali_core.get_tools(available_only=True)
            self.assertEqual(payload["total"], 2)

    def test_run_command_rejects_empty(self) -> None:
        with self.assertRaises(kali_core.WslError):
            kali_core.run_command([])

    def test_write_manifests_creates_category_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(kali_core, "TOOLS_ROOT", Path(tmp)), \
                patch.object(kali_core, "bridge_call", return_value=json.loads(json.dumps(SAMPLE_TOOLS))):
            kali_core.invalidate_cache()
            result = kali_core.write_manifests()
            self.assertEqual(result["categories"], 16)
            manifest = json.loads((Path(tmp) / "01_reconnaissance" / "tools.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["total"], 1)
            self.assertEqual(manifest["tools"][0]["name"], "nmap")
            credential = json.loads((Path(tmp) / "08_credential_access" / "tools.json").read_text(encoding="utf-8"))
            self.assertEqual(credential["tools"][0]["package"], "john")


if __name__ == "__main__":
    unittest.main()
