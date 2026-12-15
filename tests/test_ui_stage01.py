import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from common import Fault, call, request
from plugins.UI import runtime
from plugins.UI.tasks import UI_T001, UI_T002
from linker.cli_manifest import component

class UIStage01(unittest.TestCase):
    def test_manifest_and_capabilities(self):
        result = call("UI", "assets.manifest", {})
        self.assertEqual(result["integrity"], "VERIFIED_LOCAL_HASHES")
        self.assertFalse(result["signature_verified"])
        self.assertEqual(result["diagnostic"]["vu_code"], "STRUCTURE_ONLY")
        self.assertFalse(result["execution_authority"])
        caps = call("UI", "capabilities.describe", {})
        self.assertFalse(caps["runtime_ready"])
        self.assertTrue(caps["capabilities"])
        self.assertTrue(all(not x["available"] for x in caps["capabilities"].values()))
        self.assertFalse(component("UI")["direct_cli"])

    def test_reject_payload_and_auth(self):
        with self.assertRaises(Fault):
            UI_T001.execute(request("UI", "assets.manifest", {"path": "../common.py"}))
        req = request("UI", "capabilities.describe", {})
        req["auth"] = {"session_id": "fake"}
        with self.assertRaises(Fault):
            UI_T002.execute(req)
        with self.assertRaises(Fault):
            call("UI", "unknown.operation", {})

    def test_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "UI"
            shutil.copytree(runtime.ROOT, root)
            with patch.object(runtime, "ROOT", root), patch.object(UI_T001, "ROOT", root):
                UI_T001.AE()
                path = root / "dist/app.js"
                path.write_bytes(path.read_bytes() + b"tampered")
                with self.assertRaises(Fault) as err:
                    UI_T001.AE()
                self.assertEqual(err.exception.code, "HASH_MISMATCH")

    def test_dist_no_external_dependencies(self):
        root = runtime.ROOT / "dist"
        for path in root.iterdir():
            if path.suffix in (".html", ".css", ".js"):
                content = path.read_text(encoding="utf-8")
                for token in ("https://", "http://", "XMLHttpRequest") + (() if path.name == "gateway-client.js" else ("fetch(",)) + (() if path.name == "preferences.js" else ("localStorage",)):
                    self.assertNotIn(token, content)
        self.assertEqual(set(p.name for p in root.iterdir()),
                         set(runtime.load_contract()[1]["assets"]) | {"manifest.json"})

if __name__ == "__main__":
    unittest.main()
