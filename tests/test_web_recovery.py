"""Trusted-local lifecycle interruption and offline recovery regression."""
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from common import Fault, ROOT, call
import security_client as auth
import state_backup
import web_supervisor as supervisor


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.root=self.base/"狀態 state"
        env=patch.dict(os.environ,CM_HOME=str(self.root),CM_TRANSPORT="oneshot",CM_GF_CONTROL="oneshot")
        env.start()
        self.addCleanup(env.stop)

    def test_forced_exit_preserves_marker_and_identity(self):
        child=subprocess.Popen([sys.executable,"-m","web_supervisor"],cwd=ROOT,
                               stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+20
            while supervisor.current()["state"]!="running" and time.monotonic()<deadline:
                self.assertIsNone(child.poll())
                time.sleep(.1)
            self.assertEqual(supervisor.current()["state"],"running")
            self.assertEqual(supervisor.control("start")["state"],"running")
            identity=auth.identity(auth.key())[0]
            marker=self.root/"web-runtime"/"instance.json"
            evidence=marker.read_bytes()
            child.kill()
            child.wait(timeout=10)
            self.assertEqual(supervisor.current(),{"state":"recovery-required"})
            with self.assertRaises(Fault) as exc:
                supervisor.control("start")
            self.assertEqual(exc.exception.code,"RECOVERY_REQUIRED")
            self.assertEqual(marker.read_bytes(),evidence)
            self.assertEqual(auth.identity(auth.key())[0],identity)
            target=self.base/"復原 backup"
            result=state_backup.backup(target,all_writers_stopped=True)
            self.assertTrue(result["interrupted_runtime"])
            self.assertTrue(state_backup.verify(target)["verified"])
            self.assertFalse((target/"state"/"web-runtime").exists())
            working=self.base/"working recovery copy"
            shutil.copytree(target/"state",working)
            with patch.dict(os.environ,CM_HOME=str(working)):
                self.assertEqual(auth.identity(auth.key())[0],identity)
                self.assertEqual(call("MainCore","status",{})["maincore"],"ready")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)

    def test_backup_no_overwrite_or_unconfirmed_copy(self):
        call("MainCore","init",{"roots":[],"hosts":[]})
        auth.enroll()
        auth.open_session("1000")
        target=self.base/"backup"
        with self.assertRaises(Fault):
            state_backup.backup(target)
        self.assertFalse(target.exists())
        with self.assertRaises(Fault):
            state_backup.backup(self.root/"nested",all_writers_stopped=True)
        result=state_backup.backup(target,all_writers_stopped=True)
        self.assertGreater(result["files"],0)
        self.assertTrue(state_backup.verify(target)["verified"])
        with self.assertRaises(Fault):
            state_backup.backup(target,all_writers_stopped=True)
        self.assertTrue(state_backup.verify(target)["verified"])
        (target/"state"/"client"/"environment.key").write_bytes(b"damaged")
        with self.assertRaises(Fault) as exc:
            state_backup.verify(target)
        self.assertEqual(exc.exception.code,"INTEGRITY_ERROR")

    def test_control_parser_rejects_oversize_and_duplicates(self):
        folder=supervisor.directory()
        file=folder/"fixture.request"
        file.write_bytes(b"x"*4097)
        with self.assertRaises(Fault):
            supervisor.read_control(file)
        file.write_text('{"op":"ping","op":"stop"}',encoding="utf-8")
        with self.assertRaises(Fault):
            supervisor.read_control(file)


if __name__=="__main__":
    unittest.main()
