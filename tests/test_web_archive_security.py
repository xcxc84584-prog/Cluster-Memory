"""Windows ZIP namespace and manifest regression cases (no extraction)."""
import hashlib
import json
from pathlib import Path
import stat
import tempfile
import unittest
import zipfile

from portable.package import verify


class PortableArchiveSecurity(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path=Path(temp.name)/"candidate.zip"

    def write(self, entries, manifest=None):
        files={entry.filename if isinstance(entry,zipfile.ZipInfo) else entry:
               hashlib.sha256(data).hexdigest() for entry,data in entries}
        doc=dict(schema="cm-portable/1",channel="unsigned-preview",arch="win-x64",
                 commit="a"*40,files=files)
        with zipfile.ZipFile(self.path,"w") as archive:
            for entry,data in entries:
                archive.writestr(entry,data)
            archive.writestr("bundle.json",json.dumps(doc) if manifest is None else manifest)

    def test_valid_unicode(self):
        self.write([("app/測試 folder/file.txt",b"abc"),("app/other.txt",b"")])
        self.assertEqual(verify(self.path)["commit"],"a"*40)

    def test_unsafe_paths(self):
        for names in [
            ["../escape"],["/absolute"],["C:/escape"],["a\\b"],["a:stream"],
            ["a?b"],["a\x01b"],["directory./file"],["directory /file"],
            ["CON.txt"],["app/NUL.tar.gz"],["COM¹.log"],["LPT9"],["AUX .txt"],
            ["CONIN$"],["CONOUT$"],["app/Foo/a","app/foo/b"],
            ["app","app/file"],["app/file","app"],["APP","app/file"],
            ["bundle.json/child"]
        ]:
            with self.subTest(names=names):
                self.write([(name,b"x") for name in names])
                with self.assertRaises(ValueError):
                    verify(self.path)

    def test_special_entries(self):
        for mode in (stat.S_IFLNK,stat.S_IFIFO,stat.S_IFDIR):
            with self.subTest(mode=mode):
                entry=zipfile.ZipInfo("special")
                entry.create_system=3
                entry.external_attr=(mode|0o600)<<16
                self.write([(entry,b"target")])
                with self.assertRaises(ValueError):
                    verify(self.path)
        entry=zipfile.ZipInfo("reparse")
        entry.create_system=0
        entry.external_attr=0x400
        self.write([(entry,b"target")])
        with self.assertRaises(ValueError):
            verify(self.path)

    def test_manifest_rejects_ambiguous_and_invalid_fields(self):
        doc=dict(schema="cm-portable/1",channel="unsigned-preview",arch="win-x64",
                 commit="a"*40,files={})
        valid=json.dumps(doc)
        cases=[valid.replace('"files": {}','"files": {}, "files": {}'),
               json.dumps(dict(doc,commit="not-a-commit")),
               json.dumps(dict(doc,files=[])),
               json.dumps(dict(doc,files={"bundle.json":"a"*64})),
               json.dumps(dict(doc,extra=True))]
        for manifest in cases:
            with self.subTest(manifest=manifest):
                self.write([],manifest)
                with self.assertRaises(ValueError):
                    verify(self.path)

    def test_digest_mismatch(self):
        self.write([("file",b"actual")],json.dumps(dict(
            schema="cm-portable/1",channel="unsigned-preview",arch="win-x64",
            commit="a"*40,files={"file":"0"*64})))
        with self.assertRaises(ValueError):
            verify(self.path)
