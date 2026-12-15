"""Deterministic, offline build with preinstalled pinned TypeScript compiler."""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from .runtime import ROOT, load_contract

def build(check=False):
    plugin, contract = load_contract()
    compiler = shutil.which("tsc")
    if not compiler:
        raise SystemExit("TypeScript compiler is required on the developer machine only.")
    # On Windows npm creates a .cmd shim. No caller-supplied arguments are accepted.
    args = [compiler] if not compiler.lower().endswith(".cmd") else ["cmd.exe", "/d", "/c", compiler]
    version = subprocess.check_output(args + ["--version"], text=True).strip()
    if version != "Version " + contract["compiler"]:
        raise SystemExit("Unsupported TypeScript compiler version: " + version)
    with tempfile.TemporaryDirectory() as temp:
        out = Path(temp)
        subprocess.run(args + ["--strict", "--target", "ES2020", "--module", "ES2020",
                               "--moduleResolution", "node", "--newLine", "lf", "--outDir", str(out),
                               str(ROOT / "src/adapter.ts"), str(ROOT / "src/app.ts")], check=True)
        for name in contract.get("static_assets", ("index.html", "styles.css")):
            if name not in ("index.html", "styles.css", "logo.svg", "theme.js", "i18n.js",
                            "preferences.js", "components.js", "design.js", "loading-state.js", "loading.js", "shell.js", "permission-model.js", "permission.js", "log-model.js", "log-manager.js", "log-sync.js", "gateway-client.js", "list-model.js", "list-manager.js"):
                raise SystemExit("Unexpected static asset")
            # Normalize Git checkout CRLF without changing asset semantics.
            (out / name).write_bytes((ROOT / "assets" / name).read_bytes().replace(b"\r\n", b"\n"))
        # Derive animated variant from the canonical SVG, never duplicate geometry.
        animation = "  <style>\n    @keyframes cm-cell-light { 0%,100% {opacity:.3} 40%,65% {opacity:1} }\n    @media (prefers-reduced-motion:no-preference) {\n      rect {animation:cm-cell-light 2.7s ease-in-out infinite;}\n      rect:nth-of-type(5) {animation-delay:0.00s}\n      rect:nth-of-type(2) {animation-delay:0.15s}\n      rect:nth-of-type(6) {animation-delay:0.30s}\n      rect:nth-of-type(8) {animation-delay:0.45s}\n      rect:nth-of-type(4) {animation-delay:0.60s}\n      rect:nth-of-type(1) {animation-delay:0.75s}\n      rect:nth-of-type(3) {animation-delay:0.90s}\n      rect:nth-of-type(9) {animation-delay:1.05s}\n      rect:nth-of-type(7) {animation-delay:1.20s}\n    }\n  </style>\n"
        canonical = (out / "logo.svg").read_text(encoding="utf-8")
        if canonical.count("  <g transform=") != 1:
            raise SystemExit("Unexpected canonical logo")
        (out / "loading-logo.svg").write_bytes(canonical.replace("  <g transform=", animation + "  <g transform=").encode("utf-8"))
        assets = {}
        for name in contract["assets"]:
            data = (out / name).read_bytes()
            assets[name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        body = {"schema": contract["contract"], "version": plugin["version"],
                "compiler": contract["compiler"], "assets": assets}
        (out / "manifest.json").write_bytes((json.dumps(body, indent=2) + "\n").encode("utf-8"))
        dist = ROOT / "dist"
        names = [*contract["assets"], "manifest.json"]
        if check:
            if not dist.is_dir() or set(p.name for p in dist.iterdir()) != set(names):
                raise SystemExit("Unexpected dist contents")
            for name in names:
                if (dist / name).read_bytes() != (out / name).read_bytes():
                    raise SystemExit("Non-reproducible asset: " + name)
        else:
            dist.mkdir(exist_ok=True)
            for name in names:
                shutil.copyfile(out / name, dist / name)
        print("UI build " + ("verified" if check else "completed") + ": " + plugin["version"])

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    build(parser.parse_args().check)
