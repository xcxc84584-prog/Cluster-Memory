"""Verify fixed static resource manifest; never resolve caller paths."""
import hashlib
import json
from common import Fault, require
from ..runtime import ROOT, load_contract, run, CP, VU, TrLog

def AE():
    plugin, contract = load_contract()
    root = ROOT / "dist"
    require(not root.is_symlink(), "ACCESS_DENIED", "Invalid UI resource directory")
    manifest = root / "manifest.json"
    try:
        require(not manifest.is_symlink() and manifest.is_file() and manifest.stat().st_size <= 65536,
                "CATALOG_INVALID", "Invalid UI manifest file")
        data = json.loads(manifest.read_text(encoding="utf-8"))
        require(type(data) is dict and set(data) == {"schema", "version", "compiler", "assets"}
                and data["schema"] == contract["contract"] and data["version"] == plugin["version"]
                and data["compiler"] == contract["compiler"], "VERSION_MISMATCH", "UI manifest version mismatch")
        assets = data["assets"]
        require(type(assets) is dict and set(assets) == set(contract["assets"]),
                "CATALOG_INVALID", "Unexpected UI asset set")
        for name in contract["assets"]:
            require(name in ("adapter.js", "app.js", "index.html", "styles.css", "logo.svg",
                             "theme.js", "i18n.js", "preferences.js", "components.js", "design.js",
                             "loading-state.js", "loading.js", "loading-logo.svg", "shell.js", "permission-model.js", "permission.js", "log-model.js", "log-manager.js", "log-sync.js", "gateway-client.js", "list-model.js", "list-manager.js"),
                    "CATALOG_INVALID", "Unknown UI asset")
            path = root / name
            require(not path.is_symlink() and path.is_file()
                    and path.resolve().parent == root.resolve(), "ACCESS_DENIED", "Invalid UI asset path")
            require(path.stat().st_size <= contract["max_asset_bytes"], "RESOURCE_LIMIT", "UI asset too large")
            with path.open("rb") as stream:
                content = stream.read(contract["max_asset_bytes"] + 1)
            require(len(content) <= contract["max_asset_bytes"], "RESOURCE_LIMIT", "UI asset too large")
            require(assets[name] == {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()},
                    "HASH_MISMATCH", "UI asset digest mismatch")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise Fault("CATALOG_INVALID", "UI resources unavailable or invalid") from exc
    return {"manifest": data, "integrity": "VERIFIED_LOCAL_HASHES", "signature_verified": False,
            "execution_authority": False}

def execute(r):
    return run(r, "UI_T001", "assets.manifest", AE)
