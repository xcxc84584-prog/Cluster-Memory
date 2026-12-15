"""Offline verification only. No installer, private key, extraction or publication."""
from pathlib import Path
import hashlib
import json
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .package import verify, _unique_object

GATES={f"W{i:02}" for i in range(1,14)}|{"independent-review","real-tb","existing-release-gates","clean-win11"}

def verify_candidate(archive,statement,signature,trusted_public_key,installed_version):
    """Validate an externally signed gate statement using a separately provisioned trust root."""
    Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(signature,statement)
    doc=json.loads(statement,object_pairs_hook=_unique_object)
    if type(doc) is not dict or set(doc)!={"version","channel","arch","commit","sha256","gates"}:
        raise ValueError("Invalid attestation fields")
    if doc["channel"]!="trusted-local-preview" or doc["arch"]!="win-x64":
        raise ValueError("Wrong channel or architecture")
    if type(doc["version"]) is not str or not re.fullmatch(r"(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})",doc["version"]):
        raise ValueError("Invalid release version")
    if tuple(map(int,doc["version"].split(".")))<=installed_version:
        raise ValueError("Downgrade or replay")
    if type(doc["gates"]) is not dict or set(doc["gates"])!=GATES or any(v!="PASS" for v in doc["gates"].values()):
        raise ValueError("Incomplete evidence")
    if type(doc["commit"]) is not str or not re.fullmatch("[a-f0-9]{40}",doc["commit"]) or type(doc["sha256"]) is not str or not re.fullmatch("[a-f0-9]{64}",doc["sha256"]):
        raise ValueError("Invalid commit")
    with Path(archive).open("rb") as stream:
        if hashlib.file_digest(stream,"sha256").hexdigest()!=doc["sha256"]:
            raise ValueError("Digest mismatch")
        stream.seek(0)
        manifest=verify(stream)
        if manifest["commit"]!=doc["commit"]:
            raise ValueError("Commit mismatch")
    return doc
