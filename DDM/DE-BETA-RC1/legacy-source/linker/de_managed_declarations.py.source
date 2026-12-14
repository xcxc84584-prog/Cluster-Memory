"""Managed declaration document semantics, no I/O or authority.
An immutable event history reconstructs declaration heads and idempotent receipts.
"""
from common import require
from linker.abc_wire import exact,text_id,decode
from linker.de_metadata_wire import validate,PAGE_MAX,MAX_RECEIPTS,MAX_DECLARATIONS
from linker.managed_wire import digest
from security_wire import canonical
CONTRACT="de-managed-declarations/1"
LIMIT=1<<20

def empty(plugin,scope):
    require(plugin in ("D","E"),"INVALID_REQUEST","Plugin")
    return dict(contract=CONTRACT,plugin=plugin,scope=text_id(scope),events=[])

def load(raw,plugin,scope):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT,"RESOURCE_LIMIT","Managed declaration bytes")
    doc=decode(raw);exact(doc,("contract","plugin","scope","events"))
    require((doc["contract"],doc["plugin"],doc["scope"])==(CONTRACT,plugin,scope),"INVALID_REQUEST","Managed declaration identity")
    require(type(doc["events"]) is list and len(doc["events"])<=MAX_RECEIPTS,"RESOURCE_LIMIT","Declaration event budget")
    return doc

def encode(doc):
    raw=canonical(doc)
    require(len(raw)<=LIMIT,"RESOURCE_LIMIT","Managed declaration bytes")
    return raw


def append_event(raw,doc):
    """Prove a single insertion produces the exact new canonical document.
    No replacement fallback, no interpretation of arbitrary file positions.
    """
    old=load(raw,doc["plugin"],doc["scope"])
    require(raw==encode(old),"INVALID_REQUEST","Canonical managed declaration required")
    require(len(doc["events"])==len(old["events"])+1 and doc["events"][:-1]==old["events"],
            "INVALID_REQUEST","Append-only declaration history")
    suffix=b"],"+canonical(dict(plugin=old["plugin"],scope=old["scope"]))[1:]
    require(raw.endswith(suffix),"INVALID_REQUEST","Declaration canonical layout")
    pos=len(raw)-len(suffix)
    payload=(b"," if old["events"] else b"")+canonical(doc["events"][-1])
    expected=encode(doc)
    require(raw[:pos]+payload+raw[pos:]==expected,"HASH_MISMATCH","Declaration splice proof")
    return pos,payload,len(expected)
