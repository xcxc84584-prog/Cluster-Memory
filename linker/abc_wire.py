"""ABC stage 01 wire primitives; no business logic, no authorization."""
import json, re
from enum import IntEnum
from common import Fault, require

CONTRACT = "abc-command/2"
MAX_FRAME = 2 * 1024 * 1024
U64_MAX = (1 << 64) - 1
JS_SAFE = (1 << 53) - 1

class LocationCode(IntEnum):
    DIRECT_ENVELOPE = 0
    DIRECT_SURVIVORS = 1
    PRECISE_ENVELOPE = 2
    PRECISE_SURVIVORS = 3

def location(value):
    require(type(value) is str and value in ("00", "01", "10", "11"),
            "INVALID_LOCATION_CODE", "Expected exactly two binary digits")
    return LocationCode(int(value, 2))

def text_id(value):
    require(type(value) is str and 0 < len(value) <= 256 and
            all(ord(c) >= 32 and ord(c) != 127 and not 0xD800 <= ord(c) <= 0xDFFF for c in value),
            "INVALID_REQUEST", "Invalid identifier")
    return value

def u64(value, minimum=0):
    if type(value) is str:
        require(re.fullmatch(r"0|[1-9][0-9]{0,19}", value) is not None,
                "INVALID_REQUEST", "Invalid decimal integer")
        value = int(value)
    else:
        require(type(value) is int and value <= JS_SAFE,
                "INVALID_REQUEST", "Large integers require decimal strings")
    require(minimum <= value <= U64_MAX, "OUT_OF_BOUNDS", "Integer outside allowed range")
    return value if value <= JS_SAFE else str(value)

def revision(value):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            "INVALID_REQUEST", "Expected SHA256 revision")
    return value

def exact(obj, required, optional=()):
    require(type(obj) is dict and set(required) <= set(obj) <= set(required) | set(optional),
            "INVALID_REQUEST", "Missing or unknown fields")

def decode(raw):
    require(type(raw) is bytes and len(raw) <= MAX_FRAME, "RESOURCE_LIMIT", "Frame exceeds budget")
    def pairs(items):
        out = {}
        for k,v in items:
            require(k not in out,"INVALID_REQUEST","Duplicate JSON key")
            out[k] = v
        return out
    def invalid(_):
        raise Fault("INVALID_REQUEST","Non-finite number")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid)
    except (ValueError, UnicodeError, RecursionError):
        raise Fault("INVALID_REQUEST", "Invalid JSON") from None
