"""Relative scalar/newline summaries for strictly decoded, scalar-aligned chunks."""
from common import Fault,require
ENC={"utf8":"utf-8","utf16le":"utf-16-le","utf16be":"utf-16-be"}
def summarize(data,encoding):
    require(type(data) is bytes and len(data)<=4<<20 and encoding in ENC,"INVALID_REQUEST","Invalid text chunk")
    try:s=data.decode(ENC[encoding],errors="strict")
    except UnicodeError as e:raise Fault("INVALID_ENCODING","Invalid scalar boundary or encoding") from e
    lines=0;tail=0;prev=""
    for ch in s:
        if ch=="\r":lines+=1;tail=0
        elif ch=="\n":
            if prev!="\r":lines+=1
            tail=0
        else:tail+=1
        prev=ch
    return dict(bytes=len(data),scalars=len(s),breaks=lines,tail=tail,
                first_lf=bool(s and s[0]=="\n"),last_cr=bool(s and s[-1]=="\r"))
def merge(a,b):
    if not a["scalars"]:return dict(b)
    if not b["scalars"]:return dict(a)
    return dict(bytes=a["bytes"]+b["bytes"],scalars=a["scalars"]+b["scalars"],
                breaks=a["breaks"]+b["breaks"]-int(a["last_cr"] and b["first_lf"]),
                tail=b["tail"] if b["breaks"] else a["tail"]+b["scalars"],
                first_lf=a["first_lf"],last_cr=b["last_cr"])
