"""Pure D/E watch candidate selection, no source authority."""
from common import require
from plugins.de_declaration_state import State
from linker.de_instance_wire import elements,refs
def select(p,doc,version):
    st=State(doc);b=p["body"];cur=b.get("cursor");limit=b.get("limit",8)
    require(cur is None or cur["V"]==version,"VERSION_CONFLICT","Watch cursor changed")
    after=cur["after"] if cur else ""
    out=[]
    for iid in sorted(st.instances):
        if iid<=after:continue
        x=st.instances[iid]
        if not all(st.rows.get((r["id"],int(r["revision"])),{}).get("state")=="ACTIVE" for r in refs(p["plugin"],x["body"])):continue
        es=elements(p["plugin"],x["body"])
        out.append(dict(id=iid,generation=x["generation"],sources=sorted({(e["start"]["S"],e["start"]["F"]) for e in es})))
        if len(out)==limit:break
    return out,dict(after=out[-1]["id"],V=version) if len(out)==limit else None
