"""F fixture task; no live Linker registration."""
from common import require
from linker.abc_wire import exact
from .managed_layout import prepare
def CP(p):exact(p,("manifest",))
def VU(p):CP(p);return "STRUCTURE_ONLY"
def AE(p):return prepare(p["manifest"])
def TrLog():return {"task":"F_MANAGED_T001","audit":"NOT_CONNECTED"}
def execute(p):
    VU(p)
    return dict(manifest=AE(p),published=False,diagnostic=TrLog())
