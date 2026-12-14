"""UI-only contract: no usable management or approval route."""
from common import Fault, require
from linker.abc_wire import exact
OPERATIONS=("B.UI.Whitelist.Create","B.UI.Whitelist.Update","B.UI.Whitelist.Revoke","B.UI.Whitelist.List","B.UI.Approval.Decide","B.UI.Policy.Inspect")
def CP(p):
    exact(p,("operation",))
    require(p["operation"] in OPERATIONS,"UNSUPPORTED_OPERATION","Unknown UI contract")
def VU(p):
    CP(p)
    raise Fault("UI_NOT_IMPLEMENTED","Protected UI is not implemented")
def AE(p):
    raise Fault("UI_NOT_IMPLEMENTED","Protected UI is not implemented")
def TrLog():
    return dict(task="B_T004",audit="NOT_CONNECTED",executed=False)
def execute(p):
    VU(p)
    return AE(p)
