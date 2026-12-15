"""Read-authorized revision for bounded whole-file writeback."""
from common import require
from ..runtime import run,vu,trlog,load_space
from ..adapters import resource
from ..external_mutation import sample,owned
def CP(p):
    require(type(p) is dict and set(p)=={"storage_id","resource"},"INVALID_REQUEST","Exact revision selector required")
    return p
def AE(c,p):
    s=load_space(c,p["storage_id"])
    require(s["adapter"]=="local","ACCESS_DENIED","Local revision only")
    path=resource(c,s,p["resource"])
    key,digest,data,_=sample(path)
    vu(c,p,8,True)
    return dict(sha256=digest,size=len(data),agent_created=owned(c,path,(key,digest,data,_)))
def execute(c,p):return run(c,"G2_T016",p,AE,CP,vu,trlog,8,True)
