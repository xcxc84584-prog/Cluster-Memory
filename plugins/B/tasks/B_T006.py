"""B APM v1: pure management transition and execution evaluation.
Origin provenance and actor identity are trusted authority inputs, not client claims.
"""
import re
from common import require
from linker.abc_wire import exact,text_id
from linker.managed_wire import number
from .B_T003 import parse,mask,execute as normal
DEFAULT_AGENT_MAX = 0b1101

def agent_mask(v):
    require(type(v) is str and re.fullmatch(r"[01]{4}_agent",v) is not None,"INVALID_PERMISSION","Expected one agent clause")
    return mask(v[:4])
def configurable_agent_mask(v):
    a=agent_mask(v)
    require(a & ~DEFAULT_AGENT_MAX == 0,"ACCESS_DENIED","Agent cannot configure execute permission")
    return a

def validate(rows,length):
    require(type(rows) is list and len(rows)<=4096,"RESOURCE_LIMIT","APM interval budget")
    pos=0
    for r in rows:
        exact(r,("start","end","permission","taken"))
        require(type(r["start"]) is int and type(r["end"]) is int and r["start"]==pos and pos<r["end"]<=length and type(r["taken"]) is bool,"INVALID_REQUEST","APM partition")
        if r["taken"]:parse(r["permission"])
        else:agent_mask(r["permission"])
        pos=r["end"]
    require(pos==length,"INVALID_REQUEST","APM partition coverage")
def initial(length,permission="1101_agent"):
    length=number(length);configurable_agent_mask(permission);require(length>0,"INVALID_REQUEST","Empty origin")
    return [dict(start=0,end=length,permission=permission,taken=False)]
def transition(rows,length,start,end,permission,actor,creator,authority=False):
    validate(rows,length);start,end=number(start),number(end)
    require(start<end<=length,"OUT_OF_BOUNDS","APM interval")
    if authority:parse(permission)
    else:
        configurable_agent_mask(permission)
        require(actor==creator and creator is not None,"ACCESS_DENIED","Not origin creator")
    out=[]
    for r in rows:
        a,b=r["start"],r["end"];lo,hi=max(a,start),min(b,end)
        if lo>=hi:out.append(dict(r));continue
        require(authority or not r["taken"],"ACCESS_DENIED","User already took over")
        if a<lo:out.append(dict(r,end=lo))
        out.append(dict(start=lo,end=hi,permission=permission,taken=authority))
        if hi<b:out.append(dict(r,start=hi))
    merged=[]
    for r in out:
        if merged and all(merged[-1][k]==r[k] for k in ("permission","taken")) and merged[-1]["end"]==r["start"]:merged[-1]["end"]=r["end"]
        else:merged.append(r)
    validate(merged,length);return merged
def evaluate(rows,length,start,end,required,ceiling,actor,creator):
    validate(rows,length);start,end=number(start),number(end);need=mask(required);cap=mask(ceiling)
    require(start<end<=length,"OUT_OF_BOUNDS","APM scope")
    result=[]
    for r in rows:
        if max(start,r["start"])>=min(end,r["end"]):continue
        if r["taken"]:
            x=normal(dict(general=r["permission"],absolute_rules=[],location_code="11",required_mask=required,ceiling_mask=ceiling))
            result.append(x["decision"])
        else:result.append("ELIGIBLE" if actor==creator and need&agent_mask(r["permission"])&DEFAULT_AGENT_MAX&cap==need else "DENIED")
    return "DENIED" if "DENIED" in result else "PENDING" if "PENDING" in result else "ELIGIBLE"
def execute(p):
    exact(p,("rows","length","start","end","required","ceiling","actor","creator"))
    return dict(decision=evaluate(**p),diagnostic=dict(task="B_T006",audit="FIXTURE_ONLY"),permit_issued=False)
