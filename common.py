"""Shared wire contract; no plugin business logic."""
import json,os,sys,subprocess,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parent
class Fault(Exception):
    def __init__(self,code,message,detail=None): super().__init__(message); self.code=code; self.detail=detail
def require(ok,code,msg):
    if not ok: raise Fault(code,msg)
def state_dir(): return Path(os.environ.get('CM_HOME',str(Path.home()/'.cluster-memory'))).resolve()
def request(target,op,payload,trace=None):
    return dict(protocol='linker/1',request_id=uuid.uuid4().hex,trace_id=trace or uuid.uuid4().hex,target=target,operation=op,payload=payload)
def call(target,op,payload,trace=None,session=None):
    req=request(target,op,payload,trace)
    if session is not None:
        from security_wire import mac
        sid=session['session_id']; req['auth']={'session_id':sid,'tag':mac(session['secret'],{'session_id':sid,'request':req})}
    try:
        transport=os.environ.get('CM_TRANSPORT','oneshot')
        # Optional GF control-plane reuse; leave F and binary G workers one-shot.
        # A missing broker is a hard error, never an automatic fallback/replay.
        # Discovery is an explicit independent metadata transport, not a retry or fallback.
        if target in ('CLIHelp','CLIManifest','A','B','UI'): transport='oneshot'
        if target=='MainCore' and transport=='oneshot':
            control=os.environ.get('CM_GF_CONTROL','oneshot')
            require(control in ('oneshot','pipe'),'INVALID_CONFIG','CM_GF_CONTROL must be oneshot or pipe')
            transport=control
        if transport=='pipe':
            from linker.pipe_client import exchange
            rep=exchange(req)
        elif transport=='oneshot':
            p=subprocess.run([sys.executable,'-m','linker'],input=json.dumps(req),text=True,encoding='utf-8',capture_output=True,cwd=ROOT,timeout=None if target=="G" and op in ("native.create","native.replace","native.patch","native.delete","native.revision","native.range") else 120)
            rep=json.loads(p.stdout)
        else: raise Fault('INVALID_TRANSPORT','Use oneshot or pipe')
    except (ValueError,OSError,subprocess.TimeoutExpired): raise Fault('LINKER_UNAVAILABLE','Local Linker request failed')
    require(rep.get('request_id')==req['request_id'] and rep.get('trace_id')==req['trace_id'],'PROTOCOL_ERROR','Request/trace mismatch')
    if rep.get('status')!='success':
        from linker.error_contract import from_response
        code=rep.get('code','INTERNAL_ERROR')
        raise Fault(code,rep.get('message','Request failed'),from_response(code,rep.get('error'),req))
    return rep['result']
def reply(req,fn):
    b={'protocol':'linker/1','request_id':req.get('request_id'),'trace_id':req.get('trace_id')}
    try: return dict(b,status='success',code='OK',result=fn())
    except Fault as e:
        from linker.error_contract import from_response
        return dict(b,status='error',code=e.code,message=str(e),error=from_response(e.code,e.detail,req))
    except Exception:
        from linker.error_contract import envelope
        return dict(b,status='error',code='INTERNAL_ERROR',message='Operation failed; sensitive diagnostic suppressed',error=envelope('INTERNAL_ERROR',req))
def validate_req(r):
    require(isinstance(r,dict) and r.get('protocol')=='linker/1' and all(isinstance(r.get(k),str) for k in ('request_id','trace_id','target','operation')) and isinstance(r.get('payload'),dict),'PROTOCOL_ERROR','Invalid request'); return r
def read_req(): return validate_req(json.loads(sys.stdin.read(2097153)))
def emit(rep): print(json.dumps(rep,ensure_ascii=True,separators=(',',':')))
