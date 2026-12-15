import subprocess,sys,json,os
from common import ROOT,read_req,emit,reply,require,Fault
ROUTES={'A':'plugins.A','B':'plugins.B','C':'plugins.C','G':'plugins.G','MainCore':'maincore','F':'plugins.F','D':'plugins.D','E':'plugins.E','CLIHelp':'plugins.CLIHelp','CLIManifest':'linker.cli_manifest'}
if (ROOT/'plugins'/'UI'/'Plugin.json').is_file():
    ROUTES['UI']='plugins.UI'
def route(r):
    module=ROUTES.get(r.get('target')); require(module,'TARGET_NOT_FOUND','Unknown plugin')
    try:
        env=dict(os.environ,CM_TRANSPORT='oneshot',CM_GF_CONTROL='oneshot') if r['target'] in ('CLIHelp','CLIManifest','A','B','UI') else None
        p=subprocess.run([sys.executable,'-m',module],input=json.dumps(r),text=True,encoding='utf-8',capture_output=True,cwd=ROOT,env=env,timeout=None if module=="plugins.G" and r["operation"] in ("native.create","native.replace","native.patch","native.delete","native.revision","native.range") else 100); result=json.loads(p.stdout)
    except (ValueError,OSError,subprocess.TimeoutExpired): raise Fault('PLUGIN_UNAVAILABLE','Plugin process unavailable')
    require(result.get('request_id')==r.get('request_id'),'PROTOCOL_ERROR','Plugin response mismatch'); return result
if __name__=='__main__':
    try:
        r=read_req(); x=reply(r,lambda:route(r)); emit(x['result'] if x['status']=='success' else x)
    except Exception: emit({'status':'error','code':'PROTOCOL_ERROR','message':'Invalid Linker input'})
