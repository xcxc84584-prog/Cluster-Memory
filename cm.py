"""PowerShell-friendly CLI; all requests use Linker."""
import argparse,json,sys,re
from pathlib import Path
from common import call,Fault,require
import security_client as auth
class GuideParser(argparse.ArgumentParser):
    def __init__(self,*args,**kwargs):
        kwargs.setdefault("allow_abbrev",False)
        super().__init__(*args,**kwargs)
    def error(self,message):
        # Do not echo user-supplied values (they may contain secrets).
        m=re.search(r"argument (group|action|kind|a_action|c_action|abc_action|config_action|maintenance_action|index_action|registry_action|help_action): invalid choice: '([a-z][a-z0-9-]{0,63})'",message)
        if m:
            path=(self.prog.removeprefix("cm").strip()+" "+m.group(2)).strip()
            try: call("CLIHelp","describe",{"command":path})
            except Fault as e:
                if e.code=="COMMAND_REMOVED":raise
            raise Fault("CLI_UNKNOWN_COMMAND","Unknown command; run cm help list or cm help describe COMMAND")
        if "not allowed with argument" in message: code="CLI_ARGUMENT_CONFLICT"
        elif "required" in message: code="CLI_REQUIRED_ARGUMENT"
        elif "unrecognized arguments" in message: code="CLI_UNKNOWN_ARGUMENT"
        elif "invalid choice" in message: code="CLI_INVALID_CHOICE"
        else: code="CLI_INVALID_ARGUMENT"
        # Expose only option names registered on this parser, never supplied values.
        names={flag for a in self._actions for flag in a.option_strings if flag.startswith("--")}
        detail=""
        if code=="CLI_REQUIRED_ARGUMENT":
            missing=sorted(names.intersection(re.findall(r"--[a-z][a-z0-9-]*",message)))
            if missing:detail=" Missing: "+", ".join(missing)+"."
        raise Fault(code,"Invalid command arguments."+detail+" Run cm help describe COMMAND or COMMAND --help")

def build_parser():
    ap=GuideParser(prog='cm',allow_abbrev=False); sp=ap.add_subparsers(dest='group',required=True)
    agent=sp.add_parser('agent').add_subparsers(dest='action',required=True)
    agent.add_parser('run').add_argument('--stdin',action='store_true',required=True)
    i=sp.add_parser('init'); i.add_argument('--root',action='append',default=[]); i.add_argument('--host',action='append',default=[]); i.add_argument('--diagnostic-read',action='store_true'); i.add_argument('--activity-certificates',action='store_true',help='Owner initialization: activity-based certificates with bounded idle and absolute lifetime'); i.add_argument('--maintenance',action='store_true',help='Owner initialization: allow bounded internal expired-data maintenance')
    i.add_argument('--owner-policy-public-key',help='Owner initialization: external Ed25519 public key only; no private key')
    i.add_argument('--index-management',action='store_true',help='Owner initialization: private D/E index CRUD')
    i.add_argument('--locator',action='store_true',help='Owner initialization: scoped C locator')
    i.add_argument('--external-lists',action='store_true',help='Owner initialization: scoped external List inspection')
    au=sp.add_parser('auth'); aa=au.add_subparsers(dest='action',required=True); aa.add_parser('enroll'); o=aa.add_parser('open'); o.add_argument('--rwxd',default='1110'); aa.add_parser('status'); rv=aa.add_parser('revoke'); rv.add_argument('--environment',action='store_true')
    rt=sp.add_parser('runtime'); rs=rt.add_subparsers(dest='action',required=True)
    for action in ('serve','status','stop'): rs.add_parser(action)
    ab=sp.add_parser('abc'); aba=ab.add_subparsers(dest='abc_action',required=True); e=aba.add_parser('execute'); src=e.add_mutually_exclusive_group(required=True); src.add_argument('--file'); src.add_argument('--stdin',action='store_true')
    aprep=sp.add_parser('a',help='Prepare and normalize ABC CRUD requests; never executes')
    aps=aprep.add_subparsers(dest='a_action',required=True)
    an=aps.add_parser('normalize');src=an.add_mutually_exclusive_group(required=True);src.add_argument('--file');src.add_argument('--stdin',action='store_true')
    ac=aps.add_parser('prepare')
    ac.add_argument('--operation',choices=['CREATE','INSERT','READ','UPDATE','DELETE'],required=True)
    ac.add_argument('--operation-id',required=True);ac.add_argument('--target',required=True,help='JSON target object')
    ac.add_argument('--location-code',choices=['00','01','10','11']);ac.add_argument('--coordinate-version');ac.add_argument('--binding-token')
    ac.add_argument('--expected-current-revision');ac.add_argument('--expected-iteration')
    ac.add_argument('--data-file',help='Explicit local input file, maximum 1 MiB; never mounted or written')
    ac.add_argument('--data-id');ac.add_argument('--encoding',choices=['utf8','utf16le','utf16be','binary'])
    for command in ("start","stop","restart","ui","doctor","version"):
        lifecycle=sp.add_parser(command,help="Trusted-local web supervisor: "+command)
        if command in ("ui","restart"):lifecycle.add_argument("--port",type=int,default=8000)
    sp.add_parser('status'); logs=sp.add_parser('log',help='Query TrLog or build UTC performance series')
    logs.add_argument('--limit',type=int); logs.add_argument('--before',type=int,help='Cursor from next_before')
    logs.add_argument('--event'); logs.add_argument('--plugin'); logs.add_argument('--trace-id')
    logs.add_argument('--stats',action='store_true'); logs.add_argument('--bucket-seconds',type=int)
    cfg=sp.add_parser('config',help='Non-security settings only'); ca=cfg.add_subparsers(dest='config_action',required=True)
    ca.add_parser('list'); cs=ca.add_parser('set'); cs.add_argument('key',choices=['page_size','stats_scan','maintenance_interval_seconds','maintenance_batch']); cs.add_argument('value',type=int)
    mt=sp.add_parser('maintenance',help='Owner-authorized maintenance; foreground scheduler')
    ma=mt.add_subparsers(dest='maintenance_action',required=True)
    ma.add_parser('status'); ma.add_parser('tick'); ma.add_parser('serve'); ma.add_parser('index-tick')
    fp=sp.add_parser('f'); fpa=fp.add_subparsers(dest='action',required=True)
    for action in ('calculate','reverse','batch'):
        fop=fpa.add_parser(action); fop.add_argument('--id',required=True); fop.add_argument('--resource',default=''); fop.add_argument('--format',required=True); fop.add_argument('--template',choices=['utf8','utf16le','utf16be','fixed']); fop.add_argument('--coordinate-version'); fop.add_argument('--binding-token'); fop.add_argument('--row-bytes',type=int); fop.add_argument('--word-bytes',type=int)
        if action=='calculate': fop.add_argument('--address',type=int,required=True)
        elif action=='reverse': fop.add_argument('--coordinate',required=True,help='JSON object with S,F,L,W,V')
        else: fop.add_argument('--direction',choices=['calculate','reverse'],required=True); fop.add_argument('--file',required=True); fop.add_argument('--workers',type=int,choices=[1,2],default=1)
    rg=fpa.add_parser('range-verify'); rg.add_argument('--id',required=True); rg.add_argument('--resource',default=''); rg.add_argument('--format',required=True); rg.add_argument('--offset',type=int,required=True); rg.add_argument('--length',type=int,required=True)
    idx=fpa.add_parser('index'); ix=idx.add_subparsers(dest='index_action',required=True)
    for action in ('build','status','locate'):
        ip=ix.add_parser(action); ip.add_argument('--id',required=True); ip.add_argument('--resource',default=''); ip.add_argument('--format',required=True); ip.add_argument('--coordinate-version'); ip.add_argument('--binding-token')
        if action=='build': ip.add_argument('--offset',type=int,required=True); ip.add_argument('--length',type=int,required=True)
        if action=='locate': ip.add_argument('--direction',choices=['calculate','reverse'],required=True); target=ip.add_mutually_exclusive_group(required=True); target.add_argument('--address',type=int); target.add_argument('--coordinate')
    fr=fpa.add_parser('function'); fra=fr.add_subparsers(dest='registry_action',required=True)
    for action in ('list','inspect','validate','declare','bind','unbind','remove'):
        ro=fra.add_parser(action)
        if action in ('declare','validate'):
            rs=ro.add_mutually_exclusive_group(required=True); rs.add_argument('--file'); rs.add_argument('--stdin',action='store_true')
        if action in ('inspect','remove'): ro.add_argument('--id',required=True)
        if action=='bind': ro.add_argument('--function',required=True)
        if action in ('bind','unbind'): ro.add_argument('--format',required=True); ro.add_argument('--coordinate-version',required=True)
    br=fpa.add_parser('binding'); br.add_subparsers(dest='registry_action',required=True).add_parser('list')
    g=sp.add_parser('g'); gs=g.add_subparsers(dest='kind',required=True)
    f=gs.add_parser('format'); fs=f.add_subparsers(dest='action',required=True); fs.add_parser('list'); d=fs.add_parser('declare'); q=d.add_mutually_exclusive_group(required=True); q.add_argument('--file'); q.add_argument('--stdin',action='store_true'); d=fs.add_parser('inspect'); d.add_argument('--format',required=True)
    s=gs.add_parser('space'); ss=s.add_subparsers(dest='action',required=True); ss.add_parser('list')
    for action in ('mount','probe'):
        d=ss.add_parser(action); d.add_argument('--id',required=True); d.add_argument('--source',required=True); d.add_argument('--format',default='auto'); d.add_argument('--mode',default='read-only'); d.add_argument('--endpoint'); d.add_argument('--auth-ref'); d.add_argument('--region')
    for action in ('inspect','unmount','test'):
        d=ss.add_parser(action); d.add_argument('--id',required=True)
    s=gs.add_parser('native'); ns=s.add_subparsers(dest='action',required=True)
    for action in ('list','read'):
        d=ns.add_parser(action); d.add_argument('--id',required=True)
        if action=='read': d.add_argument('--resource',default=''); d.add_argument('--offset',type=int,default=0); d.add_argument('--length',type=int,default=4096); d.add_argument('--delivery',choices=['DD','UD','GT'],default='DD'); d.add_argument('--delivery-id'); d.add_argument('--delay',type=int,default=0)
    for action in ('revision','create','replace','delete','patch','range'):
        d=ns.add_parser(action);d.add_argument('--id',required=True);d.add_argument('--resource',default='')
        if action in ('replace','delete','patch','range'):d.add_argument('--expected-sha256',required=True)
        if action in ('patch','range'):
            d.add_argument('--expected-revision',required=True);d.add_argument('--offset',type=int,required=True);d.add_argument('--length',type=int,required=True)
        if action in ('create','replace','patch'):
            d.add_argument('--stdin',action='store_true',required=True,help='Stream binary input')
            d.add_argument('--resume-size',type=int,help='Total input bytes for resumable staging')
            d.add_argument('--resume-sha256',help='SHA-256 of complete input, distinct from target digest')
            d.add_argument('--resume-offset',type=int,help='Start of this input chunk in bytes')
    st=ns.add_parser('stream'); st.add_argument('--id',required=True); st.add_argument('--resource',default=''); st.add_argument('--offset',type=int,default=0); st.add_argument('--length',type=int); st.add_argument('--out',required=True); st.add_argument('--data-plane',choices=['pipe','handle'],default='pipe'); st.add_argument('--engine',choices=['python','cpp20','cpp20-pipeline'],default='python')
    df=gs.add_parser('dfcs'); ds=df.add_subparsers(dest='action',required=True); ds.add_parser('stats'); po=ds.add_parser('poll'); po.add_argument('--mode',choices=['UD','GT'],default='UD'); po.add_argument('--limit',type=int,default=1); ack=ds.add_parser('ack'); ack.add_argument('--delivery-id',required=True)
    cp=sp.add_parser('c',help='Locate a point in an authorized mounted resource')
    cs=cp.add_subparsers(dest='c_action',required=True)
    for action in ('calculate','reverse'):
        co=cs.add_parser(action);co.add_argument('--id',required=True);co.add_argument('--resource',default='')
        co.add_argument('--format',required=True);co.add_argument('--coordinate-version',required=True)
        co.add_argument('--binding-token',required=action=='reverse');co.add_argument('--expected-revision')
        if action=='calculate':co.add_argument('--address',type=int,required=True)
        else:co.add_argument('--coordinate',required=True,help='JSON point with S,F,L,W,V')
    patch=cs.add_parser('patch',help='Resolve two pinned C coordinates then request independent G writeback')
    patch.add_argument('--id',required=True);patch.add_argument('--resource',default='');patch.add_argument('--format',required=True)
    patch.add_argument('--coordinate-version',required=True);patch.add_argument('--binding-token',required=True)
    patch.add_argument('--start-coordinate',required=True);patch.add_argument('--end-coordinate',required=True)
    patch.add_argument('--expected-sha256',required=True);patch.add_argument('--stdin',action='store_true',required=True)
    cal=cs.add_parser('calibrate');cal.add_argument('--storage',required=True);cal.add_argument('--resource',required=True)
    cal.add_argument('--expected-revision');cal.add_argument('--start',type=int);cal.add_argument('--end',type=int)
    for component in ('d','e'):
        dep=sp.add_parser(component,help='Authorized external List inspection')
        ds=dep.add_subparsers(dest='de_kind',required=True)
        ls=ds.add_parser('list').add_subparsers(dest='de_action',required=True)
        ins=ls.add_parser('inspect');ins.add_argument('--id',required=True);ins.add_argument('--resource',default='');ins.add_argument('--format',required=True)
        ins.add_argument('--expected-sha256');ins.add_argument('--expected-binding')
        for action in ('query','retrieve','reindex'):
            sub=ls.add_parser(action);sub.add_argument('--id',required=True);sub.add_argument('--resource',default='');sub.add_argument('--format',required=True)
            sub.add_argument('--expected-sha256',required=action!='query');sub.add_argument('--expected-binding',required=action!='query')
            if action=='query':
                sub.add_argument('--key',required=True,help='JSON Tag declaration or Grammar element')
                sub.add_argument('--mode',choices=['EXACT','CONTAINS','WITHIN','OVERLAP'],default='EXACT')
                sub.add_argument('--after',default='');sub.add_argument('--limit',type=int,default=16)
            else:
                for flag in ('instance-id','data-id','target-id','target-format','target-binding','target-revision','target-sha256','coordinate-version'):
                    sub.add_argument('--'+flag,required=True)
                sub.add_argument('--target-resource',default='')
                if action=='reindex':
                    sub.add_argument('--start-offset',type=int,required=True);sub.add_argument('--end-offset',type=int,required=True)
                    sub.add_argument('--expected-range-sha256',required=True)
        ix=ds.add_parser('index').add_subparsers(dest='de_action',required=True)
        for action in ('declare','revise','retire','declarations','put','update','delete','get','query','retrieve'):
            sub=ix.add_parser(action);src=sub.add_mutually_exclusive_group(required=True);src.add_argument('--file');src.add_argument('--stdin',action='store_true')
    h=sp.add_parser('help',help='Agent command discovery and version history')
    hs=h.add_subparsers(dest='help_action')
    l=hs.add_parser('list'); l.add_argument('--prefix',default=''); l.add_argument('--after',default=''); l.add_argument('--limit',type=int,default=50)
    for action in ('describe','history','examples'):
        d=hs.add_parser(action); d.add_argument('command',nargs='+')
        if action=='history':d.add_argument('--after',type=int,default=0);d.add_argument('--limit',type=int,default=50)
    ch=hs.add_parser('changes'); ch.add_argument('--since',type=int,default=0);ch.add_argument('--limit',type=int,default=50)
    er=hs.add_parser('explain');er.add_argument('code')
    co=hs.add_parser('component');co.add_argument('component',choices=['A','B','C','D','E','F','G','MainCore','CLIHelp','Runtime']+(['UI'] if (Path(__file__).resolve().parent/'plugins'/'UI'/'Plugin.json').is_file() else []))
    hs.add_parser('capabilities');hs.add_parser('doctor')
    di=hs.add_parser('diff');di.add_argument('command',nargs='+');di.add_argument('--from',dest='from_revision',required=True,type=int);di.add_argument('--to',dest='to_revision',type=int)
    ck=hs.add_parser('check');ck.add_argument('command',nargs='+');ck.add_argument('--fingerprint',required=True)
    re_cmd=hs.add_parser('resolve');re_cmd.add_argument('command',nargs='+')
    hs.add_parser('snapshot')
    es=hs.add_parser('errors');es.add_argument('--prefix',default='');es.add_argument('--after',default='');es.add_argument('--limit',type=int,default=50)
    return ap

def main():
    ap=build_parser()
    argv=sys.argv[1:]; mode='json'
    if '--output' in argv:
        n=argv.index('--output'); mode=argv[n+1] if n+1<len(argv) else ''; del argv[n:n+2]
    if '--json' in argv: argv.remove('--json'); mode='json'
    try:
        if mode not in ('json','compact','raw'): raise Fault("CLI_INVALID_CHOICE","output must be json, compact or raw")
        a=vars(ap.parse_args(argv)); group=a.pop('group')
        if mode=='raw' and not (group=='g' and a.get('kind')=='native' and a.get('action')=='read' and a.get('delivery')=='DD'): raise Fault('INVALID_REQUEST','Raw output requires native read')
        if group in ("start","stop","restart","ui","doctor","version"):
            from web_supervisor import control
            result=control(group,a.get("port",8000))
        elif group=='init':
            result=call('MainCore','init',{'roots':a['root'],'hosts':a['host'],'diagnostic':a['diagnostic_read'],'activity_certificates':a['activity_certificates'],'maintenance_enabled':a['maintenance'],'external_lists_enabled':a['external_lists'],'owner_policy_public_key':a['owner_policy_public_key'],'locator_enabled':a['locator'],'index_management_enabled':a['index_management']}); auth.enroll(); result['session']=auth.open_session()
        elif group=='auth':
            action=a['action']; result=auth.enroll() if action=='enroll' else auth.open_session(a['rwxd']) if action=='open' else auth.status() if action=='status' else auth.revoke(a['environment'])
        elif group=='runtime':
            if a['action']=='serve':
                from linker.broker import serve
                result=serve()
            else:
                from linker.pipe_client import exchange
                from common import request,require
                req=request('Runtime',a['action'],{}); rep=exchange(req)
                require(rep.get('request_id')==req['request_id'] and rep.get('trace_id')==req['trace_id'],'PROTOCOL_ERROR','Runtime response mismatch')
                if rep.get('status')!='success': raise Fault(rep.get('code','INTERNAL_ERROR'),rep.get('message','Runtime operation failed'))
                result=rep['result']
        elif group=='f':
            import os
            if os.environ.get('CM_TRANSPORT','oneshot')!='oneshot': raise Fault('UNSUPPORTED_TRANSPORT','F stage two requires oneshot')
            op=a.pop('action')
            if op=='range-verify': op='range.verify'
            if op=='index': op='index.'+a.pop('index_action')
            if op in ('function','binding'):
                action=a.pop('registry_action'); op=op+'.'+action; p={}
                if action in ('declare','validate'):
                    p['spec']=json.loads(Path(a['file']).read_text(encoding='utf-8-sig') if a.get('file') else sys.stdin.read(1048577).lstrip('\ufeff'))
                elif action in ('inspect','remove'): p={'function_id':a['id']}
                elif action in ('bind','unbind'):
                    p={'format_ref':a['format'],'coordinate_version':a['coordinate_version']}
                    if action=='bind': p['function_id']=a['function']
            else:
                a['storage_id']=a.pop('id'); a['format_ref']=a.pop('format'); p={k:v for k,v in a.items() if v is not None}
                if op=='reverse' or (op=='index.locate' and 'coordinate' in p): p['coordinate']=json.loads(p['coordinate'])
                if op=='batch':
                    with Path(p.pop('file')).open('rb') as fh: raw=fh.read(1500001)
                    if len(raw)>1500000: raise Fault('RESOURCE_LIMIT','Batch JSON exceeds 1500000 bytes')
                    p['items']=json.loads(raw.decode('utf-8-sig'))
                    if len(json.dumps(p,ensure_ascii=True))>1900000: raise Fault('RESOURCE_LIMIT','Batch request exceeds Linker frame budget')
            result=call('F',op,p,session=auth.session())
        elif group=='a':
            from linker.abc_wire import decode,MAX_FRAME
            action=a.pop('a_action')
            if action=='normalize':
                if a.get('file'):
                    with Path(a['file']).open('rb') as fh:raw=fh.read(MAX_FRAME+1)
                else:raw=sys.stdin.buffer.read(MAX_FRAME+1)
                result=call('A','command.normalize',decode(raw))
            else:
                import base64
                p={k:v for k,v in a.items() if v is not None}
                p['target']=decode(p['target'].encode('utf8'))
                source=p.pop('data_file',None)
                if source is not None:
                    with Path(source).open('rb') as fh:raw=fh.read((1<<20)+1)
                    if len(raw)>1<<20:raise Fault('RESOURCE_LIMIT','Inline payload exceeds 1 MiB budget')
                    p['data']=base64.b64encode(raw).decode('ascii')
                    p.setdefault('data_id','payload');p.setdefault('encoding','utf8')
                result=call('A','command.prepare',p)
        elif group=='agent':
            from linker.agent_flow import execute
            from linker.abc_wire import decode,MAX_FRAME
            result=execute(decode(sys.stdin.buffer.read(MAX_FRAME+1)),auth.session())
        elif group=='abc':
            from linker.abc_wire import decode,MAX_FRAME
            if a.get('file'):
                with Path(a['file']).open('rb') as fh: raw=fh.read(MAX_FRAME+1)
            else:raw=sys.stdin.buffer.read(MAX_FRAME+1)
            result=call('MainCore','abc.execute',decode(raw),session=auth.session())
        elif group=='status': result=call('MainCore','status',{})
        elif group=='log':
            op='log.stats' if a.pop('stats') else 'log.list'
            result=call('MainCore',op,{k:v for k,v in a.items() if v is not None})
        elif group=='c':
            import os
            from linker.abc_wire import decode
            if os.environ.get('CM_TRANSPORT','oneshot')!='oneshot':raise Fault('UNSUPPORTED_TRANSPORT','C locator requires oneshot')
            action=a.pop('c_action')
            if action=='patch':
                from linker.coordinate_patch_client import execute
                p={k:v for k,v in a.items() if k not in ('id','format','stdin')}
                p.update(storage_id=a['id'],format_ref=a['format'])
                for k in ('start_coordinate','end_coordinate'):p[k]=decode(p[k].encode('utf8'))
                from linker.write_stream import stage
                with stage(sys.stdin.buffer) as raw:result=execute(p,raw,auth.session())
            elif action=='calibrate':
                p={k:v for k,v in a.items() if k not in ('storage','resource') and v is not None}
                p.update(S=a['storage'],F=a['resource'])
                result=call('C','managed.calibrate',p,session=auth.session())
            else:
                p={k:v for k,v in a.items() if k not in ('id','format') and v is not None}
                p.update(storage_id=a['id'],format_ref=a['format'])
                if action=='reverse':p['coordinate']=decode(p['coordinate'].encode('utf8'))
                result=call('C','locate.'+action,p,session=auth.session())
        elif group in ('d','e'):
            import os
            if os.environ.get('CM_TRANSPORT','oneshot')!='oneshot':raise Fault('UNSUPPORTED_TRANSPORT','External List inspection requires oneshot')
            if a['de_kind']=='index':
                from linker.abc_wire import decode,MAX_FRAME
                if a.get('file'):
                    with Path(a['file']).open('rb') as fh:raw=fh.read(MAX_FRAME+1)
                else:raw=sys.stdin.buffer.read(MAX_FRAME+1)
                result=call(group.upper(),'index.'+a['de_action'],decode(raw),session=auth.session())
            else:
                p={k:v for k,v in a.items() if k not in ('de_kind','de_action','id','format') and v is not None}
                p.update(storage_id=a['id'],format_ref=a['format'])
                if a['de_action']=='inspect':result=call(group.upper(),'list.inspect',p,session=auth.session())
                else:
                    from linker.external_list_client import execute
                    from linker.abc_wire import decode
                    if a['de_action']=='query':p['key']=decode(p['key'].encode('utf8'))
                    result=execute(group.upper(),a['de_action'],p,auth.session())
        elif group=='help':
            action=a.pop('help_action') or 'list'
            if 'command' in a:a['command']=' '.join(a['command'])
            result=call('CLIHelp',action,{k:v for k,v in a.items() if v is not None})
        elif group=='maintenance':
            from linker.maintenance_client import execute
            result=execute(a['maintenance_action'],auth.session())
        elif group=='config':
            action=a.pop('config_action')
            result=call('MainCore','log.config.get',{}) if action=='list' else call('MainCore','log.config.set',a,session=auth.session())
        else:
            op=a.pop('kind')+'.'+a.pop('action'); p={k:v for k,v in a.items() if v is not None}
            if 'id' in p: p['storage_id']=p.pop('id')
            if op=='format.declare': p={'format':json.loads(Path(p['file']).read_text(encoding='utf-8-sig') if 'file' in p else sys.stdin.read(1048577).lstrip('\ufeff'))}
            if op in ('native.create','native.replace','native.patch'):
                from linker.write_stream import submit
                p.pop('stdin')
                result=submit(sys.stdin.buffer,op,p,auth.session(),call)
            elif op=='native.stream':
                from stream_client import download
                destination=p.pop('out'); result=download(p,auth.session(),destination)
            else: result=call('G',op,p,session=auth.session())
        if mode=='raw':
            import base64; sys.stdout.buffer.write(base64.b64decode(result['data'],validate=True))
        else: print(json.dumps({'status':'success','result':result},ensure_ascii=True,indent=2 if mode=='json' else None,separators=None if mode=='json' else (',',':')))
        return 0
    except (Fault,ValueError,OSError) as e:
        from linker.error_contract import envelope
        code=getattr(e,'code','INVALID_REQUEST')
        print(json.dumps({'status':'error','code':code,'message':str(e) if isinstance(e,Fault) else 'Invalid input',
            'error':getattr(e,'detail',None) or envelope(code,{'target':'CLI','operation':'parse-or-dispatch'})},ensure_ascii=True),file=sys.stderr if mode=='raw' else sys.stdout); return 1
if __name__=='__main__': sys.exit(main())
