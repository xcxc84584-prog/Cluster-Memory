"""PowerShell-friendly CLI; all requests use Linker."""
import argparse,json,sys
from pathlib import Path
from common import call,Fault
import security_client as auth
def main():
    ap=argparse.ArgumentParser(prog='cm'); sp=ap.add_subparsers(dest='group',required=True)
    i=sp.add_parser('init'); i.add_argument('--root',action='append',default=[]); i.add_argument('--host',action='append',default=[]); i.add_argument('--diagnostic-read',action='store_true')
    au=sp.add_parser('auth'); aa=au.add_subparsers(dest='action',required=True); aa.add_parser('enroll'); o=aa.add_parser('open'); o.add_argument('--rwxd',default='1110'); aa.add_parser('status'); rv=aa.add_parser('revoke'); rv.add_argument('--environment',action='store_true')
    rt=sp.add_parser('runtime'); rs=rt.add_subparsers(dest='action',required=True)
    for action in ('serve','status','stop'): rs.add_parser(action)
    ab=sp.add_parser('abc'); aba=ab.add_subparsers(dest='abc_action',required=True); e=aba.add_parser('execute'); src=e.add_mutually_exclusive_group(required=True); src.add_argument('--file'); src.add_argument('--stdin',action='store_true')
    for kind in ('tag','grammar'):
        de=sp.add_parser(kind); groups=de.add_subparsers(dest='de_group',required=True)
        for group,ops in (('declaration',('create','list','revise','deactivate')),('instance',('create','get','update','delete','query','maintain')),('rds',('begin','ack','rollback','end')),('dfcs',('submit','run','ack','rollback','stats')),('watch',('scan','run','stats'))):
            actions=groups.add_parser(group).add_subparsers(dest='de_action',required=True)
            for action in ops:
                item=actions.add_parser(action); item.add_argument('--scope',required=True)
                source=item.add_mutually_exclusive_group(required=action not in ('list','begin','stats','scan') and not (group=='watch' and action=='run')); source.add_argument('--file'); source.add_argument('--stdin',action='store_true')
                if action=='query': item.add_argument('--dedup',metavar='RDS_SESSION')
    sp.add_parser('status'); logs=sp.add_parser('log'); logs.add_argument('--limit',type=int,default=20)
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
    st=ns.add_parser('stream'); st.add_argument('--id',required=True); st.add_argument('--resource',default=''); st.add_argument('--offset',type=int,default=0); st.add_argument('--length',type=int); st.add_argument('--out',required=True); st.add_argument('--data-plane',choices=['pipe','handle'],default='pipe'); st.add_argument('--engine',choices=['python','cpp20','cpp20-pipeline'],default='python')
    df=gs.add_parser('dfcs'); ds=df.add_subparsers(dest='action',required=True); ds.add_parser('stats'); po=ds.add_parser('poll'); po.add_argument('--mode',choices=['UD','GT'],default='UD'); po.add_argument('--limit',type=int,default=1); ack=ds.add_parser('ack'); ack.add_argument('--delivery-id',required=True)
    argv=sys.argv[1:]; mode='json'
    if '--output' in argv:
        n=argv.index('--output'); mode=argv[n+1] if n+1<len(argv) else ''; del argv[n:n+2]
    if '--json' in argv: argv.remove('--json'); mode='json'
    if mode not in ('json','compact','raw'): ap.error('output must be json, compact or raw')
    a=vars(ap.parse_args(argv)); group=a.pop('group')
    try:
        if mode=='raw' and not (group=='g' and a.get('kind')=='native' and a.get('action')=='read' and a.get('delivery')=='DD'): raise Fault('INVALID_REQUEST','Raw output requires native read')
        if group=='init':
            result=call('MainCore','init',{'roots':a['root'],'hosts':a['host'],'diagnostic':a['diagnostic_read']}); auth.enroll(); result['session']=auth.open_session()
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
        elif group=='abc':
            from linker.abc_wire import decode,MAX_FRAME
            if a.get('file'):
                with Path(a['file']).open('rb') as fh: raw=fh.read(MAX_FRAME+1)
            else:raw=sys.stdin.buffer.read(MAX_FRAME+1)
            result=call('MainCore','abc.execute',decode(raw),session=auth.session())
        elif group in ('tag','grammar'):
            from linker.abc_wire import decode
            from linker.de_metadata_wire import validate
            limit=65536
            if a.get('file'):
                with Path(a['file']).open('rb') as fh: raw=fh.read(limit+1)
            elif a.get('stdin'): raw=sys.stdin.buffer.read(limit+1)
            else: raw=b'{}'
            if len(raw)>limit: raise Fault('RESOURCE_LIMIT','Declaration JSON exceeds 65536 bytes')
            payload=dict(plugin='D' if group=='tag' else 'E',scope=a['scope'],action=a['de_action'],body=decode(raw))
            if a['de_group'] in ('instance','rds','dfcs','watch'):
                from linker.de_instance_wire import validate as instance_validate
                payload['action']=('instance.'+a['de_group']+'.' if a['de_group'] in ('rds','dfcs','watch') else 'instance.')+payload['action']
                if a.get('dedup'):
                    if type(payload['body']) is not dict or 'rds_session' in payload['body']: raise Fault('INVALID_REQUEST','Specify RDS session only once')
                    payload['body']['rds_session']=a['dedup']
                instance_validate(payload)
                result=call('MainCore','de.instance',payload,session=auth.session())
            else:
                validate(payload)
                result=call('MainCore','de.declaration',payload,session=auth.session())
        elif group=='status': result=call('MainCore','status',{})
        elif group=='log': result=call('MainCore','log.list',a)
        else:
            op=a.pop('kind')+'.'+a.pop('action'); p={k:v for k,v in a.items() if v is not None}
            if 'id' in p: p['storage_id']=p.pop('id')
            if op=='format.declare': p={'format':json.loads(Path(p['file']).read_text(encoding='utf-8-sig') if 'file' in p else sys.stdin.read(1048577).lstrip('\ufeff'))}
            if op=='native.stream':
                from stream_client import download
                destination=p.pop('out'); result=download(p,auth.session(),destination)
            else: result=call('G',op,p,session=auth.session())
        if mode=='raw':
            import base64; sys.stdout.buffer.write(base64.b64decode(result['data'],validate=True))
        else: print(json.dumps({'status':'success','result':result},ensure_ascii=True,indent=2 if mode=='json' else None,separators=None if mode=='json' else (',',':')))
        return 0
    except (Fault,ValueError,OSError) as e:
        print(json.dumps({'status':'error','code':getattr(e,'code','INVALID_REQUEST'),'message':str(e) if isinstance(e,Fault) else 'Invalid input'},ensure_ascii=True),file=sys.stderr if mode=='raw' else sys.stdout); return 1
if __name__=='__main__': sys.exit(main())
