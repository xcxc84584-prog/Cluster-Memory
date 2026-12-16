"""One Task, one file."""
import json,sqlite3,os,stat,itertools
from pathlib import Path
from linker.external_policy_wire import describe,reserved,masks
from ..external_mutation import owned
from common import require,Fault
from ..runtime import run,cp,vu,trlog,valid_id,load_space,load_format
from .. import adapters
def AE(c,p,owner_tree=False):
    s=load_space(c,p.get('storage_id'))
    if p.get('view')!='tree':
        return {'resources':adapters.listing(c,s),'limit':c.policy['max_list']}
    require(set(p)=={'storage_id','view','directory'} and s['adapter']=='local','INVALID_REQUEST','Local tree listing required')
    relative=p['directory']
    require(type(relative) is str and len(relative)<=4096 and not any(ord(ch)<32 for ch in relative),
            'INVALID_RESOURCE','Invalid relative directory')
    parts=Path(relative).parts
    require(not Path(relative).is_absolute() and not Path(relative).drive and '..' not in parts,
            'INVALID_RESOURCE','Relative directory required')
    root=adapters.root_path(c,s['source'],s)
    folder=root
    for part in parts:
        folder=folder/part
        info=folder.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400,
                'ACCESS_DENIED','Linked directory is unavailable')
    folder=adapters.external_path(c,adapters.root_path(c,str(folder),s))
    require(folder.is_relative_to(root) and folder.is_dir(),'INVALID_RESOURCE','Directory escapes mount or is unavailable')
    limit=min(256,c.policy['max_list'])
    items=[];provenance_budget=32
    with os.scandir(folder) as it:
        scanned=list(itertools.islice(it,limit+1))
    for entry in scanned[:limit]:
        info=entry.stat(follow_symlinks=False)
        if reserved(entry.path) or stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:continue
        kind='folder' if stat.S_ISDIR(info.st_mode) else 'file' if stat.S_ISREG(info.st_mode) else None
        if kind and len(entry.name)<=255 and not any(ord(ch)<32 for ch in entry.name):
            try:resolved=adapters.external_path(c,adapters.root_path(c,entry.path,s))
            except Fault:continue
            row=dict(name=entry.name,kind=kind)
            if c.grant.get("external_rules") is not None:
                pview=describe(c.grant["external_rules"],str(resolved));a,h,g=masks(pview["permission"])
                if g:
                    pview["provenance"]="CONDITIONAL" if kind=="folder" else "NOT_CHECKED"
                    if kind=="file" and provenance_budget:
                        provenance_budget-=1
                        pview["provenance"]="VERIFIED" if owned(c,resolved) else "NOT_VERIFIED"
                row["policy"]=pview
            items.append(row)
    vu(c,p,8,not owner_tree)
    return {'items':sorted(items,key=lambda x:x['name']),'truncated':len(scanned)>limit,'directory':relative}
def CP(p): return cp(p)
def VU(c,p,need,diagnostic): return vu(c,p,need,diagnostic)
def TrLog(c,typ,task,**fields): return trlog(c,typ,task,**fields)
def execute(c,p): return run(c,"G2_T008",p,AE,CP,VU,TrLog,8,True)

