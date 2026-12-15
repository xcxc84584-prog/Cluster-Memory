"""Explicit offline state backup and verification; trusted local operator only.

No live snapshot, restore, migration, key rotation or policy mutation. A backup
contains private keys and cached credentials. Keep it on protected local storage.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
from common import state_dir, require
from web_supervisor import directory, lease
from security_client import atomic

SCHEMA="cm-offline-state-backup/1"
MAX_FILES=100000


def _regular(path):
    info=path.lstat()
    require(not stat.S_ISLNK(info.st_mode) and not getattr(info,"st_file_attributes",0)&0x400,
            "INVALID_CONFIG","Backup does not follow links or reparse points")
    return info


def inventory(root,exclude_runtime=False):
    require(stat.S_ISDIR(_regular(root).st_mode),"INVALID_CONFIG","Backup root must be a directory")
    result={}
    def walk(folder):
        for path in sorted(folder.iterdir()):
            if exclude_runtime and folder==root and path.name=="web-runtime":
                continue
            info=_regular(path)
            if stat.S_ISDIR(info.st_mode):
                walk(path)
            else:
                require(stat.S_ISREG(info.st_mode),"INVALID_CONFIG","Backup requires regular files")
                require(len(result)<MAX_FILES,"RESOURCE_LIMIT","Backup inventory file limit exceeded")
                with path.open("rb") as stream:
                    digest=hashlib.file_digest(stream,"sha256").hexdigest()
                result[path.relative_to(root).as_posix()]=dict(bytes=info.st_size,sha256=digest)
    walk(root)
    return result


def backup(destination,*,all_writers_stopped=False):
    require(all_writers_stopped is True,"INVALID_ARGUMENT","Stop all CLI, broker and runtime writers before backup")
    source=state_dir()
    require((source/"maincore.db").is_file(),"NOT_INITIALIZED","No initialized state to back up")
    destination=Path(destination).absolute()
    require(not os.path.lexists(destination),"INVALID_ARGUMENT","Backup destination must not exist")
    target=destination.resolve()
    require(target!=source and source not in target.parents and target not in source.parents,
            "INVALID_ARGUMENT","Backup destination must be outside the state")
    # The supervisor lease alone cannot exclude independent CLI or pipe writers.
    # The operator must guarantee quiescence. Source is never changed/reset.
    with lease(directory()):
        before=inventory(source,exclude_runtime=True)
        destination.mkdir(mode=0o700)
        copied=destination/"state"
        copied.mkdir(mode=0o700)
        for name in before:
            original=source/name
            _regular(original)
            out=copied/name
            out.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as dst,original.open("rb") as src:
                shutil.copyfileobj(src,dst,length=1024*1024)
                dst.flush()
                os.fsync(dst.fileno())
        require(inventory(copied)==before and inventory(source,exclude_runtime=True)==before,
                "RECOVERY_REQUIRED","State changed during backup; preserve incomplete copy and retry offline")
        manifest=dict(schema=SCHEMA,files=before,interrupted_runtime=os.path.lexists(directory()/"instance.json"))
        atomic(destination/"backup.json",json.dumps(manifest,sort_keys=True).encode("utf-8"),True)
        return {"files":len(before),"bytes":sum(x["bytes"] for x in before.values()),
                "interrupted_runtime":manifest["interrupted_runtime"]}


def verify(destination):
    folder=Path(destination).absolute()
    require(stat.S_ISDIR(_regular(folder).st_mode),"INVALID_CONFIG","Invalid backup directory")
    meta=folder/"backup.json"
    require(stat.S_ISREG(_regular(meta).st_mode) and meta.stat().st_size<=64*1024**2,
            "INVALID_CONFIG","Invalid backup manifest")
    doc=json.loads(meta.read_bytes())
    require(type(doc) is dict and set(doc)=={"schema","files","interrupted_runtime"}
            and doc["schema"]==SCHEMA and type(doc["files"]) is dict
            and type(doc["interrupted_runtime"]) is bool,"INVALID_CONFIG","Invalid backup manifest")
    actual=inventory(folder/"state")
    require(actual==doc["files"],"INTEGRITY_ERROR","Backup file inventory or digest differs")
    return {"verified":True,"files":len(actual),"interrupted_runtime":doc["interrupted_runtime"]}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation",choices=("backup","verify"))
    parser.add_argument("destination",type=Path)
    parser.add_argument("--all-writers-stopped",action="store_true")
    args=parser.parse_args()
    print(json.dumps(backup(args.destination,all_writers_stopped=args.all_writers_stopped)
                     if args.operation=="backup" else verify(args.destination)))
