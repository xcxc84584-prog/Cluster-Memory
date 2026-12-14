"""Local approved fixture CLI; not a general shell or permission-grant API."""
import argparse,json,sys
from common import Fault,require
from .abc_perf_profile import Profiles,defaults,schema,SCHEMA
def parse_changes(items):
    out={}
    for item in items:
        k,sep,v=item.partition("=")
        require(sep and k in SCHEMA and k not in out,"INVALID_CONFIG","Unknown, protected or duplicate parameter")
        try:out[k]=json.loads(v)
        except (ValueError,RecursionError):raise Fault("INVALID_CONFIG","Expected JSON integer or boolean") from None
    return out
def main(argv=None):
    p=argparse.ArgumentParser(description="ABCFG fixture performance profile (not a permission CLI)")
    p.add_argument("--state-dir",required=True,help="Existing authorized fixture state directory")
    s=p.add_subparsers(dest="command",required=True)
    s.add_parser("schema");s.add_parser("show")
    h=s.add_parser("history");h.add_argument("--limit",type=int,default=20)
    a=s.add_parser("set");a.add_argument("--expected",type=int,required=True);a.add_argument("items",nargs="+")
    r=s.add_parser("reset");r.add_argument("--expected",type=int,required=True)
    ns=p.parse_args(argv)
    try:
        if ns.command=="schema":out=schema()
        else:
            db=Profiles(ns.state_dir)
            if ns.command=="show":out=db.show()
            elif ns.command=="history":out=db.history(ns.limit)
            elif ns.command=="set":out=db.update(ns.expected,parse_changes(ns.items))
            else:out=db.update(ns.expected,defaults())
        print(json.dumps(dict(ok=True,result=out),ensure_ascii=True,sort_keys=True));return 0
    except Fault as e:
        print(json.dumps(dict(ok=False,code=e.code,message=str(e)),ensure_ascii=True));return 2
    except (OSError,ValueError):
        print(json.dumps(dict(ok=False,code="INVALID_CONFIG",message="Profile unavailable")));return 2
if __name__=="__main__":sys.exit(main())
