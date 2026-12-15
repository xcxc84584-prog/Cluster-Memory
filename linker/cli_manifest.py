"""Linker public metadata adapter. Reads published component manifests, not private code/state."""
import argparse,json,os,hashlib
from common import ROOT,require,Fault,read_req,reply,emit
from cm import build_parser
from security_wire import canonical

COMPONENTS=("A","B","C","D","E","F","G","MainCore","CLIHelp","Runtime")
if (ROOT/"plugins"/"UI"/"Plugin.json").is_file():
    COMPONENTS+=("UI",)
def component(name):
    require(name in COMPONENTS,"COMPONENT_NOT_FOUND","Unknown component")
    if name in ("MainCore","Runtime"):
        return {"id":name,"status":"registered","version":None,"source":"Linker built-in registry"}
    try:
        with (ROOT/"plugins"/name/"Plugin.json").open(encoding="utf-8") as h:p=json.load(h)
    except (OSError,ValueError) as e:raise Fault("CATALOG_UNAVAILABLE","Component manifest unavailable: "+name) from e
    require(p.get("id")==name and type(p.get("version")) is str,"CATALOG_INVALID","Component manifest identity/version")
    return {"id":name,"version":p["version"],"status":p.get("status","registered"),
            "direct_cli":name not in ("B","UI"),
            "source":"published Plugin.json"}

# Explicit CLI-to-EC metadata, maintained with dispatch contracts. Advisory, never a grant.
G={"format declare":("format.declare","0100"),"format list":("format.list","1000"),"format inspect":("format.inspect","1000"),
   "space mount":("space.mount","1110"),"space probe":("space.probe","1010"),"space list":("space.list","1000"),
   "space inspect":("space.inspect","1000"),"space unmount":("space.unmount","0100"),"space test":("space.test","1010"),
   "native list":("native.list","1000"),"native read":("native.read","1000"),"native stream":("native.stream","1000"),
   "native revision":("native.revision","1000"),"native range":("native.range","1000"),"native create":("native.create","0100"),
   "native replace":("native.replace","0100"),"native patch":("native.patch","0100"),"native delete":("native.delete","0001"),
   "dfcs stats":("dfcs.stats","1000"),"dfcs poll":("dfcs.poll","1000"),"dfcs ack":("dfcs.ack","1000")}
F_WRITE={"function declare","function bind","function unbind","function remove"}
def metadata(path):
    parts=path.split();group=parts[0];tail=" ".join(parts[1:])
    d={"owner":"MainCore","operation":None,"rwxd":None,"availability":"registered","requires":[]}
    if group=="g":
        require(tail in G,"CATALOG_INVALID","G CLI metadata missing")
        d.update(owner="G",operation=G[tail][0],rwxd=G[tail][1],requires=["signed_session"])
        if tail in ("native list","native read","native stream","native revision","native range") or parts[1]=="dfcs":d["requires"].append("diagnostic_read")
        if tail in ("native create","native replace","native delete","native patch"):
            d.update(availability="owner-gated-bounded-external-writeback");d["requires"]+=["signed_external_policy","ordinary_local_file","streamed_stdin_or_delete"]
            if tail!="native create":d["requires"].append("expected_sha256")
            if tail=="native patch":d["requires"].append("expected_revision")
        if tail=="native range":d["requires"]+=["ordinary_local_file","bounded_64_KiB","expected_revision","expected_sha256"]
        if tail=="native stream":d["requires"].append("Windows")
    elif group=="f":
        d.update(owner="F",operation=tail.replace(" ",".").replace("range-verify","range.verify"),rwxd="1100" if tail in F_WRITE else "1000",requires=["signed_session","oneshot"])
    elif group in ("d","e") and tail.startswith("index "):
        from linker.de_index_wire import OPS
        op=tail.split()[1];require(op in OPS,"CATALOG_INVALID","Unknown index command")
        d.update(owner=group.upper(),operation="index."+op,rwxd=format(OPS[op],"04b"),availability="owner-gated-managed-retrieval" if op=="retrieve" else "owner-gated-private-index",requires=["signed_session","owner_index_management"]+(["owner_managed_provisioning","resource_APM","current_byte_range"] if op=="retrieve" else ["candidate_only"]))
    elif group in ("d","e"):
        require(tail in ("list inspect","list query","list retrieve","list reindex"),"CATALOG_INVALID","Unknown List command metadata")
        d.update(owner=group.upper(),operation="list.inspect",rwxd="1000",availability="owner-gated-structural-inspection",
                 requires=["signed_session","owner_external_lists","oneshot","mounted_local_file","explicit_utf8_binding"])
        if tail=="list query":d.update(operation="list.inspect | structural query",availability="owner-gated-external-candidates")
        if tail in ("list retrieve","list reindex"):
            d.update(operation="list.inspect | C.locate | G.native.range"+(" | G.native.patch" if tail=="list reindex" else ""),rwxd="1100" if tail=="list reindex" else "1000",availability="owner-gated-external-coordinate-client",components=[group.upper(),"C","F","G"])
            d["requires"]+=["Windows","owner_locator","diagnostic_read","pinned_list_sha256","pinned_target_revision","pinned_target_sha256","explicit_F_binding","bounded_64_KiB"]
            if tail=="list reindex":d["requires"]+=["signed_external_policy","expected_range_sha256"]
    elif group=="c" and tail=="patch":
        d.update(owner="C",operation="locate.reverse | G.native.patch",rwxd="1100",availability="owner-gated-coordinate-writeback-client",requires=["signed_session","owner_locator","oneshot","Windows","explicit_F_binding","signed_external_policy","expected_sha256","pinned_coordinate_revision","streamed_stdin"],components=["C","F","G"])
    elif group=="c" and tail=="calibrate":
        d.update(owner="C",operation="managed.calibrate",rwxd="1000",availability="owner-gated-managed",requires=["signed_session","owner_managed_provisioning","resource_grant"])
    elif group=="c":
        require(tail in ("calculate","reverse"),"CATALOG_INVALID","Unknown C location command")
        d.update(owner="C",operation="locate."+tail,rwxd="1000",availability="owner-gated-point-location",
                 requires=["signed_session","owner_locator","oneshot","Windows","mounted_local_file","explicit_F_binding"])
    elif group=="a":
        require(tail in ("normalize","prepare"),"CATALOG_INVALID","Unknown A command metadata")
        d.update(owner="A",operation="command."+tail,availability="structural-preparation",
                 requires=["oneshot","no_execution_authority"])
    elif group=="agent":
        d.update(operation="index.retrieve | abc.execute",availability="owner-gated-managed",requires=["signed_session","owner_managed_provisioning","resource_APM"],components=list("ABCDEFG"))
    elif group=="abc":
        d.update(operation="abc.execute",availability="owner-gated-managed-or-beta",requires=["signed_session","owner_managed_or_beta_provisioning","resource_APM"],components=["A","B","C","F","G"])
    elif group=="maintenance" and tail=="index-tick":
        d.update(owner="MainCore",operation="maintenance.index.tick",rwxd="0110",requires=["signed_session","owner_maintenance","owner_index_management"])
    elif group=="maintenance":
        d.update(owner="G",operation="maintenance."+("tick" if tail=="serve" else tail),rwxd="0110",requires=["signed_session","owner_maintenance"])
    elif group=="help":d.update(owner="CLIHelp",operation=tail or "list",availability="metadata-only")
    elif group in ("start","ui","stop","restart","version","doctor"):
        d.update(owner="Runtime",operation="web."+group,availability="trusted-local-preview")
    elif group=="runtime":d.update(owner="Runtime",operation=tail,requires=["Windows"])
    elif group=="config":
        d.update(operation="log.config."+("get" if tail=="list" else "set"),rwxd="0100" if tail=="set" else None,requires=["signed_session"] if tail=="set" else [])
    elif group=="log":d.update(operation="log.list | log.stats")
    elif group=="auth":d.update(operation="auth."+tail)
    else:d.update(operation=group)
    return d

def scalar(v):
    if v is None or type(v) in (str,int,float,bool):return v
    if type(v) in (list,tuple):return [scalar(x) for x in v]
    return str(v)

def walk(parser,prefix=()):
    sub=None;args=[];groups=[]
    for a in parser._actions:
        if isinstance(a,argparse._SubParsersAction):sub=a;continue
        if isinstance(a,argparse._HelpAction):continue
        args.append({"name":a.dest,"flags":list(a.option_strings),"required":bool(a.required),
            "nargs":a.nargs,"type":getattr(a.type,"__name__",None),"default":scalar(a.default),
            "choices":None if a.choices is None else [scalar(v) for v in a.choices],
            "action":type(a).__name__.removeprefix("_").removesuffix("Action"),"help":a.help})
    for g in parser._mutually_exclusive_groups:
        groups.append({"required":g.required,"members":[a.dest for a in g._group_actions]})
    if prefix and (sub is None or not sub.required):
        path=" ".join(prefix)
        yield dict(command=path,arguments=args,exclusive_groups=groups,**metadata(path))
    if sub is not None:
        for name,p in sorted(sub.choices.items()):yield from walk(p,prefix+(name,))

def dispatch(r):
    require(r["target"]=="CLIManifest","TARGET_NOT_FOUND","Wrong metadata target")
    p=r["payload"];op=r["operation"]
    if op=="component.describe":
        require(set(p)=={"component"},"INVALID_REQUEST","Component ID required")
        return component(p["component"])
    require(op=="catalog.snapshot" and not p,"UNSUPPORTED_OPERATION","Unknown metadata route")
    components=[component(n) for n in COMPONENTS]
    by={c["id"]:c for c in components}
    commands=list(walk(build_parser()))
    for c in commands:c["owner_version"]=by[c["owner"]]["version"]
    # Release-published, explicit mappings only. No guesses or execution aliases.
    try:
        with (ROOT/"linker"/"cli_migrations.json").open(encoding="utf-8") as h:migrations=json.load(h)
    except (OSError,ValueError) as e:raise Fault("CATALOG_UNAVAILABLE","Command migration manifest unavailable") from e
    require(type(migrations) is dict and migrations.get("schema")=="cli-migrations/1" and type(migrations.get("replacements")) is list,
            "CATALOG_INVALID","Invalid migration manifest")
    body={"schema":"cli-catalog/1","commands":commands,"components":components,"replacements":migrations["replacements"]}
    return dict(body,catalog_fingerprint=hashlib.sha256(canonical(body)).hexdigest())

if __name__=="__main__":
    r=read_req();emit(reply(r,lambda:dispatch(r)))
