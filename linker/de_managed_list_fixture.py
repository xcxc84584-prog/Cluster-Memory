"""DE -> existing ABC managed-resource port. External G mounts remain read-only.
Staged interface: caller supplies a trusted manifest and authenticated Linker call.
No direct file writes, grant creation, or automatic replay.
"""
import base64,binascii,hashlib
from common import Fault,require
from linker.abc_wire import text_id,revision,u64
from linker.de_file_wire import encode,decode,check_declarations
from linker.abc_managed_resource import LIMIT,CV,BINDING,snapshot,command

class ManagedListPort:
    def __init__(self,call,*,fixture=False):
        require(fixture is True,"NOT_READY","Staged managed List port")
        self.call=call
    def read(self,m,kind,operation_id):
        s,f,v,i,n=snapshot(m)
        result=self.call({"command":command(m,"READ",operation_id)})
        require(result.get("status")=="READ" and result.get("encoding")=="base64","PROTOCOL_ERROR","ABC read reply")
        try:raw=base64.b64decode(result["data"],validate=True)
        except (KeyError,ValueError,TypeError,binascii.Error) as e:raise Fault("PROTOCOL_ERROR","Invalid ABC bytes") from e
        require(len(raw)==n,"INTEGRITY_ERROR","Managed List length mismatch")
        return decode(raw,kind)
    def replace(self,m,kind,document,lookup,*,read_id,write_id):
        require(read_id!=write_id,"INVALID_REQUEST","Distinct operation IDs")
        raw=encode(document,kind)
        require(len(raw)<=LIMIT,"RESOURCE_LIMIT","Managed List update budget")
        check_declarations(decode(raw,kind),lookup)
        # Verify existing resource is a List via the authorized READ route.
        self.read(m,kind,read_id)
        cmd=command(m,"UPDATE",write_id)
        cmd["data_ref"]=dict(id="de-list",bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),encoding="binary")
        result=self.call(dict(command=cmd,data=base64.b64encode(raw).decode("ascii")))
        require(result.get("status")=="COMMITTED","PROTOCOL_ERROR","Commit confirmation required")
        s,f,v,i,n=snapshot(m)
        ns,nf,nv,ni,nn=snapshot(result["manifest"])
        require((ns,nf)==(s,f) and ni==i+1 and nn==len(raw) and nv!=v,"PROTOCOL_ERROR","Unexpected commit identity")
        return {"manifest":result["manifest"],"status":"COMMITTED","kind":kind,"bytes":nn}
