"""G reconstructs only already-authorized spans in an authority-owned transaction."""
import hashlib
from common import require
def read_spans(c,rows,n):
    out=bytearray();last=None;blob=None
    for e in rows:
        if e["blob"]!=last:
            row=c.execute("SELECT data FROM blobs WHERE id=?",(e["blob"],)).fetchone()
            require(row is not None and hashlib.sha256(row[0]).hexdigest()==e["blob"],"HASH_MISMATCH","Managed blob missing or corrupt")
            last=e["blob"];blob=row[0]
        a=e["blob_offset"];b=a+e["length"]
        require(0<=a<b<=len(blob) and len(out)+e["length"]<=n,"HASH_MISMATCH","Managed extent outside verified blob")
        out.extend(blob[a:b])
    require(len(out)==n,"HASH_MISMATCH","Incomplete managed reconstruction")
    return bytes(out)
