"""ABC-04D offline fixture: incremental reverse map, text tree, verified stream."""
import hashlib,io,random,tempfile,unittest
from common import Fault
from plugins.F.managed_tree import Tree
from plugins.F.managed_origin_delta import IncrementalIndex
from plugins.F.managed_text_tree import TextTree
from plugins.F.managed_text import summarize,ENC
from plugins.F.managed_publish_delta import plan
from plugins.F.managed_publish import plan as flat_plan
from plugins.G.managed_nodes import NodeStore,Port
from plugins.G.managed_unified import Unified
from plugins.G.managed_verified_stream import transfer
def sha(b):return hashlib.sha256(b).hexdigest()
def e(o,n=1,off=0,blob="a"*64):return dict(origin=o,origin_offset=off,length=n,blob=blob,blob_offset=off)
def cmd(op,old,p,d,b):return dict(S="S",F="F",operation_id=op,expected={k:old[k] for k in ("V","I","P")} if old else None,p=p,d=d,bytes=len(b),blob=sha(b) if b else None)
class Delta(unittest.TestCase):
    def test_incremental_oracle(self):
        rng=random.Random(410)
        with tempfile.TemporaryDirectory() as root:
            store=NodeStore(root)
            with store.session(True) as port:
                t=Tree(port);r=t.build([e(1,30)]);ref,_=IncrementalIndex.update(t,r)
                seq=[(1,i) for i in range(30)];hist=[]
                for o in range(2,82):
                    old=IncrementalIndex(t,r,ref);hist.append((r,ref,seq[:]))
                    p=rng.randrange(len(seq)+1);d=rng.randrange(min(5,len(seq)-p)+1);n=rng.randrange(6)
                    r=t.splice(r,p,d,[e(o,n)] if n else [])
                    ref,_=IncrementalIndex.update(t,r,old)
                    seq[p:p+d]=[(o,j) for j in range(n)]
                    idx=IncrementalIndex(t,r,ref)
                    for j,(o2,k) in enumerate(seq):self.assertEqual(idx.locate(o2,k),j)
                    for o2,k in hist[-1][2]:
                        if (o2,k) not in seq:self.assertIsNone(idx.locate(o2,k))
            with store.session() as port:
                t=Tree(port)
                for r,ref,seq in hist[::13]:
                    idx=IncrementalIndex(t,r,ref)
                    for j,(o,k) in enumerate(seq):self.assertEqual(idx.locate(o,k),j)
    def test_local_delta(self):
        with tempfile.TemporaryDirectory() as root:
            with NodeStore(root).session(True) as port:
                t=Tree(port);a=t.build([e(i) for i in range(1,513)])
                ref,_=IncrementalIndex.update(t,a);idx=IncrementalIndex(t,a,ref)
                b=t.splice(a,255,1,[e(513)])
                before=port.inserted;ref2,m=IncrementalIndex.update(t,b,idx)
                created=port.inserted-before
                print("DELTA_METRICS",m,created,flush=True)
                self.assertLess(m["added"]+m["removed"],100)
                n=IncrementalIndex(t,b,ref2)
                self.assertIsNone(n.locate(256,0));self.assertEqual(n.locate(513,0),255)
                self.assertEqual(n.locate(512,0),511);self.assertEqual(idx.locate(256,0),255)
    def test_unified_delta_migration(self):
        with tempfile.TemporaryDirectory() as root:
            g=Unified(root);a=g.edit(cmd("a",None,0,0,b"ABC"),b"ABC",flat_plan)["manifest"]
            b=g.edit(cmd("b",a,1,1,b"X"),b"X",plan)["manifest"]
            c=g.edit(cmd("c",b,1,1,b"B"),b"B",plan)["manifest"]
            self.assertTrue(g.edit(cmd("c",b,1,1,b"B"),b"B",plan)["replayed"])
            g=Unified(root)
            self.assertEqual(g.read("S","F",c["V"],0,3,lambda port,m,x,y:Tree(port).spans(m["root"],x,y)),b"ABC")
            with g.db() as db:
                idx=IncrementalIndex(Tree(Port(db)),c["root"],c["index"])
                self.assertIsNone(idx.locate(1,1));self.assertIsNone(idx.locate(2,0));self.assertEqual(idx.locate(3,0),1)
    def test_empty_root(self):
        with tempfile.TemporaryDirectory() as root:
            with NodeStore(root).session(True) as port:
                t=Tree(port);a=t.build([e(1,3)]);ref,_=IncrementalIndex.update(t,a)
                ref2,_=IncrementalIndex.update(t,None,IncrementalIndex(t,a,ref))
                self.assertIsNone(IncrementalIndex(t,None,ref2).locate(1,0))
class TextTreeTests(unittest.TestCase):
    def test_text_cow(self):
        for enc,codec in ENC.items():
            with tempfile.TemporaryDirectory() as root:
                blobs={}
                def row(o,s):
                    b=s.encode(codec);h=sha(b);blobs[h]=b;return e(o,len(b),blob=h)
                def reader(x):return blobs[x["blob"]][x["blob_offset"]:x["blob_offset"]+x["length"]]
                with NodeStore(root).session(True) as port:
                    t=TextTree(port,enc,reader);a=t.build([row(1,"A\r"),row(2,"\n😀Z")])
                    self.assertEqual(t.summary(a),summarize("A\r\n😀Z".encode(codec),enc))
                    p=len("A\r\n".encode(codec));d=len("😀".encode(codec))
                    b=t.splice(a,p,d,[row(3,"中文")])
                    self.assertEqual(t.summary(b),summarize("A\r\n中文Z".encode(codec),enc))
                    self.assertEqual(t.summary(a),summarize("A\r\n😀Z".encode(codec),enc))
                    for pos in (len("A\r".encode(codec)),p+1):
                        with self.assertRaises(Fault):t.splice(a,pos,0,[row(4,"x")])
    def test_bad_leaf(self):
        with tempfile.TemporaryDirectory() as root:
            with NodeStore(root).session(True) as port:
                with self.assertRaises(Fault):TextTree(port,"utf8",lambda e:b"\xff").build([e(1)])
class StreamTests(unittest.TestCase):
    def test_verified_stream(self):
        data=b"a"*(4<<20)+b"b"*123
        segs=[dict(offset=0,length=4<<20,sha256=sha(data[:4<<20])),dict(offset=4<<20,length=123,sha256=sha(data[4<<20:]))]
        out=io.BytesIO();calls=[]
        r=transfer(lambda o,n:data[o:o+n],lambda o,b:out.write(b),iter(segs),len(data),sha(data),lambda:calls.append(1))
        self.assertEqual(out.getvalue(),data);self.assertEqual(r["segments"],2);self.assertEqual(len(calls),5)
    def test_bad_segment_and_final(self):
        out=[];b=b"abc"
        with self.assertRaises(Fault):transfer(lambda o,n:b,lambda o,b:out.append(b),[dict(offset=0,length=3,sha256=sha(b"bad"))],3,sha(b))
        self.assertEqual(out,[])
        with self.assertRaises(Fault):transfer(lambda o,n:b,lambda o,b:out.append(b),[dict(offset=0,length=3,sha256=sha(b))],3,sha(b"bad"))
        self.assertEqual(out,[b]) # verified segment, NOT complete publication
    def test_checkpoint_denial(self):
        out=[];calls=[]
        def checkpoint():
            calls.append(1)
            if len(calls)==2:raise Fault("ACCESS_DENIED","fixture revoked")
        with self.assertRaises(Fault):transfer(lambda o,n:b"x",lambda o,b:out.append(b),[dict(offset=0,length=1,sha256=sha(b"x"))],1,sha(b"x"),checkpoint)
        self.assertEqual(out,[])
if __name__=="__main__":unittest.main()
