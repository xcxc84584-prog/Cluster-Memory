"""ABC-04B isolated persistent tree oracle. No real repository data."""
import random,tempfile,unittest
from common import Fault
from plugins.F.managed_tree import Tree
from plugins.F.managed_origin import OriginIndex
from plugins.G.managed_nodes import NodeStore
def e(origin,n=1,off=0):
    return dict(origin=origin,origin_offset=off,length=n,blob="a"*64,blob_offset=off)
def seq(tree,root):
    return [(x["origin"],i) for x in tree.spans(root,0,tree.stats(root)[0]) for i in range(x["origin_offset"],x["origin_offset"]+x["length"])]
class WeightedTree(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.path=tmp.name;self.store=NodeStore(self.path)
    def test_split_and_old_roots(self):
        with self.store.session(True) as port:
            t=Tree(port);root=t.build([e(1,8)])
            new=t.splice(root,3,2,[e(2,2)])
            self.assertEqual(seq(t,new),[(1,0),(1,1),(1,2),(2,0),(2,1),(1,5),(1,6),(1,7)])
            self.assertEqual(t.locate(new,5)["blob_offset"],5)
            t.audit(new)
        with NodeStore(self.path).session() as port:
            t=Tree(port);self.assertEqual(seq(t,root),[(1,i) for i in range(8)])
            self.assertEqual(t.locate(new,3)["extent"]["origin"],2)
    def test_empty_and_bounds(self):
        with self.store.session(True) as port:
            t=Tree(port);self.assertEqual(t.build([]),None)
            root=t.splice(None,0,0,[e(1,3)])
            self.assertIsNone(t.splice(root,0,3,[]))
            for fn,args in [(t.locate,(root,3)),(t.split,(root,4)),(t.splice,(root,2,2,[])),(t.spans,(root,0,4))]:
                with self.assertRaises(Fault):fn(*args)
            self.assertEqual(t.spans(root,3,3),[])
    def test_random_oracle(self):
        rng=random.Random(20261213)
        with self.store.session(True) as port:
            t=Tree(port);root=t.build([e(1,50)]);oracle=[(1,i) for i in range(50)]
            old=[]
            for origin in range(2,252):
                old.append((root,oracle[:]))
                p=rng.randrange(len(oracle)+1);d=rng.randrange(min(9,len(oracle)-p)+1);n=rng.randrange(10)
                root=t.splice(root,p,d,[e(origin,n)] if n else [])
                oracle[p:p+d]=[(origin,i) for i in range(n)]
                self.assertEqual(seq(t,root),oracle);t.audit(root)
                if oracle:
                    q=rng.randrange(len(oracle));loc=t.locate(root,q)
                    self.assertEqual((loc["extent"]["origin"],loc["origin_offset"]),oracle[q])
            for root,oracle in old[::19]:self.assertEqual(seq(t,root),oracle)
    def test_reverse_index(self):
        with self.store.session(True) as port:
            t=Tree(port);a=t.build([e(1,10),e(2,3)])
            b=t.splice(a,3,4,[e(3,2)])
            ia=OriginIndex.build(t,a);ib=OriginIndex.build(t,b)
        with self.store.session() as port:
            t=Tree(port);index=OriginIndex(t,b,ib)
            for o,i,expected in [(1,2,2),(1,3,None),(1,7,5),(2,1,9),(3,1,4),(7,0,None)]:
                self.assertEqual(index.locate(o,i),expected)
            self.assertEqual(OriginIndex(t,a,ia).locate(1,3),3)
            with self.assertRaises(Fault):OriginIndex(t,a,ib)
    def test_duplicate_identity(self):
        with self.store.session(True) as port:
            t=Tree(port);r=t.build([e(1,2),e(1,2,1)])
            with self.assertRaises(Fault):t.audit(r)
    def test_local_path_cost(self):
        with self.store.session(True) as port:
            t=Tree(port);a=t.build([e(i) for i in range(1,4097)])
            old_count=port.inserted;t.reads=t.puts=0
            self.assertEqual(t.locate(a,2047)["extent"]["origin"],2048)
            reads=t.reads;self.assertLessEqual(reads,32)
            t.reads=t.puts=0;b=t.splice(a,2047,1,[e(4097)])
            created=port.inserted-old_count;self.assertLess(created,128);self.assertLess(t.reads,400)
            print("TREE_LOCAL_METRICS",reads,created,t.reads,t.puts,flush=True)
            self.assertEqual(t.stats(b)[0],4096);self.assertEqual(t.locate(b,2047)["extent"]["origin"],4097)
            self.assertEqual(t.locate(a,2047)["extent"]["origin"],2048);t.audit(b)
    def test_rollback_and_corruption(self):
        try:
            with self.store.session(True) as port:
                t=Tree(port);root=t.build([e(1)])
                raise RuntimeError("abort")
        except RuntimeError:pass
        with self.store.session() as port:
            with self.assertRaises(Fault):port.get(root)
        with self.store.session(True) as port:
            t=Tree(port);root=t.build([e(2)])
            port.c.execute("UPDATE nodes SET body=? WHERE id=?",(b'{}',root))
        with self.store.session() as port:
            with self.assertRaises(Fault):Tree(port).get(root)
if __name__=="__main__":unittest.main()
