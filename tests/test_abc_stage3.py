import random, unittest
from common import Fault
from plugins.C.native_bridge import Engine,MAX_SIZE
from plugins.C.tasks.C_T002 import execute
from plugins.C.tasks.C_T001 import execute as live

def extents(seq):
    out=[]
    for o,i in seq:
        if out and out[-1][0]==o and out[-1][1]+out[-1][2]==i:
            a,b,n=out[-1];out[-1]=(a,b,n+1)
        else:out.append((o,i,1))
    return out
def ranges(indices):
    out=[]
    for i in indices:
        if out and out[-1][1]==i:out[-1]=(out[-1][0],i+1)
        else:out.append((i,i+1))
    return out
class ABCStage3(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.e=Engine()
    def fault(self,code,fn,*args):
        with self.assertRaises(Fault) as e:fn(*args)
        self.assertEqual(e.exception.code,code)
    def test_geometry(self):
        for n in range(12):
            for p in range(n+1):
                for d in range(n-p+1):
                    for a in range(5):
                        old=list(range(n));new=old[:p]+[-1]*a+old[p+d:]
                        self.assertEqual(self.e.geometry(n,p,d,a),len(new))
                        for x in old:self.assertEqual(self.e.point(n,p,d,a,x),new.index(x) if x in new else None)
    def test_tib_geometry(self):
        m=MAX_SIZE
        self.assertEqual(self.e.geometry(m,m-10,10,10),m)
        self.assertEqual(self.e.point(m,0,1,0,m-1),m-2)
        self.fault("RESOURCE_LIMIT",self.e.geometry,m,m,0,1)
        self.fault("OUT_OF_BOUNDS",self.e.geometry,m,m+1,0,0)
        self.fault("OUT_OF_BOUNDS",self.e.point,m,m,0,0,m)
        r=self.e.project(3,[(1,0,m)],[(1,0,m-1)],m-2,m,True)
        self.assertEqual(r["ranges"],[(m-2,m-1)])
        self.assertEqual(r["coverage"],"PARTIAL")
    def test_modes(self):
        old=[(1,0,8)];now=[(1,0,3),(2,0,2),(1,5,3)]
        for code in (0,1):
            self.assertEqual(self.e.project(code,old,now,2,6)["ranges"],[(2,6)])
        self.assertEqual(self.e.project(2,old,now,2,6,True)["ranges"],[(2,6)])
        r=self.e.project(3,old,now,2,6,True)
        self.assertEqual(r["ranges"],[(2,3),(5,6)]);self.assertEqual(r["survived"],2)
    def test_deleted_and_unknown(self):
        old=[(1,0,3)];new=[(2,0,3)]
        self.assertEqual(self.e.project(3,old,new,0,3,True)["status"],"NULL")
        self.fault("MAPPING_UNAVAILABLE",self.e.project,3,old,new,0,3,False)
        self.fault("MAPPING_UNAVAILABLE",self.e.project,3,old,new,1,1,True)
    def test_empty(self):
        self.assertEqual(self.e.project(0,[],[],0,0)["ranges"],[])
        self.assertEqual(self.e.geometry(0,0,0,1),1)
        self.fault("OUT_OF_BOUNDS",self.e.project,0,[],[],0,1)
    def test_invalid_extents(self):
        for bad in ([(0,0,1)],[(1,0,0)],[(1,0,2),(1,1,2)],[(1,MAX_SIZE,1)]):
            self.fault("INVALID_REQUEST",self.e.project,0,[],bad,0,0)
    def test_random_history_oracle(self):
        rng=random.Random(831);origin=1;current=[(origin,i) for i in range(48)];history=[current[:]]
        for _ in range(200):
            p=rng.randrange(len(current)+1);d=rng.randrange(min(8,len(current)-p)+1);a=rng.randrange(9)
            origin+=1;current=current[:p]+[(origin,i) for i in range(a)]+current[p+d:]
            history.append(current[:])
            for _ in range(10):
                old=rng.choice(history)
                if not old:continue
                s=rng.randrange(len(old));t=rng.randrange(s+1,len(old)+1)
                wanted=set(old[s:t]);hits=[i for i,v in enumerate(current) if v in wanted]
                for code in (2,3):
                    got=self.e.project(code,extents(old),extents(current),s,t,True)
                    if not hits:self.assertEqual(got["status"],"NULL")
                    else:
                        expected=[(hits[0],hits[-1]+1)] if code==2 else ranges(hits)
                        self.assertEqual(got["ranges"],expected);self.assertEqual(got["survived"],len(hits))
                        self.assertEqual(got["coverage"],"COMPLETE" if len(hits)==t-s else "PARTIAL")
    def test_task_fail_closed(self):
        out=execute(dict(kind="geometry",n=10,p=2,d=3,a=4))
        self.assertEqual(out["plan"]["new_size"],11);self.assertFalse(out["executed"])
        self.fault("PERMIT_VERIFICATION_UNAVAILABLE",live,{"location_code":"11"})
if __name__=="__main__":unittest.main()
