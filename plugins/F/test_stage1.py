import unittest
from dataclasses import replace
from .registry import Registry, FError, COORD_TEXT, COORD_FIXED, U64
from .engine import Engine, Snapshot, Coordinate

class RegistryTests(unittest.TestCase):
    def test_missing_binding(self):
        r=Registry()
        with self.assertRaises(FError) as c:
            r.select("builtin-local@1.0.0",COORD_TEXT)
        self.assertEqual(c.exception.code,"NO_FUNCTION")
    def test_immutable_binding(self):
        r=Registry()
        r.bind("text@1.0.0","utf8@1.0.0",COORD_TEXT)
        with self.assertRaises(FError) as c:
            r.bind("text@1.0.0","utf16le@1.0.0",COORD_TEXT)
        self.assertEqual(c.exception.code,"FUNCTION_AMBIGUOUS")
        with self.assertRaises(FError):
            r.declare({"id":"utf8@1.0.0","kind":"utf8","coordinate_version":COORD_TEXT,"reverse":False})
    def test_bad_template(self):
        r=Registry()
        with self.assertRaises(FError):
            r.declare({"id":"bad@1.0.0","kind":"fixed","coordinate_version":COORD_FIXED,"row_bytes":7,"word_bytes":2})

class NativeTests(unittest.TestCase):
    def setUp(self):
        self.r=Registry()
        for fmt in ("utf8","utf16le","utf16be"):
            self.r.bind(fmt+"@1.0.0",fmt+"@1.0.0",COORD_TEXT)
        self.r.declare({"id":"fixed@1.0.0","kind":"fixed","coordinate_version":COORD_FIXED,"row_bytes":128,"word_bytes":2})
        self.r.bind("blocks@1.0.0","fixed@1.0.0",COORD_FIXED)
        self.e=Engine(self.r)
    def err(self,code,fn,*args):
        with self.assertRaises(FError) as c: fn(*args)
        self.assertEqual(c.exception.code,code)
    def snapshot(self,fmt,data):
        return Snapshot("S","F","v1",fmt+"@1.0.0",len(data),data)
    def test_utf8(self):
        s=self.snapshot("utf8","a😀\r\n中\rB\nC".encode())
        expected={0:(1,1),1:(1,2),7:(2,1),11:(3,1),13:(4,1)}
        for p,(l,w) in expected.items():
            c=self.e.calculate(s,COORD_TEXT,p)
            self.assertEqual((c.L,c.W),(l,w))
            self.assertEqual(self.e.reverse(s,COORD_TEXT,c),p)
        for p in (2,3,4,5,6,8,9,10,12):
            self.err("ADDRESS_NOT_ALIGNED",self.e.calculate,s,COORD_TEXT,p)
        self.err("ADDRESS_OUT_OF_RANGE",self.e.calculate,s,COORD_TEXT,s.size)
    def test_utf16_both_endian(self):
        for fmt,enc in (("utf16le","utf-16-le"),("utf16be","utf-16-be")):
            s=self.snapshot(fmt,"A😀\r\n中".encode(enc))
            for p,l,w in ((0,1,1),(2,1,2),(10,2,1)):
                c=self.e.calculate(s,COORD_TEXT,p)
                self.assertEqual((c.L,c.W),(l,w))
                self.assertEqual(self.e.reverse(s,COORD_TEXT,c),p)
            self.err("ADDRESS_NOT_ALIGNED",self.e.calculate,s,COORD_TEXT,4)
    def test_invalid_encoding(self):
        for b in (b"a\xff",b"\xc0\x80",b"\xed\xa0\x80",b"\xf4\x90\x80\x80",b"\xe2\x82"):
            self.err("DECODE_ERROR",self.e.calculate,self.snapshot("utf8",b),COORD_TEXT,0)
        self.err("DECODE_ERROR",self.e.calculate,self.snapshot("utf16le",b"\x00\xd8"),COORD_TEXT,0)
    def test_fixed_high_offset(self):
        s=Snapshot("S","F","v1","blocks@1.0.0",16*1024**3)
        p=8*1024**3+126
        c=self.e.calculate(s,COORD_FIXED,p)
        self.assertEqual((c.L,c.W),(p//128+1,64))
        self.assertEqual(self.e.reverse(s,COORD_FIXED,c),p)
        self.err("ADDRESS_NOT_ALIGNED",self.e.calculate,s,COORD_FIXED,p+1)
        self.err("COORDINATE_OUT_OF_RANGE",self.e.reverse,s,COORD_FIXED,replace(c,L=U64))
        self.err("COORDINATE_OUT_OF_RANGE",self.e.reverse,s,COORD_FIXED,replace(c,W=65))
    def test_revision_and_resource(self):
        s=self.snapshot("utf8",b"abc")
        c=self.e.calculate(s,COORD_TEXT,1)
        self.err("REVISION_CHANGED",self.e.reverse,s,COORD_TEXT,replace(c,V="v0"))
        self.err("OUTPUT_SCHEMA_INVALID",self.e.reverse,s,COORD_TEXT,replace(c,F="other"))
    def test_empty_newline_only_and_range(self):
        s=self.snapshot("utf8",b"")
        self.err("ADDRESS_OUT_OF_RANGE",self.e.calculate,s,COORD_TEXT,0)
        s=self.snapshot("utf8",b"\r\n")
        self.err("ADDRESS_NOT_ALIGNED",self.e.calculate,s,COORD_TEXT,0)
        self.err("COORDINATE_OUT_OF_RANGE",self.e.reverse,s,COORD_TEXT,Coordinate("S","F",1,1,"v1"))
if __name__=="__main__":
    unittest.main()
