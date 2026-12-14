"""Cross-process index admission. Locks are released by the OS on process exit.
All public F index operations use these slots before opening their index DB.
"""
import os
from contextlib import contextmanager
from common import state_dir,Fault
from f_limits import GF_INDEX_SLOTS
@contextmanager
def index_slot():
    folder=state_dir()/"runtime";folder.mkdir(parents=True,exist_ok=True)
    for i in range(GF_INDEX_SLOTS):
        f=(folder/("f-index-%d.lock"%i)).open("a+b")
        try:
            if f.tell()==0:f.write(b"0");f.flush()
            f.seek(0)
            if os.name=="nt":
                import msvcrt
                msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            f.close();continue
        try:yield i
        finally:
            try:
                f.seek(0)
                if os.name=="nt":msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
                else:fcntl.flock(f.fileno(),fcntl.LOCK_UN)
            finally:f.close()
        return
    raise Fault("RUNTIME_BUSY","All F index admission slots are occupied; retry explicitly")
