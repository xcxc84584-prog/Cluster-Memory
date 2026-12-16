"""Build internal x64 preview from a pinned setup-python installation and native outputs."""
from pathlib import Path
from importlib.metadata import distributions
import hashlib
import json
import os
import re
import stat
import shutil
import subprocess
import sys
import zipfile

ROOT=Path(__file__).resolve().parents[1]
NAME="ClusterMemory-0.3.4-trusted-local-unsigned-win-x64"
NATIVE={"C":["c_locator"],"F":["f_native","f_index","f_scan","f_parallel_scan","f_pool_scan"],"G":["native","gf_pipe"]}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def bundle(source,out):
    entries={}
    total=0
    for file in sorted(source.rglob("*")):
        info=file.lstat()
        if file.is_symlink() or getattr(info,"st_file_attributes",0)&0x400:
            raise ValueError("Unexpected package link or reparse point")
        if stat.S_ISDIR(info.st_mode):continue
        name=file.relative_to(source).as_posix()
        if not stat.S_ISREG(info.st_mode) or file.suffix.lower() in (".key",".db",".sqlite3",".pem",".pfx",".env") or file.name=="session.json" or name.casefold()=="bundle.json":
            raise ValueError("Unexpected package input")
        total+=info.st_size
        if len(entries)>=99999 or total>512*1024**2:raise ValueError("Package bounds exceeded")
        entries[name]=file_sha(file)
    manifest=dict(schema="cm-portable/1",channel="unsigned-preview",arch="win-x64",
                  commit=os.environ["GITHUB_SHA"],files=entries)
    # Never publish a partially written or unverified archive. Keep the
    # staging file in the same directory; do not overwrite an existing output.
    import tempfile
    fd,tmp=tempfile.mkstemp(prefix=".cm-package-",suffix=".tmp",dir=out.parent)
    os.close(fd)
    staged=Path(tmp)
    try:
        with zipfile.ZipFile(staged,"w") as z:
            for name in entries:
                info=zipfile.ZipInfo(name)
                info.compress_type=zipfile.ZIP_DEFLATED
                with (source/name).open("rb") as src,z.open(info,"w") as dst:
                    shutil.copyfileobj(src,dst,length=1024*1024)
            z.writestr(zipfile.ZipInfo("bundle.json"),json.dumps(manifest,sort_keys=True).encode(),
                       compress_type=zipfile.ZIP_DEFLATED,compresslevel=6)
        verify(staged)
        digest=file_sha(staged)
        # Hard link creates the final name only if it is absent, without a
        # check-then-replace race. Unsupported filesystems fail closed.
        os.link(staged,out)
        (out.parent/"SHA256SUMS").write_text(digest+"  "+out.name+"\n",encoding="ascii")
    finally:
        staged.unlink(missing_ok=True)

def _unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("Duplicate manifest key")
        result[key]=value
    return result

# Windows path semantics, including DOS device names with extensions.
_DEVICE=re.compile(r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³])$",re.I)
_INVALID=re.compile(r'[<>:"\\|?*\x00-\x1f]')

def _check_archive_paths(infos):
    files=set()
    spellings={}
    for entry in infos:
        name=entry.filename
        if entry.orig_filename!=name or entry.is_dir():
            raise ValueError("Unsafe archive entry")
        mode=stat.S_IFMT(entry.external_attr >> 16)
        if mode not in (0,stat.S_IFREG) or entry.external_attr & 0x410:
            raise ValueError("Non-regular archive entry")
        parts=name.split("/")
        for part in parts:
            if (part in ("",".","..") or part.endswith((" ",".")) or _INVALID.search(part)
                or _DEVICE.fullmatch(part.split(".")[0].rstrip(" "))):
                raise ValueError("Unsafe Windows archive path")
        for i in range(1,len(parts)+1):
            prefix="/".join(parts[:i])
            folded=prefix.casefold()
            if folded in spellings and spellings[folded]!=prefix:
                raise ValueError("Case-insensitive archive collision")
            spellings[folded]=prefix
            if i<len(parts) and folded in files:
                raise ValueError("File/directory archive collision")
        folded=name.casefold()
        if folded in files:
            raise ValueError("Duplicate archive path")
        files.add(folded)
    for name in files:
        parts=name.split("/")
        if any("/".join(parts[:i]) in files for i in range(1,len(parts))):
            raise ValueError("File/directory archive collision")

def verify(path):
    with zipfile.ZipFile(path) as z:
        infos=z.infolist()
        if len(infos)>100000 or sum(x.file_size for x in infos)>512*1024**2:
            raise ValueError("Invalid archive bounds")
        _check_archive_paths(infos)
        names=set(z.namelist())
        if "bundle.json" not in names or z.getinfo("bundle.json").file_size>16*1024**2:
            raise ValueError("Missing or oversized manifest")
        manifest=json.loads(z.read("bundle.json"),object_pairs_hook=_unique_object)
        if (not isinstance(manifest,dict) or set(manifest)!={"schema","channel","arch","commit","files"}
            or manifest["arch"]!="win-x64" or manifest["channel"]!="unsigned-preview"
            or manifest["schema"]!="cm-portable/1" or not isinstance(manifest["commit"],str)
            or not re.fullmatch("[a-f0-9]{40}",manifest["commit"])
            or not isinstance(manifest["files"],dict) or "bundle.json" in manifest["files"]
            or names!=(set(manifest["files"])|{"bundle.json"})):
            raise ValueError("Unexpected bundle identity")
        for name,digest in manifest["files"].items():
            if not isinstance(digest,str) or not re.fullmatch("[a-f0-9]{64}",digest):
                raise ValueError("Invalid bundle digest")
            with z.open(name) as stream:
                if hashlib.file_digest(stream,"sha256").hexdigest()!=digest:
                    raise ValueError("Bundle integrity error")
        return manifest


def build():
    if sys.platform!="win32" or sys.version_info[:3]!=(3,11,9) or sys.maxsize<=2**32:
        raise RuntimeError("Requires Windows CPython 3.11.9 x64")
    base=ROOT/"build"/"preview"
    app=base/"app"
    rt=base/"runtime"
    rt.mkdir(parents=True)
    prefix=Path(sys.base_prefix)
    for name in ("python.exe","python311.dll","python3.dll","vcruntime140.dll","vcruntime140_1.dll","LICENSE.txt"):
        shutil.copy2(prefix/name,rt/name)
    for folder in ("DLLs","Lib"):
        shutil.copytree(prefix/folder,rt/folder,ignore=shutil.ignore_patterns("site-packages","__pycache__","test","tests","idlelib","ensurepip","turtle*","*.pyc","*.pdb"))
    # Pinned CPython distribution includes the Tcl/Tk runtime and licenses.
    for name in ("tcl8.6/init.tcl","tk8.6/tk.tcl"):
        if not (prefix/"tcl"/name).is_file():raise RuntimeError("Pinned Python Tcl/Tk runtime missing")
    shutil.copytree(prefix/"tcl",rt/"tcl",ignore=shutil.ignore_patterns("__pycache__","demos","*.pyc","*.pdb"))
    if not (rt/"DLLs"/"_tkinter.pyd").is_file():raise RuntimeError("Pinned Python Tk extension missing")
    site=rt/"Lib"/"site-packages"
    subprocess.run([sys.executable,"-m","pip","install","--only-binary=:all:","--no-compile","--target",str(site),
                    "cryptography==46.0.5","cffi==2.0.0","pycparser==2.23"],check=True)
    (rt/"python311._pth").write_text(".\nDLLs\nLib\nLib/site-packages\n../app\n",encoding="ascii")
    for name in subprocess.check_output(["git","ls-files"],cwd=ROOT,text=True,encoding="utf8").splitlines():
        path=Path(name)
        if not (len(path.parts)==1 or path.parts[0] in ("maincore","linker","plugins")):continue
        if path.suffix not in (".py",".json") and not name.startswith("plugins/UI/dist/"):continue
        if path.name.startswith("test_"):continue
        dest=app/path
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(ROOT/path,dest)
    for plugin,libs in NATIVE.items():
        for lib in libs:
            part=Path("plugins")/plugin/"native"/("cm_"+lib+".dll")
            (app/part).parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(ROOT/part,app/part)
    for name in ("cm.exe","ClusterMemory.exe","OwnerReview.exe"):
        shutil.copy2(ROOT/"build"/name,base/name)
    packages=[dict(name=d.name,version=d.version) for d in distributions(path=[str(site)])]
    packages.append(dict(name="CPython",version="3.11.9"))
    import tkinter
    packages.append(dict(name="Tcl",version=str(tkinter.Tcl().eval("info patchlevel"))))
    packages.append(dict(name="Tk",version=str(tkinter.TkVersion),version_note="API major.minor from pinned CPython distribution"))
    (base/"SBOM.json").write_text(json.dumps(sorted(packages,key=lambda d:d["name"]),indent=2))
    shutil.copy2(ROOT/"docs"/"LOCAL-WEB.md",base/"README.md")
    out=ROOT/"build"/(NAME+".zip")
    bundle(base,out)

if __name__=="__main__":build()

