"""Explicit-input, dependency-free bounded output view. No network, discovery or hooks."""
import argparse, hashlib, json, os, re, secrets, stat, sys, unicodedata
from pathlib import PurePosixPath
MAX_INPUT=1_000_000
MAX_VIEW=8192
MAX_RETRIEVE=32768
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
DIGEST=re.compile(r"[a-f0-9]{64}\Z")
SENSITIVE=re.compile(r"(?i)(?:\b(?:password|passwd|secret|api[_ -]?key|credential|authorization|access[_ -]?token)\s*[:=]|\bbearer\s+[A-Za-z0-9._-]+|\b(?:sk-|gh[pousr]_)[A-Za-z0-9_-]{12,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:^|[/\\])(?:\.env|auth\.json|\.codex)(?:$|[/\\]))")
FAIL=re.compile(r"(?i)\b(?:error|fail(?:ed|ure)?|assertion|security|vulnerability|traceback|fatal|panic|denied|unauthorized)\b")
# Extra conservative visibility guard for Persian logs. This is not a language
# classifier, success detector, or security boundary. Normalize only the search
# copy; DIRECT and stored/restored output still use the original bytes.
FAIL_FA = re.compile(
    r"(?<!\w)(?:خطا(?:ی|ها|های)?|خطأ|ارور|نا[ \t]*موفق(?:ی)?|شکست(?:ه)?|"
    r"رد[ \t]+(?:شد(?:ه)?|گردید)|عدم[ \t]+(?:موفقیت|دسترسی)|"
    r"آسیب[ \t]*پذیری|نا[ \t]*امن|امنیت|ممنوع)(?!\w)"
)
_FA_MARKER_MAP = str.maketrans({"ي": "ی", "ى": "ی", "ك": "ک", "\u200c": " ", "\u200d": " "})
def failure_marker(s):
    if FAIL.search(s):
        return True
    check = unicodedata.normalize("NFKC", s).translate(_FA_MARKER_MAP)
    check = re.sub(r"[\u064b-\u065f\u0670]", "", check)
    return bool(FAIL_FA.search(check))
MARKER=".atia-view-v1"
class Hold(Exception): pass
def digest(data): return hashlib.sha256(data).hexdigest()
def validate_project(project):
    if not ID.fullmatch(project): raise Hold("invalid-project")
def validate_classification(classification, authorized):
    if authorized is not True or classification not in {"synthetic","public-approved"}: raise Hold("scope-or-classification")
def parse_text(raw):
    if len(raw)>MAX_INPUT: raise Hold("input-limit")
    try: s=raw.decode("utf-8","strict")
    except UnicodeError: raise Hold("binary-or-invalid-utf8") from None
    if any(ord(c)<32 and c not in "\r\n\t" or 127<=ord(c)<160 for c in s): raise Hold("binary-or-control")
    if SENSITIVE.search(s): raise Hold("sensitive-pattern")
    return s
def structured(s):
    t=s.lstrip()
    if t.startswith(("{","[","<","diff --git","---\n","---\r\n","```")): return True
    if re.search(r"(?m)^\s*(?:def |class |import |export |SELECT |CREATE |[A-Za-z_][\w.-]*\s*:\s+)",s): return True
    return False
def open_absolute_parent(path, create=False):
    if not isinstance(path,str) or not path.startswith("/") or path.startswith("//"): raise Hold("absolute-store-required")
    parts=path.split("/")[1:]
    if len(parts)<2 or any(not x or x in {".","..",".codex",".git",".env","auth.json"} or any(ord(c)<32 for c in x) for x in parts):
        raise Hold("unsafe-store-path")
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    fd=os.open("/",flags)
    try:
        for p in parts[:-1]:
            nxt=os.open(p,flags,dir_fd=fd);os.close(fd);fd=nxt
        if create: os.mkdir(parts[-1],0o700,dir_fd=fd)
        nxt=os.open(parts[-1],flags,dir_fd=fd)
    finally:os.close(fd)
    st=os.fstat(nxt)
    if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
        os.close(nxt);raise Hold("store-owner-mode")
    return nxt
def read_file(fd,name,limit):
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    f=os.open(name,flags,dir_fd=fd)
    try:
        st=os.fstat(f)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or st.st_size>limit: raise Hold("unsafe-object")
        chunks=[];count=0
        while True:
            b=os.read(f,min(65536,limit+1-count))
            if not b: break
            chunks.append(b);count+=len(b)
            if count>limit:raise Hold("object-limit")
        return b"".join(chunks)
    finally:os.close(f)
def write_new(fd,name,data):
    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    try:
        with os.fdopen(f,"wb") as w:w.write(data);w.flush();os.fsync(w.fileno())
    except BaseException:
        os.unlink(name,dir_fd=fd);raise
def marker(project): return ("atia-output-view/v1:"+project+"\n").encode()
def init_store(path,project):
    validate_project(project);fd=open_absolute_parent(path,True)
    try:write_new(fd,MARKER,marker(project));os.fsync(fd)
    finally:os.close(fd)
def open_store(path,project):
    validate_project(project);fd=open_absolute_parent(path)
    try:
        if read_file(fd,MARKER,256)!=marker(project):raise Hold("store-project-mismatch")
        return fd
    except BaseException:os.close(fd);raise
def put(fd,raw):
    name=digest(raw)+".blob"
    try: current=read_file(fd,name,MAX_INPUT)
    except FileNotFoundError:
        tmp=".tmp-"+secrets.token_hex(12)
        write_new(fd,tmp,raw)
        try:
            if read_file(fd,tmp,MAX_INPUT)!=raw:raise Hold("store-readback")
            try:os.link(tmp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
            except FileExistsError:pass
        finally:os.unlink(tmp,dir_fd=fd)
        os.fsync(fd)
        current=read_file(fd,name,MAX_INPUT)
    if current!=raw or digest(current)!=name[:-5]:raise Hold("store-integrity")
    return name[:-5]
def get(fd,ident):
    if not DIGEST.fullmatch(ident):raise Hold("invalid-digest")
    raw=read_file(fd,ident+".blob",MAX_INPUT)
    if digest(raw)!=ident:raise Hold("tamper")
    parse_text(raw)
    return raw
def view(raw,kind,classification,authorized,outcome,fd=None):
    validate_classification(classification,authorized)
    if kind not in {"log","structured","code","mandatory-context","security","test","unknown"}:raise Hold("unknown-kind")
    if kind=="unknown":raise Hold("unknown-kind")
    s=parse_text(raw)
    if kind!="log" or outcome!="success" or structured(s) or failure_marker(s) or len(raw)<8192:
        return "DIRECT",raw
    lines=s.splitlines()
    if len(lines)<12 or any(len(x.encode())>1024 for x in lines):return "DIRECT",raw
    ident=digest(raw)
    payload={"schema":"atia-output-view/v1","state":"COMPACT","digest":ident,"bytes":len(raw),"lines":len(lines),"head":lines[:5],"tail":lines[-5:],"note":"Exact original stored; retrieve bounded lines by digest."}
    summary=(json.dumps(payload,ensure_ascii=False,separators=(",",":"))+"\n").encode()
    if len(summary)>MAX_VIEW or len(summary)>=len(raw):return "DIRECT",raw
    if fd is None:raise Hold("explicit-store-required")
    if put(fd,raw)!=ident:raise Hold("store-integrity")
    return "COMPACT",summary
def retrieve(fd,ident,start,end):
    if type(start)!=int or type(end)!=int or not 1<=start<=end or end-start>=100:raise Hold("range-limit")
    lines=get(fd,ident).splitlines(keepends=True)
    if end>len(lines):raise Hold("range-outside")
    out=b"".join(lines[start-1:end])
    if len(out)>MAX_RETRIEVE:raise Hold("retrieval-byte-limit")
    return out
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="command",required=True)
    for name in ("init","view","retrieve","restore"):
        q=sub.add_parser(name);q.add_argument("--project",required=True);q.add_argument("--store",required=True)
        q.add_argument("--classification",choices=["synthetic","public-approved","private","unknown"],required=True);q.add_argument("--authorized",action="store_true")
        if name=="view":
            q.add_argument("--kind",required=True,choices=["log","structured","code","mandatory-context","security","test","unknown"]);q.add_argument("--outcome",required=True,choices=["success","failure","unknown"])
        if name in {"retrieve","restore"}:q.add_argument("--digest",required=True)
        if name=="retrieve":q.add_argument("--start",type=int,required=True);q.add_argument("--end",type=int,required=True)
    a=p.parse_args(argv);fd=None
    try:
        validate_project(a.project);validate_classification(a.classification,a.authorized)
        if a.command=="init":init_store(a.store,a.project);state,out="INITIALIZED",b""
        else:
            fd=open_store(a.store,a.project)
            if a.command=="view":state,out=view(sys.stdin.buffer.read(MAX_INPUT+1),a.kind,a.classification,a.authorized,a.outcome,fd)
            elif a.command=="retrieve":state,out="RETRIEVED",retrieve(fd,a.digest,a.start,a.end)
            else:state,out="RESTORED",get(fd,a.digest)
        sys.stdout.buffer.write(out);print(json.dumps({"state":state,"bytes":len(out)}),file=sys.stderr);return 0
    except (Hold,OSError) as e:
        print(json.dumps({"state":"HOLD","reason":str(e) if isinstance(e,Hold) else "filesystem-error"}),file=sys.stderr);return 2
    finally:
        if fd is not None:os.close(fd)
if __name__=="__main__":raise SystemExit(main())
