"""Deterministic synthetic multilingual algorithm benchmark.

Run from the repository: python -B benchmark_multilingual_fixture.py
Uses the real view/get/retrieve code with an in-memory storage adapter only.
No real agent sessions, credentials, native hooks, model calls, or file writes.
Known-line paired totals include visible compact output, two retrieval outputs,
illustrative command strings and diagnostic JSON; not message framing or billed tokens.
Unknown-location whole restore overhead is a separate lower bound (view + raw).
The Unicode regex token count is a lexical proxy, not tiktoken or model tokens.
"""
import hashlib, json, re
import atia_bounded_output_view as a

def count(data):
    return len(re.findall(r"\w+|[^\w\s]",data.decode("utf-8"),re.UNICODE))
def log(prefix, size, canaries):
    return "".join(f"{prefix} {i:04d}  duration=7ms"+(" "+canaries[i] if i in canaries else "")+"\n" for i in range(1,size+1)).encode()
def run():
    original_put,original_read=a.put,a.read_file
    blobs={}
    def put(fd,raw):
        name=a.digest(raw);blobs[name+".blob"]=raw;return name
    def read_file(fd,name,limit):
        raw=blobs[name]
        if len(raw)>limit: raise a.Hold("object-limit")
        return raw
    a.put,a.read_file=put,read_file
    try:
        cases=[
        ("en-ci",log("INFO pipeline completed job",1200,{467:"evidence_467",1007:"evidence_1007"}),[467,1007]),
        ("fa-log",log("اطلاع پردازش صفحه انجام شد",900,{418:"شناسه_۴۱۸",732:"مقدار_۷۳۲"}),[418,732]),
        ("mixed-retrieval",log("INFO استخراج رکورد completed",600,{251:"scope_251",539:"scope_539"}),[251,539])]
        results=[]
        for label,raw,known in cases:
            state,view=a.view(raw,"log","synthetic",True,"success",0)
            assert state=="COMPACT"
            d=json.loads(view)["digest"]
            got=a.get(0,d)
            retrieved=[a.retrieve(0,d,k,k) for k in known]
            assert all(r==raw.splitlines(keepends=True)[i-1] for i,r in zip(known,retrieved))
            assert got==raw and d==hashlib.sha256(raw).hexdigest()
            assert a.view(raw,"log","synthetic",True,"success",0)==(state,view)
            cmds=[f"atia retrieve --digest {d} --start {i} --end {i}".encode() for i in known]
            diag=[json.dumps({"state":"COMPACT","bytes":len(view)}).encode()]+[json.dumps({"state":"RETRIEVED","bytes":len(r)}).encode() for r in retrieved]
            results.append(dict(case=label,source_sha256=d,bytes_baseline=len(raw),bytes_view=len(view),
                bytes_known_pair=len(view)+sum(map(len,retrieved+cmds+diag)),lexical_baseline=count(raw),
                lexical_known_pair=count(view)+sum(map(count,retrieved+cmds+diag)),
                bytes_restore_lower_bound=len(view)+len(got),exact_retrieval=len(retrieved),exact_restore=True))
        terms=["خطا","ناموفق","شکست","خطای پردازش","رد شد"]
        for term in terms:
            raw=log("اطلاع اجرای آزمایشی",600,{300:term})
            assert a.view(raw,"log","synthetic",True,"success",0)==("DIRECT",raw),term
            assert a.view(raw,"log","synthetic",True,"failure",0)==("DIRECT",raw),term
        print(json.dumps({"scope":"synthetic/in-memory storage","cases":results,
            "persian_mislabel_guard":len(terms),"provider_tokens":"UNKNOWN"},ensure_ascii=False,indent=2))
    finally:
        a.put,a.read_file=original_put,original_read
if __name__=="__main__":run()
