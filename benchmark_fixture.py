"""Synthetic mechanism benchmark; not model/token measurements."""
import json,tempfile,os
from atia_bounded_output_view import init_store,open_store,view,retrieve,get
RAW=b"".join((f"INFO record {i:05d} completed; duration=4ms"+(" CANARY-CENTER" if i==3210 else " CANARY-END" if i==6000 else "")+"\n").encode() for i in range(1,6001))
with tempfile.TemporaryDirectory() as t:
 p=t+"/store";init_store(p,"synthetic-bench");fd=open_store(p,"synthetic-bench")
 try:
  state,out=view(RAW,"log","synthetic",True,"success",fd);meta=json.loads(out);d=meta["digest"]
  assert state=="COMPACT" and get(fd,d)==RAW
  assert b"CANARY-CENTER" in retrieve(fd,d,3210,3210) and b"CANARY-END" in retrieve(fd,d,6000,6000)
  print(json.dumps({"state":"SYNTHETIC_MECHANISM_PASS","raw_bytes":len(RAW),"visible_bytes":len(out),"visible_byte_reduction_pct":round(100*(1-len(out)/len(RAW)),2),"exact_original":True,"canaries":"2/2","sha256":d,"model_tokens":"NOT_RUN"},indent=2))
 finally:os.close(fd)
