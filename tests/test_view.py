import contextlib,json,os,pathlib,subprocess,sys,tempfile,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import atia_bounded_output_view as a
RAW=b"".join((f"INFO record {i:05d} completed; duration=4ms"+(" CANARY-CENTER" if i==3210 else " CANARY-END" if i==6000 else "")+"\n").encode() for i in range(1,6001))
class TestView(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.path=self.tmp.name+"/store";a.init_store(self.path,"demo");self.fd=a.open_store(self.path,"demo")
 def tearDown(self):os.close(self.fd);self.tmp.cleanup()
 def runview(self,raw=RAW,kind="log",classification="synthetic",auth=True,outcome="success"):
  return a.view(raw,kind,classification,auth,outcome,self.fd)
 def test_digest(self):self.assertEqual(a.digest(b"abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
 def test_long_canaries(self):
  state,out=self.runview();v=json.loads(out);self.assertEqual(state,"COMPACT");self.assertLess(len(out),8192)
  self.assertIn(b"CANARY-CENTER",a.retrieve(self.fd,v["digest"],3210,3210));self.assertIn(b"CANARY-END",a.retrieve(self.fd,v["digest"],6000,6000));self.assertEqual(a.get(self.fd,v["digest"]),RAW)
 def test_deterministic(self):self.assertEqual(self.runview(),self.runview())
 def test_structured(self):self.assertEqual(self.runview(b'{"value":1}',kind="structured"),("DIRECT",b'{"value":1}'));self.assertEqual(self.runview(b'['+b'0,'*5000+b'0]')[0],"DIRECT")
 def test_yaml_code(self):self.assertEqual(self.runview(b"key: value\n"*1000)[0],"DIRECT");self.assertEqual(self.runview(b"def f():\n    return 1\n"*1000)[0],"DIRECT")
 def test_mandatory(self):self.assertEqual(self.runview(kind="mandatory-context"),("DIRECT",RAW))
 def test_security(self):self.assertEqual(self.runview(kind="security"),("DIRECT",RAW))
 def test_failure(self):self.assertEqual(self.runview(outcome="failure"),("DIRECT",RAW));self.assertEqual(self.runview(RAW+b"\nERROR assertion failed")[0],"DIRECT")
 def test_unknown_outcome(self):self.assertEqual(self.runview(outcome="unknown"),("DIRECT",RAW))
 def test_short(self):self.assertEqual(self.runview(b"short"),("DIRECT",b"short"))
 def test_unknown_kind(self):
  with self.assertRaises(a.Hold):self.runview(kind="unknown")
 def test_private(self):
  with self.assertRaises(a.Hold):self.runview(classification="private")
 def test_unknown_class(self):
  with self.assertRaises(a.Hold):self.runview(classification="unknown")
 def test_auth(self):
  with self.assertRaises(a.Hold):self.runview(auth=False)
 def test_secret(self):
  with self.assertRaises(a.Hold):self.runview(b"INFO password=synthetic-marker")
 def test_binary(self):
  with self.assertRaises(a.Hold):self.runview(b"\xff\x00")
 def test_input_limit(self):
  with self.assertRaises(a.Hold):self.runview(b"x"*(a.MAX_INPUT+1))
 def test_range(self):
  self.runview();d=a.digest(RAW)
  for x,y in [(0,1),(1,101),(6001,6001)]:
   with self.assertRaises(a.Hold):a.retrieve(self.fd,d,x,y)
 def test_traversal(self):
  with self.assertRaises(a.Hold):a.get(self.fd,"../marker")
  with self.assertRaises(a.Hold):a.open_store(self.path+"/../store","demo")
 def test_project_mismatch(self):
  with self.assertRaises(a.Hold):a.open_store(self.path,"other")
 def test_symlink_dir(self):
  x=self.tmp.name+"/linked";os.symlink(self.path,x)
  with self.assertRaises((OSError,a.Hold)):a.open_store(x,"demo")
 def test_symlink_object(self):
  f=self.tmp.name+"/external";pathlib.Path(f).write_bytes(RAW);os.symlink(f,self.path+"/"+a.digest(RAW)+".blob")
  with self.assertRaises((OSError,a.Hold)):self.runview()
 def test_tamper(self):
  self.runview();d=a.digest(RAW);pathlib.Path(self.path+"/"+d+".blob").write_bytes(b"tampered")
  with self.assertRaises(a.Hold):a.get(self.fd,d)
 def test_no_overwrite(self):
  self.runview();d=a.digest(RAW);f=pathlib.Path(self.path+"/"+d+".blob");before=f.stat().st_ino
  self.runview();self.assertEqual(f.stat().st_ino,before)
 def test_hardlink_reject(self):
  self.runview();d=a.digest(RAW);os.link(self.path+"/"+d+".blob",self.tmp.name+"/linked-blob")
  with self.assertRaises(a.Hold):a.get(self.fd,d)
 def test_store_mode(self):
  os.chmod(self.path,0o755)
  with self.assertRaises(a.Hold):a.open_store(self.path,"demo")
 def test_cli(self):
  args=[sys.executable,"-B",str(pathlib.Path(a.__file__).resolve()),"view","--store",self.path,"--project","demo","--classification","synthetic","--authorized","--kind","log","--outcome","success"]
  r=subprocess.run(args,input=RAW,capture_output=True);self.assertEqual(r.returncode,0);d=json.loads(r.stdout)["digest"];self.assertEqual(json.loads(r.stderr)["state"],"COMPACT")
  rr=subprocess.run([sys.executable,"-B",str(pathlib.Path(a.__file__).resolve()),"restore","--store",self.path,"--project","demo","--classification","synthetic","--authorized","--digest",d],capture_output=True);self.assertEqual(rr.returncode,0);self.assertEqual(rr.stdout,RAW)
 def test_utf8(self):self.assertEqual(self.runview("سلام\n".encode()),("DIRECT","سلام\n".encode()))
 def test_no_store_for_direct(self):
  self.assertEqual(os.listdir(self.path),[a.MARKER]);self.runview(kind="code");self.assertEqual(os.listdir(self.path),[a.MARKER])
 def test_persian_error_visibility_even_if_caller_labels_success(self):
  # Insert into an omitted middle line. DIRECT is acceptable even for
  # negated/ambiguous markers; preserving evidence is more important.
  markers=("خطا","ناموفق","شکست","خطای پردازش","رد شد","خطاهای ثبت","خطاى پردازش",
           "نا‌موفق","شكست","شکست‌خورده","رد‌شد","رد شده","عدم موفقیت","عدم‌دسترسی",
           "آسیب‌پذیری","امنیت","ناامن","ممنوع","خطأ","خَطا","بدون خطا")
  for term in markers:
   with self.subTest(term=term):
    lines=RAW.splitlines(keepends=True)
    lines[3000]=("اطلاع "+term+"\n").encode()
    raw=b"".join(lines)
    self.assertEqual(self.runview(raw),( "DIRECT",raw))
    self.assertEqual(self.runview(raw,outcome="failure"),("DIRECT",raw))
  self.assertEqual(os.listdir(self.path),[a.MARKER])
 def test_clean_persian_log_retains_exact_retrieval_and_restore(self):
  raw="".join(f"اطلاع پردازش صفحه انجام شد {i:04d}"+(" نمونه_۴۱۸" if i==418 else "")+"\n" for i in range(1,901)).encode()
  state,view=self.runview(raw)
  self.assertEqual(state,"COMPACT")
  d=json.loads(view)["digest"]
  self.assertEqual(a.retrieve(self.fd,d,418,418),raw.splitlines(keepends=True)[417])
  self.assertEqual(a.get(self.fd,d),raw)
  self.assertEqual(self.runview(raw),(state,view))
if __name__=="__main__":unittest.main()
