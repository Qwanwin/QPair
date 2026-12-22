#!/usr/bin/env python3
import subprocess,sys,zipfile
apk=sys.argv[1]
bad=[b"supabase",b"qpair_get_key",b"anon",b"KeyImport",b"VMRunner",b"/workspaces",b"runtime/src"]
z=zipfile.ZipFile(apk); names=z.namelist()
for n in names:
 if any(x in n.lower() for x in ["keyimport","license","supabase","token"]): raise SystemExit(f"visible name leak: {n}")
libs=[n for n in names if n.endswith("/libqpair.so")]
assert libs, "libqpair.so missing"
assert any(n=="assets/qpair/qp.bin" for n in names) or "--server" in sys.argv, "qp.bin missing"
for n in libs:
 data=z.read(n); low=data.lower()
 for b in bad:
  if b.lower() in low: raise SystemExit(f"string leak {b} in {n}")
print("native audit ok",libs)
