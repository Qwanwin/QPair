#
# Created by Qwanwin
#

import subprocess,sys,zipfile
apk=sys.argv[1]
bad=[b"supabase",b"qpair_get_key",b"KeyImport",b"VMRunner",b"/workspaces",b"runtime/src"]
z=zipfile.ZipFile(apk); names=z.namelist()
for n in names:
 if any(x in n.lower() for x in ["keyimport","license","supabase","token"]): raise SystemExit(f"visible name leak: {n}")
libs=[n for n in names if n.endswith("/libqpair.so")]
assert libs, "libqpair.so missing"
magic=bytes((0x93,0x2d,0xc7,0x51))
blobs=[n for n in names if n.startswith("assets/") and z.read(n).startswith(magic)]
assert len(blobs)==1, f"expected one authenticated asset blob, found {blobs}"
assert blobs[0].count("/") == 2 and "qp" not in blobs[0].lower()
assert not any(n.startswith("assets/qpair/") for n in names)
for n in libs:
 data=z.read(n); low=data.lower()
 for b in bad:
  if b.lower() in low: raise SystemExit(f"string leak {b} in {n}")
print("native audit ok",libs)
