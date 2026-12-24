#
# Created by Qwanwin
#

import sys,zipfile
apk=sys.argv[1]; z=zipfile.ZipFile(apk); names=set(z.namelist())
assert "AndroidManifest.xml" in names
assert any(n.endswith("/libqpair.so") for n in names)
magic=bytes((0x93,0x2d,0xc7,0x51))
assets=[n for n in names if n.startswith("assets/") and not n.endswith("/")]
blobs=[n for n in assets if z.read(n).startswith(magic)]
assert len(blobs)==1, f"expected one authenticated blob, found {blobs}"
assert blobs[0].count("/") == 2 and "qp" not in blobs[0].lower()
assert not any(n.startswith("assets/qpair/") for n in names)
dex=b"".join(z.read(n) for n in names if n.endswith(".dex"))
assert b"QpairRunner" in dex, "VM invoke stub missing (tamper would not fail closed)"
assert b"Qpair" in dex
print("tamper structure ok: one authenticated blob/config/native/dex bound; legacy layout absent")
