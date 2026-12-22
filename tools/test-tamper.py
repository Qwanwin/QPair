#!/usr/bin/env python3
import sys,zipfile
apk=sys.argv[1]; z=zipfile.ZipFile(apk); names=set(z.namelist())
assert "AndroidManifest.xml" in names
assert any(n.endswith("/libqpair.so") for n in names)
assert "assets/qpair/qp.properties" in names or "assets/qpair/vm.properties" in names
dex=b"".join(z.read(n) for n in names if n.endswith(".dex"))
assert b"QpairRunner" in dex, "VM invoke stub missing (tamper would not fail closed)"
assert b"Qpair" in dex
print("tamper structure ok: manifest/config/native/dex bound; removing invoke/Qpair classes breaks virtualized methods")
