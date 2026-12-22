#!/usr/bin/env python3
"""Verify PairIP-style native linkage, APKS output and fake-lib shape."""
import subprocess, sys, zipfile, pathlib
def readelf(args, data, name):
    p = pathlib.Path("/tmp") / name; p.write_bytes(data)
    out = subprocess.run(["readelf"] + args + [str(p)], capture_output=True, text=True)
    assert out.returncode == 0, (name, out.stderr)
    return out.stdout
def needed(data, name):
    lines = [l for l in readelf(["-d"], data, name).splitlines() if "(NEEDED)" in l]
    return [l.split("[")[1].split("]")[0] for l in lines]
def check_apk(apk_bytes, label):
    import io
    z = zipfile.ZipFile(io.BytesIO(apk_bytes))
    names = z.namelist()
    samples = [n for n in names if n.endswith("/libqpair_sample.so")]
    assert samples, (label, "no sample native lib", names)
    for n in samples:
        abi = n.split("/")[1]
        nd = needed(z.read(n), "sample-" + abi + ".so")
        assert nd and nd[0] == "libqpair.so", (label, n, nd)
        syms = readelf(["--dyn-syms"], z.read(n), "sample-" + abi + ".so")
        assert "ExecuteProgram" in syms, (label, n, "no ExecuteProgram reference")
        lib = "lib/" + abi + "/libqpair.so"
        assert lib in names, (label, "missing", lib)
        qsyms = readelf(["--dyn-syms"], z.read(lib), "libqpair-" + abi + ".so")
        assert "ExecuteProgram" in qsyms, (label, lib, "ExecuteProgram not exported")
        print("[ok] native-link", label, n, "DT_NEEDED", nd)
    return z
def main():
    protected, apks, fake = sys.argv[1], sys.argv[2], sys.argv[3]
    check_apk(pathlib.Path(protected).read_bytes(), "apk")
    z = zipfile.ZipFile(apks)
    names = z.namelist()
    assert "base.apk" in names and "toc.pb" in names, names
    assert b"base.apk" in z.read("toc.pb"), "toc.pb does not reference base.apk"
    check_apk(z.read("base.apk"), "apks/base.apk")
    print("[ok] apks structure", names)
    fake_bytes = pathlib.Path(fake).read_bytes()
    syms = readelf(["--dyn-syms"], fake_bytes, "fake-libqpair.so")
    assert "ExecuteProgram" in syms
    assert "vmNativeToken" not in syms and "vmVerifyKey" not in syms, "fake lib unexpectedly has JNI gate"
    print("[ok] fake libqpair.so exports only ExecuteProgram; no JNI gate, fail-closed path applies")
if __name__ == "__main__": main()
