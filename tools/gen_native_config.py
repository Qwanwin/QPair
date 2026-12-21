#!/usr/bin/env python3
"""Bake the Supabase link into the native lib, hidden.

Reads QPAIR_SUPABASE_URL + QPAIR_SUPABASE_ANON_KEY (or _ANON) from the
build environment (GitHub Actions secrets in CI, shell env locally) and
writes build/generated/qpair_config.h with the values XOR-encoded as byte
arrays. The generated header is gitignored and must never be committed;
the plaintext URL/key must never appear in the repo, the jar or logs.

Usage: gen_native_config.py <output-header>
"""
import os
import secrets
import sys

RPC_PATH = "/rest/v1/rpc/qpair_get_key"


def encode(data: bytes, seed: int) -> list[int]:
    # Must match decode() in runtime/src/main/cpp/qpair_native.cpp
    return [b ^ ((seed ^ (i * 167 + 41)) & 0xFF) for i, b in enumerate(data)]


def array(name: str, data: bytes, seed: int) -> str:
    enc = encode(data, seed)
    body = ",".join(str(x) for x in enc) if enc else "0"
    return (f"static const unsigned char {name}[] = {{{body}}};\n"
            f"static const unsigned int {name}_LEN = {len(data)};\n")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: gen_native_config.py <output-header>", file=sys.stderr)
        return 2
    url = os.environ.get("QPAIR_SUPABASE_URL", "").strip().rstrip("/")
    anon = (os.environ.get("QPAIR_SUPABASE_ANON_KEY", "")
            or os.environ.get("QPAIR_SUPABASE_ANON", "")).strip()
    if url and not url.startswith("https://"):
        print("QPAIR_SUPABASE_URL must start with https://", file=sys.stderr)
        return 1
    if bool(url) != bool(anon):
        print("set both QPAIR_SUPABASE_URL and QPAIR_SUPABASE_ANON_KEY", file=sys.stderr)
        return 1
    seed = secrets.randbelow(256)
    out = sys.argv[1]
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        f.write("// GENERATED at build time from secrets - DO NOT COMMIT\n")
        f.write("#pragma once\n")
        f.write(f"static const unsigned int QPAIR_SEED = {seed};\n")
        f.write(array("QPAIR_URL_ENC", url.encode(), seed))
        f.write(array("QPAIR_ANON_ENC", anon.encode(), seed))
        f.write(array("QPAIR_RPC_ENC", RPC_PATH.encode(), seed))
    # Never print the values themselves.
    print(f"native config: supabaseConfigured={bool(url and anon)}")
    if not url:
        print("WARNING: QPAIR_SUPABASE_URL/QPAIR_SUPABASE_ANON_KEY not set; "
              "native lib built without a Supabase link. Set the GitHub "
              "secrets and re-run CI to bake the real link.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
