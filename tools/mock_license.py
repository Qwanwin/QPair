#!/usr/bin/env python3
"""Local mock of the Supabase qpair_get_key_v3 RPC, for VM/emulator tests.

Implements the exact wire protocol of supabase/schema.sql (device-bound
HMAC wrapping) with one in-memory license, so CI can test the full
pack -> install -> activate -> run flow without a real Supabase project
or any production secret.

Environment:
  QPAIR_MOCK_APP_ID     expected p_app_id
  QPAIR_MOCK_LICENSE    expected license key
  QPAIR_MOCK_KEY_B64    server key share printed by the packer
  QPAIR_MOCK_PORT       listen port (default 8765)

The Android emulator reaches this server on the host via 10.0.2.2;
build/VM tests use 127.0.0.1 / 10.0.2.2. Never use this in production.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_ID = os.environ.get("QPAIR_MOCK_APP_ID", "")
LICENSE = os.environ.get("QPAIR_MOCK_LICENSE", "")
EXPECTED_SIG = os.environ.get("QPAIR_MOCK_EXPECTED_SIG_HASH", "").lower()
KEY_B64 = os.environ.get("QPAIR_MOCK_KEY_B64", "")
PORT = int(os.environ.get("QPAIR_MOCK_PORT", "8765"))
DEVICES: set[str] = set()
USED: dict = {}
REQS: dict = {}


def wrap(app_id, license_key, device_id, share, challenge=""):
    nonce = secrets.token_bytes(16)
    derive = hmac.new(license_key.encode(), f"{app_id}|{device_id}".encode(), hashlib.sha256).digest()
    stream = hmac.new(derive, nonce + bytes([0]), hashlib.sha256).digest()
    wrapped = bytes(a ^ b for a, b in zip(share, stream))
    now = datetime.now(timezone.utc)
    day_end = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    key_id = "qp-" + now.strftime("%Y%m%d") + "-v1"
    server_time = int(now.timestamp()); expires_at = int(day_end.timestamp()); grace_until = expires_at + 172800
    program = b""
    pf = os.environ.get("QPAIR_MOCK_PROGRAM_FILE", "")
    if pf and os.path.exists(pf): program = open(pf, "rb").read()
    elif os.environ.get("QPAIR_MOCK_PROGRAM_B64"): program = base64.b64decode(os.environ["QPAIR_MOCK_PROGRAM_B64"])
    pnonce = secrets.token_bytes(16); pwrap = b""
    if program:
        st = b"".join(hmac.new(derive, pnonce + i.to_bytes(4, "big"), hashlib.sha256).digest() for i in range((len(program)+31)//32))
        pwrap = bytes(a ^ b for a, b in zip(program, st))
    phash = hashlib.sha256(program).hexdigest() if program else ""
    wb = base64.b64encode(wrapped).decode()
    canon = "|".join([challenge, key_id, str(server_time), str(expires_at), str(grace_until), phash, wb])
    sig = base64.b64encode(hmac.new(derive, canon.encode(), hashlib.sha256).digest()).decode()
    return {"wrapped_key_b64": wb, "nonce_b64": base64.b64encode(nonce).decode(), "expires_at": expires_at, "challenge": challenge, "key_id": key_id, "server_time": server_time, "grace_until": grace_until, "program_hash": phash, "wrapped_program_b64": base64.b64encode(pwrap).decode() if program else "", "program_nonce_b64": base64.b64encode(pnonce).decode() if program else "", "sig_b64": sig, "c": challenge, "k": key_id, "t": server_time, "e": expires_at, "g": grace_until, "ph": phash, "wp": base64.b64encode(pwrap).decode() if program else "", "pn": base64.b64encode(pnonce).decode() if program else "", "s": sig}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # keep CI logs readable, no secrets
        print("mock-license:", fmt % args, flush=True)

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._json(200, {"ok": True, "devices": len(DEVICES)})
        else:
            self._json(404, {"message": "not found"})

    def do_POST(self):
        if self.path != "/rest/v1/rpc/qpair_get_key_v3":
            self._json(404, {"message": "unknown rpc"})
            return
        length=min(int(self.headers.get("Content-Length","0") or 0),65536)
        try:
            req = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._json(400, {"message": "bad json"})
            return
        if not self.headers.get("apikey"):
            self._json(401, {"message": "missing apikey"})
            return
        app_id = req.get("p_app_id", "")
        license_key = req.get("p_license_key", "")
        device_id = req.get("p_device_id", "")
        sig=req.get("p_sig_hash","")
        build=req.get("p_build_hash","")
        if len(device_id)<16 or len(device_id)>128:
            self._json(401,{"message":"invalid license"}); return
        for h in (sig,build):
            if h and (len(h)!=64 or any(c not in "0123456789abcdef" for c in h.lower())):
                self._json(401,{"message":"invalid license"}); return
        if EXPECTED_SIG and sig.lower() != EXPECTED_SIG:
            self._json(401, {"message": "invalid license"})
            return
        if app_id != APP_ID or not hmac.compare_digest(license_key, LICENSE):
            self._json(401, {"message": "invalid license"})
            return
        challenge = str(body.get("p_c") or body.get("p_challenge") or "")
        if len(challenge) < 16:
            self._json(400, {"message": "challenge required"}); return
        now = time.time()
        for k in [k for k,v in USED.items() if now-v >= 300]: del USED[k]
        if challenge in USED:
            self._json(409, {"message": "challenge replay"}); return
        USED[challenge] = now
        qk = license_key + "|" + device_id
        REQS[qk] = [t for t in REQS.get(qk, []) if now-t < 3600] + [now]
        if len(REQS[qk]) > 60:
            self._json(429, {"message": "quota exceeded"}); return
        share = base64.b64decode(KEY_B64)
        if len(share) != 32:
            self._json(500, {"message": "mock key misconfigured"})
            return
        DEVICES.add(hashlib.sha256(device_id.encode()).hexdigest())
        print(f"mock-license: activated app={app_id} "
              f"platform={req.get('p_platform', '')} devices={len(DEVICES)}",
              flush=True)
        self._json(200, wrap(app_id, license_key, device_id, share, challenge))


if __name__ == "__main__":
    if not APP_ID or not LICENSE or not KEY_B64:
        raise SystemExit("set QPAIR_MOCK_APP_ID, QPAIR_MOCK_LICENSE, QPAIR_MOCK_KEY_B64")
    print(f"mock-license listening on mock host:{PORT} app={APP_ID}", flush=True)
    ThreadingHTTPServer((os.environ.get("QPAIR_MOCK_HOST","127.0.0.1"),PORT), Handler).serve_forever()
