#!/usr/bin/env python3
"""Local mock of pack registration and qpair_get_key_v3 for VM tests.

Implements the exact wire protocol of supabase/schema.sql (device-bound
HMAC wrapping) with in-memory registrations, so CI can test the full
pack -> install -> activate -> run flow without a real Supabase project
or any production secret.

Environment:
  QPAIR_MOCK_REG_TOKEN  optional legacy manual-registration token
  QPAIR_MOCK_ACTIVATION_SIGNING_KEY test-only PKCS#8 RSA private key (base64)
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
import subprocess
import time
import re
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REG_TOKEN = os.environ.get("QPAIR_MOCK_REG_TOKEN", "")
PUBLISHABLE_KEY = os.environ.get("QPAIR_MOCK_PUBLISHABLE_KEY",
                                 "qpair-test-anon-key-not-a-secret")
PORT = int(os.environ.get("QPAIR_MOCK_PORT", "8765"))
DEVICES: set[str] = set()
USED: dict = {}
REQS: dict = {}
REGISTRATIONS: dict = {}
PROGRAMS: dict = {}
BUILDS: dict = {}
REGISTRATION_NONCES: dict = {}
ACTIVATION_NONCES: dict = {}
BUILD_DEVICES: dict = {}
ACTIVATION_REQUESTS: dict = {}
ACTIVATION_ENABLED = True


def has_pow(build_id, package, cert, build_hash, timestamp, nonce, proof):
    preimage = (f"qpair-register-v1|{build_id}|{package}|{cert}|{build_hash}|"
                f"{timestamp}|{nonce}|{proof}").encode()
    digest = hashlib.sha256(preimage).digest()
    return digest[0] == 0 and digest[1] == 0 and digest[2] >> 4 == 0


def auto_register(req):
    try:
        build_id = req["buildId"]
        app_id = req["appId"]
        package = req["packageName"]
        cert = req["certSha256"]
        build_hash = req["buildHash"]
        share = base64.b64decode(req["serverShareB64"], validate=True)
        timestamp = req["timestamp"]
        nonce = req["nonce"]
        proof = req["proof"]
        if (not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", build_id, re.I)
                or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+", package)
                or not re.fullmatch(r"[a-f0-9]{64}", cert)
                or not re.fullmatch(r"[a-f0-9]{64}", build_hash)
                or len(share) != 32 or abs(time.time() - timestamp) > 300
                or not re.fullmatch(r"[A-Za-z0-9_-]{32}", nonce)
                or not has_pow(build_id, package, cert, build_hash, timestamp, nonce, proof)):
            raise ValueError("invalid registration")
        previous = BUILDS.get(build_id)
        if previous is not None:
            if (previous["app_id"], previous["package"], previous["cert"], previous["build"]) != (
                    app_id, package, cert, build_hash):
                raise ValueError("registration conflict")
            if (previous["key"], previous["program"], previous["program_hash"]) != (
                    req["serverShareB64"], req.get("programB64"), req.get("programHash")):
                raise ValueError("registration conflict")
            return {"registered": True, "buildId": build_id}
        if nonce in REGISTRATION_NONCES:
            raise ValueError("replay")
        if sum(1 for value in BUILDS.values() if value["ip"] == "127.0.0.1") >= 20:
            raise ValueError("quota")
        program_b64 = req.get("programB64")
        program_hash = req.get("programHash")
        if program_b64 is not None:
            program = base64.b64decode(program_b64, validate=True)
            if (len(program) > 2 * 1024 * 1024
                    or hashlib.sha256(program).hexdigest() != program_hash):
                raise ValueError("invalid program")
            PROGRAMS[(app_id, build_hash)] = program_b64
        REGISTRATION_NONCES[nonce] = time.time()
        BUILDS[build_id] = {
            "app_id": app_id, "package": package, "cert": cert, "build": build_hash,
            "key": req["serverShareB64"], "program": program_b64,
            "program_hash": program_hash, "ip": "127.0.0.1",
        }
        return {"registered": True, "buildId": build_id}
    except (KeyError, TypeError, ValueError):
        raise ValueError("invalid registration")


def auto_activate(req):
    try:
        build_id = req["buildId"]
        build = BUILDS.get(build_id)
        timestamp = req["timestamp"]
        nonce = req["nonce"]
        device_id = req["deviceId"]
        device_public = req["devicePublicKey"]
        if (build is None or abs(time.time() - timestamp) > 300
                or not re.fullmatch(r"[A-Za-z0-9_-]{32}", nonce)
                or not re.fullmatch(r"[a-f0-9]{64}", device_id)
                or (req["appId"], req["packageName"], req["certSha256"], req["buildHash"])
                != (build["app_id"], build["package"], build["cert"], build["build"])):
            raise ValueError("activation rejected")
        if nonce in ACTIVATION_NONCES:
            raise ValueError("activation replay")
        devices = BUILD_DEVICES.setdefault(build_id, set())
        device_hash = hashlib.sha256(device_id.encode()).hexdigest()
        if device_hash not in devices and len(devices) >= 5:
            raise ValueError("device cap")
        now = time.time()
        reqs = ACTIVATION_REQUESTS.setdefault(device_hash, [])
        reqs[:] = [at for at in reqs if now - at < 3600]
        if len(reqs) >= 60:
            raise ValueError("rate limit")
        ACTIVATION_NONCES[nonce] = now
        reqs.append(now)
        devices.add(device_hash)

        license_key = "QPAIR-AUTO-" + secrets.token_urlsafe(32)
        license_hash = hashlib.sha256(license_key.encode()).hexdigest()
        REGISTRATIONS[(build["app_id"], license_hash)] = {
            "key": build["key"], "cert": build["cert"], "build": build["build"],
        }
        helper = os.environ.get("QPAIR_MOCK_JAVA_CLASSPATH", "build/classes")
        env = os.environ.copy()
        if not env.get("QPAIR_MOCK_ACTIVATION_SIGNING_KEY"):
            raise ValueError("mock signer unavailable")
        args = [
            "java", "-cp", helper, "QpairTestEnvelope",
            device_public, nonce, license_key, build_id, build["package"],
            build["cert"], build["build"], device_id, str(timestamp),
        ]
        result = subprocess.run(args, check=True, capture_output=True, text=True,
                                env=env, timeout=10)
        return json.loads(result.stdout)
    except (KeyError, TypeError, ValueError, subprocess.SubprocessError):
        raise ValueError("activation rejected")


def wrap(app_id, license_key, device_id, share, challenge="", build=""):
    nonce = secrets.token_bytes(16)
    derive = hmac.new(license_key.encode(), f"{app_id}|{device_id}".encode(), hashlib.sha256).digest()
    stream = hmac.new(derive, nonce + bytes([0]), hashlib.sha256).digest()
    wrapped = bytes(a ^ b for a, b in zip(share, stream))
    now = datetime.now(timezone.utc)
    day_end = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    key_id = "qp-" + now.strftime("%Y%m%d") + "-v1"
    server_time = int(now.timestamp()); expires_at = int(day_end.timestamp()); grace_until = expires_at + 172800
    program_b64 = PROGRAMS.get((app_id, build), "")
    program = base64.b64decode(program_b64) if program_b64 else b""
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
        global ACTIVATION_ENABLED
        if self.path == "/health":
            self._json(200, {"ok": True, "devices": len(DEVICES)})
        elif self.path.startswith("/test/activation?enabled="):
            ACTIVATION_ENABLED = self.path.endswith("enabled=1")
            self._json(200, {"enabled": ACTIVATION_ENABLED})
        else:
            self._json(404, {"message": "not found"})

    def do_POST(self):
        allowed = ("/rest/v1/rpc/qpair_get_key_v3",
                   "/rest/v1/rpc/qpair_register_pack",
                   "/functions/v1/register-build",
                   "/functions/v1/activate-license")
        if self.path not in allowed:
            self._json(404, {"message": "unknown rpc"})
            return
        max_body = 3 * 1024 * 1024 if self.path.startswith("/functions/") else 65536
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self._json(400, {"code": "invalid_request"})
            return
        if length < 2 or length > max_body:
            self._json(413, {"code": "request_too_large"})
            return
        try:
            req = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._json(400, {"message": "bad json"})
            return
        if self.path.startswith("/functions/"):
            if self.headers.get("apikey") != PUBLISHABLE_KEY:
                self._json(401, {"code": "client_not_allowed"})
                return
            if self.path.endswith("/register-build"):
                try:
                    response = auto_register(req)
                except ValueError as error:
                    self._json(409 if "replay" in str(error) or "conflict" in str(error)
                               else 400, {"code": "registration_rejected"})
                    return
                self._json(200, response)
                return
            if not ACTIVATION_ENABLED:
                self._json(503, {"code": "service_unavailable"})
                return
            try:
                response = auto_activate(req)
            except ValueError:
                self._json(403, {"code": "activation_rejected"})
                return
            self._json(200, response)
            return
        if not self.headers.get("apikey"):
            self._json(401, {"message": "missing apikey"})
            return
        if self.path.endswith("qpair_register_pack"):
            auth = self.headers.get("Authorization", "")
            if (not REG_TOKEN or self.headers.get("apikey") != REG_TOKEN
                    or not hmac.compare_digest(auth, "Bearer " + REG_TOKEN)):
                self._json(401, {"message": "registration forbidden"})
                return
            if os.environ.get("QPAIR_MOCK_REG_FAIL") == "1":
                self._json(500, {"message": "registration unavailable"})
                return
            try:
                share = base64.b64decode(req.get("p_key_b64", ""), validate=True)
                app_id = req["p_app_id"]
                license_hash = req["p_license_key_hash"]
                cert_hash = req["p_expected_sig_hash"]
                build_hash = req["p_expected_build_hash"]
                if (len(share) != 32 or len(license_hash) != 64
                        or len(build_hash) != 64 or len(cert_hash) not in (0, 64)):
                    raise ValueError("invalid registration")
                if req.get("p_program_b64") is not None:
                    program = base64.b64decode(req["p_program_b64"], validate=True)
                    if hashlib.sha256(program).hexdigest() != req.get("p_program_hash"):
                        raise ValueError("invalid program")
                    PROGRAMS[(app_id, build_hash)] = req["p_program_b64"]
                REGISTRATIONS[(app_id, license_hash)] = {
                    "key": req["p_key_b64"], "cert": cert_hash, "build": build_hash,
                }
            except (KeyError, TypeError, ValueError):
                self._json(400, {"message": "invalid registration"})
                return
            print(f"mock-license: registration complete app={app_id}", flush=True)
            self._json(200, {"registered": True})
            return

        app_id = req.get("p_app_id", "")
        license_key = req.get("p_license_key", "")
        device_id = req.get("p_device_id", "")
        sig=req.get("p_sig_hash","")
        build=req.get("p_build_hash","")
        license_hash = hashlib.sha256(license_key.encode()).hexdigest()
        registration = REGISTRATIONS.get((app_id, license_hash))
        print(f"mock get_key app={app_id!r} lic_hash={license_hash[:12]} lic_len={len(license_key)} dev_len={len(device_id)} sig={sig[:12]} build={build[:12]} reg={None if registration is None else (registration['cert'][:12], registration['build'][:12])} known={[(a,h[:12]) for a,h in REGISTRATIONS]}", flush=True)
        if len(device_id)<16 or len(device_id)>128:
            self._json(401,{"message":"invalid license"}); return
        for h in (sig,build):
            if h and (len(h)!=64 or any(c not in "0123456789abcdef" for c in h.lower())):
                self._json(401,{"message":"invalid license"}); return
        if (registration is None
                or (registration["cert"] and sig.lower() != registration["cert"])
                or build.lower() != registration["build"]):
            self._json(401, {"message": "invalid license"})
            return
        challenge = str(req.get("p_c") or req.get("p_challenge") or "")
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
        share = base64.b64decode(registration["key"])
        DEVICES.add(hashlib.sha256(device_id.encode()).hexdigest())
        print(f"mock-license: activated app={app_id} "
              f"platform={req.get('p_platform', '')} devices={len(DEVICES)}",
              flush=True)
        self._json(200, wrap(app_id, license_key, device_id, share, challenge, build))


if __name__ == "__main__":
    print(f"mock-license listening on mock host:{PORT}", flush=True)
    ThreadingHTTPServer((os.environ.get("QPAIR_MOCK_HOST","127.0.0.1"),PORT), Handler).serve_forever()
