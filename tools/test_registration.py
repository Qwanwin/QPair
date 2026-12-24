#
# Created by Qwanwin
#

import base64
import http.server
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
import hashlib
import zipfile


class RegistrationHandler(http.server.BaseHTTPRequestHandler):
    status = 200
    requests = []

    def log_message(self, *_):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        request = json.loads(body)
        type(self).requests.append((self.headers.get("Authorization"),
                                    self.headers.get("apikey"), request, body,
                                    self.path, self.headers.get("Idempotency-Key")))
        if type(self).status == 200:
            response = json.dumps({"registered": True,
                                   "buildId": request.get("buildId", "")}).encode()
        else:
            response = b'{"code":"invalid_request","message":"test failure secret-detail"}'
        self.send_response(type(self).status)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


def server(status, path):
    RegistrationHandler.status = status
    RegistrationHandler.requests = []
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RegistrationHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, f"http://127.0.0.1:{httpd.server_port}{path}"


def pack(jar, sample, output, home, endpoint, token):
    env = os.environ.copy()
    env.pop("QPAIR_PACKER_TOKEN", None)
    env.pop("QPAIR_PACKER_ENDPOINT", None)
    env.pop("QPAIR_SUPABASE_URL", None)
    if token is not None:
        env["QPAIR_PACKER_TOKEN"] = token
    env["QPAIR_PACKER_ENDPOINT"] = endpoint
    return subprocess.run(
        ["java", f"-Duser.home={home}", "-jar", str(jar), "-f", str(sample),
         "-o", str(output), "--debug-sign"],
        text=True, capture_output=True, env=env, timeout=120,
        cwd=output.parent)


def require(value, message):
    if not value:
        raise AssertionError(message)


def assert_safe_log(path, secrets, success):
    require(path.is_file(), f"support log missing: {path}")
    text = path.read_text(encoding="utf-8")
    require(("Result: success" if success else "Result: failure") in text,
            "support log result status missing")
    for forbidden in (*secrets, "key_b64", "LICENSE_KEY", "storePassword",
                      "keyPassword", "QPAIR_PACKER_TOKEN"):
        require(forbidden not in text, f"secret marker leaked in support log: {forbidden}")
    if success:
        for field in ("Input:", "Output:", "Package:", "ABIs:",
                      "Libraries patched:", "Libraries skipped:",
                      "Signing: v1=enabled, v2=enabled, v3=enabled",
                      "Keystore:", "Automatic registration: succeeded", "Warnings:"):
            require(field in text, f"support log missing {field}")


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: test_registration.py <packer.jar> <sample.apk>")
    jar, sample = map(lambda value: pathlib.Path(value).resolve(), sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="qpair-registration-test-") as directory:
        root = pathlib.Path(directory)
        home = root / "home"
        home.mkdir()

        rpc, endpoint = server(200, "/functions/v1/register-build")
        try:
            output = root / "zero-setup.apk"
            result = pack(jar, sample, output, home, endpoint, None)
            require(result.returncode == 0, "zero-setup registration failed: " + result.stderr)
            require(output.is_file(), "zero-setup registration did not publish artifact")
            require(len(RegistrationHandler.requests) == 1, "expected one registration request")
            auth, api_key, request, _, path, idempotency = RegistrationHandler.requests[0]
            require(auth == "Bearer qpair-test-anon-key-not-a-secret"
                    and api_key == "qpair-test-anon-key-not-a-secret",
                    "registration did not use only the public key")
            require(path == "/functions/v1/register-build"
                    and idempotency == request["buildId"],
                    "registration endpoint/idempotency key mismatch")
            secret = request["serverShareB64"].encode()
            require(len(base64.b64decode(secret)) == 32, "server share length invalid")
            require("key_b64" not in result.stdout + result.stderr,
                    "server-share field leaked to packer output")
            require("LICENSE_KEY=" not in result.stdout + result.stderr,
                    "zero-setup packer exposed a manual license")
            require(request["serverShareB64"] not in result.stdout + result.stderr,
                    "server share leaked to packer output")
            require(secret not in output.read_bytes(), "server share leaked into artifact bytes")
            require(b"qpair-test-anon-key-not-a-secret" not in output.read_bytes(),
                    "publishable key leaked in plaintext into artifact bytes")
            with zipfile.ZipFile(output) as apk:
                files = apk.namelist()
                old_assets = [name for name in files if name.startswith("assets/qpair/")]
                require(not old_assets, "legacy packaged assets remain")
                assets = [name for name in files if name.startswith("assets/") and not name.endswith("/")]
                require(len(assets) == 1, f"expected one feature asset, found {assets}")
                require(re.fullmatch(r"assets/[0-9a-f]{16}/[0-9a-f]{16}", assets[0]),
                        "asset path is not a neutral random path")
                contents = b"".join(apk.read(name) for name in files if not name.endswith("/"))
                for forbidden in (b"qp.properties", b"qp.bin", b"qp.pub", b"qp.sig",
                                  b"key_b64", b"p_key_b64",
                                  b"assets/qpair",
                                  b"io.qpair.sample.SampleApplication",
                                  b"io.qpair.sample.MainActivity",
                                  b"io.qpair.sample.SampleProvider"):
                    require(forbidden not in contents, f"forbidden plaintext leaked: {forbidden!r}")
                text_contents = b"\n".join(
                    apk.read(name) for name in files
                    if not name.endswith("/") and not name.endswith(".so")
                    and not re.fullmatch(r"assets/[0-9a-f]{16}/[0-9a-f]{16}", name))
                require(not re.search(rb"(?m)^(oa|ol|of|cs|bh|ri|st|mv|vm|pr)=", text_contents),
                        "legacy plaintext config keys leaked")
            require(request["appId"] == "io.qpair.sample", "app id mismatch")
            require(request["packageName"] == "io.qpair.sample"
                    and re.fullmatch(r"[a-f0-9]{64}", request["certSha256"])
                    and re.fullmatch(r"[a-f0-9]{64}", request["buildHash"]),
                    "registration binding fields invalid")
            digest = hashlib.sha256(
                f"qpair-register-v1|{request['buildId']}|{request['packageName']}|"
                f"{request['certSha256']}|{request['buildHash']}|{request['timestamp']}|"
                f"{request['nonce']}|{request['proof']}".encode()).digest()
            require(digest[0] == 0 and digest[1] == 0 and digest[2] >> 4 == 0,
                    "registration proof-of-work did not meet the server difficulty")
            assert_safe_log(root / "log.txt",
                            (base64.b64decode(secret).decode("latin1"),), True)
        finally:
            rpc.shutdown()
            rpc.server_close()

        rpc, endpoint = server(200, "/rest/v1/rpc/qpair_register_pack")
        try:
            output = root / "manual-override.apk"
            result = pack(jar, sample, output, home, endpoint, "test-only-admin-token")
            require(result.returncode == 0, "optional manual registration failed: " + result.stderr)
            require(output.is_file(), "manual registration override did not publish output")
            auth, api_key, request, _, path, _ = RegistrationHandler.requests[0]
            require(path == "/rest/v1/rpc/qpair_register_pack"
                    and auth == "Bearer test-only-admin-token"
                    and api_key == "test-only-admin-token",
                    "legacy admin-token registration contract changed")
            require("LICENSE_KEY=" in result.stdout,
                    "manual override should retain its existing license output")
        finally:
            rpc.shutdown()
            rpc.server_close()

        rpc, endpoint = server(500, "/functions/v1/register-build")
        try:
            output = root / "server-error.apk"
            result = pack(jar, sample, output, home, endpoint, None)
            require(result.returncode != 0 and "HTTP 500" in result.stderr,
                    "server error must fail clearly")
            require(not output.exists(), "failed registration published an artifact")
            require(not list(root.glob(".*.partial*")), "failed registration left staged output")
            require(len(RegistrationHandler.requests) == 2,
                    "transient server failure should make one bounded retry")
            require(RegistrationHandler.requests[0][3] == RegistrationHandler.requests[1][3],
                    "registration retry changed the request body")
            assert_safe_log(root / "log.txt",
                            (RegistrationHandler.requests[0][2]["serverShareB64"],), False)
            error_log = (root / "log.txt").read_text(encoding="utf-8")
            require("Automatic registration: failed" in error_log
                    and "HTTP 500" in error_log
            and "code=invalid_request" in error_log
            and "secret-detail" not in error_log,
                    "server error log must include sanitized registration status")
        finally:
            rpc.shutdown()
            rpc.server_close()

    print("zero-setup + optional manual registration and output secrecy checks OK")


if __name__ == "__main__":
    main()
