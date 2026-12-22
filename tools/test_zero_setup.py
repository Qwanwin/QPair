#!/usr/bin/env python3
"""Pure/mock tests for registration proof, replay, binding, and pooling policy."""
import base64
import hashlib
import os
import pathlib
import secrets
import subprocess
import sys
import time
import unittest
import uuid
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import mock_license


def registration_request():
    build_id = str(uuid.uuid4())
    package = "io.qpair.testapp"
    cert = "1" * 64
    build = "2" * 64
    timestamp = int(time.time())
    nonce = secrets.token_urlsafe(24)
    request = {
        "buildId": build_id,
        "appId": package,
        "packageName": package,
        "certSha256": cert,
        "buildHash": build,
        "serverShareB64": base64.b64encode(secrets.token_bytes(32)).decode(),
        "programB64": None,
        "programHash": None,
        "timestamp": timestamp,
        "nonce": nonce,
    }
    for proof in range(10_000_000):
        digest = hashlib.sha256(
            f"qpair-register-v1|{build_id}|{package}|{cert}|{build}|{timestamp}|"
            f"{nonce}|{proof}".encode()).digest()
        if digest[0] == 0 and digest[1] == 0 and digest[2] >> 4 == 0:
            request["proof"] = proof
            return request
    raise AssertionError("proof-of-work search unexpectedly exhausted")


def activation_request(build, device):
    return {
        "buildId": build["buildId"],
        "appId": build["appId"],
        "packageName": build["packageName"],
        "certSha256": build["certSha256"],
        "buildHash": build["buildHash"],
        "deviceId": f"{device:064x}",
        "devicePublicKey": "AA==",
        "nonce": secrets.token_urlsafe(24),
        "timestamp": int(time.time()),
    }


class ZeroSetupTests(unittest.TestCase):
    def setUp(self):
        mock_license.BUILDS.clear()
        mock_license.REGISTRATION_NONCES.clear()
        mock_license.ACTIVATION_NONCES.clear()
        mock_license.BUILD_DEVICES.clear()
        mock_license.ACTIVATION_REQUESTS.clear()
        mock_license.REGISTRATIONS.clear()
        self.registration = registration_request()

    def register(self):
        mock_license.auto_register(self.registration)
        return self.registration

    def fake_envelope(self, args, **kwargs):
        return subprocess.CompletedProcess(args, 0, '{"license-envelope":"test"}', "")

    def test_proof_of_work_and_registration_idempotency(self):
        self.register()
        self.assertTrue(mock_license.auto_register(self.registration)["registered"])
        invalid = dict(self.registration)
        invalid["buildId"] = str(uuid.uuid4())
        invalid["proof"] = 0
        with self.assertRaises(ValueError):
            mock_license.auto_register(invalid)
        changed_share = dict(self.registration)
        changed_share["serverShareB64"] = base64.b64encode(
            secrets.token_bytes(32)).decode()
        with self.assertRaises(ValueError):
            mock_license.auto_register(changed_share)

    def test_server_vm_program_is_registered_for_existing_key_rpc(self):
        program = b"qpair-server-vm-test"
        self.registration["programB64"] = base64.b64encode(program).decode()
        self.registration["programHash"] = hashlib.sha256(program).hexdigest()
        self.register()
        self.assertEqual(
            mock_license.PROGRAMS[(self.registration["appId"], self.registration["buildHash"])],
            self.registration["programB64"])

    def test_nonce_replay_is_rejected(self):
        build = self.register()
        request = activation_request(build, 1)
        with mock.patch.dict(os.environ, {"QPAIR_MOCK_ACTIVATION_SIGNING_KEY": "test"}), \
             mock.patch.object(mock_license.subprocess, "run", side_effect=self.fake_envelope):
            mock_license.auto_activate(request)
            with self.assertRaises(ValueError):
                mock_license.auto_activate(request)

    def test_package_certificate_and_build_binding(self):
        build = self.register()
        request = activation_request(build, 1)
        request["certSha256"] = "0" * 64
        with self.assertRaises(ValueError):
            mock_license.auto_activate(request)

    def test_device_pool_cap_is_enforced(self):
        build = self.register()
        with mock.patch.dict(os.environ, {"QPAIR_MOCK_ACTIVATION_SIGNING_KEY": "test"}), \
             mock.patch.object(mock_license.subprocess, "run", side_effect=self.fake_envelope):
            for device in range(1, 6):
                mock_license.auto_activate(activation_request(build, device))
            with self.assertRaises(ValueError):
                mock_license.auto_activate(activation_request(build, 6))


if __name__ == "__main__":
    unittest.main()
