
import os
import tempfile
import unittest
from pathlib import Path

from analyzer import crypto_auth as ca
from analyzer.risk_engine import calculate_risk


class TestCryptoAuth(unittest.TestCase):

    def setUp(self):
        self.path = Path(tempfile.mkdtemp()) / "device_keys.json"
        self.registry = {}
        self.genuine = ca.SimulatedAuthDevice()
        self.identity = self.genuine.identity()
        ca.enroll_device(self.genuine, self.identity, self.registry,
                         path=self.path)

    def auth(self, transport, identity=None):
        return ca.authenticate_device(transport, identity or self.identity,
                                      self.registry)["status"]

    def test_enrollment_is_persisted(self):
        stored = ca.load_key_registry(self.path)
        self.assertEqual(stored, self.registry)
        self.assertEqual(len(stored), 1)

    def test_genuine_device_verifies(self):
        self.assertEqual(self.auth(self.genuine), ca.CRYPTO_VERIFIED)

    def test_clone_with_other_key_fails(self):
        self.assertEqual(self.auth(self.genuine.clone()), ca.CRYPTO_FAILED)

    def test_descriptor_only_spoof_is_missing(self):
        self.assertEqual(self.auth(ca.NoAuthDevice()), ca.CRYPTO_MISSING)

    def test_unknown_uid_with_enrolled_vid_pid_fails(self):
        impostor = ca.SimulatedAuthDevice(self.genuine.vendor_id,
                                          self.genuine.product_id)
        self.assertEqual(self.auth(impostor), ca.CRYPTO_FAILED)

    def test_ordinary_device_has_no_crypto(self):
        other = {"vendor_id": "046d", "product_id": "c31c"}
        self.assertEqual(self.auth(ca.NoAuthDevice(), other),
                         ca.NO_CRYPTO_SUPPORT)

    def test_unenrolled_capable_device(self):
        fresh = ca.SimulatedAuthDevice(product_id="5351")
        self.assertEqual(self.auth(fresh, fresh.identity()), ca.NOT_ENROLLED)

    def test_enrolled_uid_under_other_vid_pid_fails(self):
        moved = dict(self.identity, product_id="ffff")
        self.assertEqual(self.auth(self.genuine, moved), ca.CRYPTO_FAILED)

    def test_signature_bound_to_nonce(self):
        uid = self.genuine.uid
        nonce = os.urandom(ca.NONCE_LEN)
        signature = ca.request_signature(self.genuine, nonce)
        pub = ca.public_key_to_raw(self.genuine.private_key.public_key())
        good = ca.build_message(nonce, uid, "2e8a", "5350", "0100")
        bad = ca.build_message(os.urandom(ca.NONCE_LEN), uid, "2e8a", "5350",
                               "0100")
        self.assertTrue(ca.verify_signature(pub, good, signature))
        self.assertFalse(ca.verify_signature(pub, bad, signature))

    def test_malformed_signature_rejected(self):
        pub = ca.public_key_to_raw(self.genuine.private_key.public_key())
        msg = ca.build_message(bytes(32), bytes(16), "0001", "0002")
        self.assertFalse(ca.verify_signature(pub, msg, bytes(64)))
        self.assertFalse(ca.verify_signature(pub, msg, b"short"))

    def test_bad_magic_rejected(self):
        with self.assertRaises(ca.ProtocolError):
            ca.parse_info(b"XXXX" + bytes(ca.INFO_LEN))

    def test_spoof_is_high_risk(self):
        risk = calculate_risk({"crypto_auth_failed": True})
        self.assertEqual(risk["status"], "HIGH_RISK")


if __name__ == "__main__":
    unittest.main()
