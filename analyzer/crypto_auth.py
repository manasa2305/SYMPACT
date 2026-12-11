
# SYMPACT - Cryptographic Device Authentication (host side)
#
# VID, PID, serial and string descriptors are self-reported, so any BadUSB
# board can copy them. A device built for SYMPACT also holds a private key
# (ideally inside a secure element such as an ATECC608) and proves it by
# signing a fresh random challenge from the host. A clone that copies the
# descriptors does not have the key, so it fails.
#
# Protocol (version 1), all on endpoint 0 as vendor control requests, so it
# works before any HID driver is bound to the device. See
# docs/crypto-device-auth.md for the full specification.

import hashlib
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

BASE_DIR = Path(__file__).resolve().parent.parent
KEY_REGISTRY_FILE = BASE_DIR / "reports" / "device_keys.json"

PROTOCOL_MAGIC = b"SYMP"
PROTOCOL_VERSION = 1
ALG_ECDSA_P256_SHA256 = 1
DOMAIN_TAG = b"SYMPACT-AUTH-v1"

NONCE_LEN = 32
UID_LEN = 16
PUBKEY_LEN = 64     # raw X || Y, big-endian
SIGNATURE_LEN = 64  # raw r || s, big-endian
INFO_LEN = 4 + 1 + 1 + 2 + UID_LEN

# bRequest values for vendor control transfers to the device.
REQ_GET_INFO = 0xA0       # IN : INFO_LEN bytes
REQ_GET_PUBKEY = 0xA1     # IN : 64 bytes
REQ_SET_CHALLENGE = 0xA2  # OUT: 32-byte nonce
REQ_GET_SIGNATURE = 0xA3  # IN : 64 bytes, empty/stall while still signing

# Authentication results.
CRYPTO_VERIFIED = "CRYPTO_VERIFIED"
CRYPTO_FAILED = "CRYPTO_FAILED"
CRYPTO_MISSING = "CRYPTO_MISSING"
NOT_ENROLLED = "NOT_ENROLLED"
NO_CRYPTO_SUPPORT = "NO_CRYPTO_SUPPORT"


class ProtocolError(Exception):
    """The device answered, but not with a valid SYMPACT auth response."""


# --------------------------------------------------------------------------
# Message format
# --------------------------------------------------------------------------

def parse_info(raw):
    raw = bytes(raw)
    if len(raw) < INFO_LEN or raw[:4] != PROTOCOL_MAGIC:
        raise ProtocolError("Device did not return the SYMPACT magic.")
    version, alg = raw[4], raw[5]
    if version != PROTOCOL_VERSION:
        raise ProtocolError(f"Unsupported protocol version {version}.")
    if alg != ALG_ECDSA_P256_SHA256:
        raise ProtocolError(f"Unsupported algorithm id {alg}.")
    return {"version": version, "alg": alg, "uid": raw[8:8 + UID_LEN].hex()}


def build_info(uid):
    uid = bytes(uid)
    if len(uid) != UID_LEN:
        raise ValueError("uid must be 16 bytes")
    return (PROTOCOL_MAGIC + bytes([PROTOCOL_VERSION, ALG_ECDSA_P256_SHA256])
            + b"\x00\x00" + uid)


def _hex16(value):
    """Parse a 4-digit hex id such as '2e8a' into an int."""
    return int(value, 16) if isinstance(value, str) else int(value)


def build_message(nonce, uid, vendor_id, product_id, bcd_device=0):
    """
    The exact bytes the device signs (ECDSA P-256 over SHA-256 of these).

    Binding VID, PID and bcdDevice into the signature means a genuine
    device's answer cannot be replayed under a different claimed identity.
    """
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce must be 32 bytes")
    if len(uid) != UID_LEN:
        raise ValueError("uid must be 16 bytes")
    return (
        DOMAIN_TAG
        + bytes(nonce)
        + bytes(uid)
        + _hex16(vendor_id).to_bytes(2, "little")
        + _hex16(product_id).to_bytes(2, "little")
        + _hex16(bcd_device).to_bytes(2, "little")
    )


def public_key_from_raw(raw):
    raw = bytes(raw)
    if len(raw) != PUBKEY_LEN:
        raise ProtocolError("Public key must be 64 bytes (X || Y).")
    return ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), b"\x04" + raw
    )


def public_key_to_raw(public_key):
    numbers = public_key.public_numbers()
    return numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")


def verify_signature(public_key_raw, message, signature_raw):
    signature_raw = bytes(signature_raw)
    if len(signature_raw) != SIGNATURE_LEN:
        return False
    r = int.from_bytes(signature_raw[:32], "big")
    s = int.from_bytes(signature_raw[32:], "big")
    if r == 0 or s == 0:
        return False
    try:
        public_key_from_raw(public_key_raw).verify(
            encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256())
        )
        return True
    except (InvalidSignature, ValueError, ProtocolError):
        return False


def key_fingerprint(public_key_raw):
    return hashlib.sha256(bytes(public_key_raw)).hexdigest()


# --------------------------------------------------------------------------
# Transports: how the host talks to the device
# --------------------------------------------------------------------------

class UsbControlTransport:
    """Vendor control transfers on endpoint 0 through PyUSB."""

    BM_IN = 0xC0   # device-to-host | vendor | device
    BM_OUT = 0x40  # host-to-device | vendor | device

    def __init__(self, device, timeout_ms=500):
        self.device = device
        self.timeout_ms = timeout_ms

    def control_in(self, request, length):
        return bytes(self.device.ctrl_transfer(
            self.BM_IN, request, 0, 0, length, timeout=self.timeout_ms
        ))

    def control_out(self, request, data):
        self.device.ctrl_transfer(
            self.BM_OUT, request, 0, 0, bytes(data), timeout=self.timeout_ms
        )


class SimulatedAuthDevice:
    """
    Software model of a SYMPACT-authenticated device, used for tests and
    demos without hardware. Pass clone=True for a device that copies the
    descriptors but has a different (attacker) key.
    """

    def __init__(self, vendor_id="2e8a", product_id="5350", bcd_device="0100",
                 uid=None, private_key=None):
        self.vendor_id = vendor_id
        self.product_id = product_id
        self.bcd_device = bcd_device
        self.uid = uid or os.urandom(UID_LEN)
        self.private_key = private_key or ec.generate_private_key(
            ec.SECP256R1()
        )
        self._nonce = None

    def identity(self):
        return {
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "bcd_device": self.bcd_device,
        }

    def clone(self):
        """Same descriptors and UID, but without the genuine private key."""
        return SimulatedAuthDevice(self.vendor_id, self.product_id,
                                   self.bcd_device, uid=self.uid)

    def control_in(self, request, length):
        if request == REQ_GET_INFO:
            return build_info(self.uid)[:length]
        if request == REQ_GET_PUBKEY:
            return public_key_to_raw(self.private_key.public_key())[:length]
        if request == REQ_GET_SIGNATURE:
            if self._nonce is None:
                return b""
            message = build_message(self._nonce, self.uid, self.vendor_id,
                                    self.product_id, self.bcd_device)
            self._nonce = None  # one signature per challenge
            r, s = decode_dss_signature(self.private_key.sign(
                message, ec.ECDSA(hashes.SHA256())
            ))
            return (r.to_bytes(32, "big") + s.to_bytes(32, "big"))[:length]
        raise ProtocolError("STALL")

    def control_out(self, request, data):
        if request == REQ_SET_CHALLENGE and len(data) == NONCE_LEN:
            self._nonce = bytes(data)
            return
        raise ProtocolError("STALL")


class NoAuthDevice:
    """A normal USB device (or a BadUSB board) that knows no SYMPACT requests."""

    def control_in(self, request, length):
        raise ProtocolError("STALL")

    def control_out(self, request, data):
        raise ProtocolError("STALL")


# --------------------------------------------------------------------------
# Key registry
# --------------------------------------------------------------------------

def load_key_registry(path=None):
    path = Path(path or KEY_REGISTRY_FILE)
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def save_key_registry(registry, path=None):
    path = Path(path or KEY_REGISTRY_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(registry, indent=2), encoding="utf-8")


def _vid_pid(identity):
    return f"{identity.get('vendor_id')}:{identity.get('product_id')}"


def enrolled_for_identity(identity, registry):
    """Enrolled keys whose device claims this VID:PID."""
    claimed = _vid_pid(identity)
    return {uid: entry for uid, entry in registry.items()
            if entry.get("vid_pid") == claimed}


# --------------------------------------------------------------------------
# Protocol operations
# --------------------------------------------------------------------------

def read_info(transport):
    try:
        return parse_info(transport.control_in(REQ_GET_INFO, INFO_LEN))
    except ProtocolError:
        raise
    except Exception as error:  # USB stall / timeout / pipe error
        raise ProtocolError(f"GET_INFO failed: {error}") from error


def request_signature(transport, nonce, retries=20, delay_s=0.05):
    transport.control_out(REQ_SET_CHALLENGE, nonce)
    for _ in range(retries):
        try:
            signature = transport.control_in(REQ_GET_SIGNATURE, SIGNATURE_LEN)
        except Exception:
            signature = b""
        if len(signature) == SIGNATURE_LEN:
            return signature
        time.sleep(delay_s)  # a secure element needs ~50-100 ms to sign
    raise ProtocolError("Device did not return a signature in time.")


def enroll_device(transport, identity, registry, approver="local-user",
                  path=None):
    """
    Trust-on-first-use enrollment: read the device's public key and store it.
    Do this once, in a controlled setting, before the device is deployed.
    A proof-of-possession signature is checked before the key is stored.
    """
    info = read_info(transport)
    public_key_raw = transport.control_in(REQ_GET_PUBKEY, PUBKEY_LEN)
    public_key_from_raw(public_key_raw)  # validates the point

    nonce = secrets.token_bytes(NONCE_LEN)
    signature = request_signature(transport, nonce)
    message = build_message(nonce, bytes.fromhex(info["uid"]),
                            identity["vendor_id"], identity["product_id"],
                            identity.get("bcd_device") or 0)
    if not verify_signature(public_key_raw, message, signature):
        raise ProtocolError("Proof-of-possession signature is invalid.")

    registry[info["uid"]] = {
        "vid_pid": _vid_pid(identity),
        "bcd_device": identity.get("bcd_device"),
        "public_key": bytes(public_key_raw).hex(),
        "key_fingerprint": key_fingerprint(public_key_raw),
        "enrolled_at": datetime.now(timezone.utc).isoformat(),
        "approver": approver,
    }
    save_key_registry(registry, path)
    return info["uid"]


def authenticate_device(transport, identity, registry):
    """
    Challenge the device and classify the result.

    CRYPTO_VERIFIED   valid signature from an enrolled key
    CRYPTO_FAILED     device speaks the protocol but the signature is wrong,
                      or its UID is not enrolled while its VID:PID is
    CRYPTO_MISSING    VID:PID belongs to an enrolled device, but this device
                      does not speak the protocol: a likely spoof
    NOT_ENROLLED      device speaks the protocol but nothing is enrolled yet
    NO_CRYPTO_SUPPORT ordinary device; fall back to the descriptor checks
    """
    expected = enrolled_for_identity(identity, registry)

    try:
        info = read_info(transport)
    except ProtocolError as error:
        if expected:
            return _result(CRYPTO_MISSING,
                           "This VID:PID is enrolled for cryptographic "
                           "authentication, but the device did not answer "
                           "the challenge protocol. Possible spoof.",
                           detail=str(error))
        return _result(NO_CRYPTO_SUPPORT,
                       "Device does not support SYMPACT authentication.")

    uid = info["uid"]
    entry = registry.get(uid)
    if entry is None:
        if expected:
            return _result(CRYPTO_FAILED,
                           "Device claims an enrolled VID:PID but presents "
                           "an unknown device UID.", uid=uid)
        return _result(NOT_ENROLLED,
                       "Device supports authentication but is not enrolled.",
                       uid=uid)

    if entry.get("vid_pid") != _vid_pid(identity):
        return _result(CRYPTO_FAILED,
                       "Enrolled UID appeared with a different VID:PID.",
                       uid=uid)

    nonce = secrets.token_bytes(NONCE_LEN)
    try:
        signature = request_signature(transport, nonce)
    except Exception as error:
        return _result(CRYPTO_FAILED, "No valid signature returned.",
                       uid=uid, detail=str(error))

    message = build_message(nonce, bytes.fromhex(uid), identity["vendor_id"],
                            identity["product_id"],
                            identity.get("bcd_device") or 0)
    if verify_signature(bytes.fromhex(entry["public_key"]), message,
                        signature):
        return _result(CRYPTO_VERIFIED,
                       "Signature verified with the enrolled device key.",
                       uid=uid, key_fingerprint=entry.get("key_fingerprint"))

    return _result(CRYPTO_FAILED,
                   "Signature did not verify with the enrolled key.", uid=uid)


def _result(status, message, **extra):
    result = {"status": status, "message": message}
    result.update(extra)
    return result


def demo():
    """Show a genuine device passing and a descriptor clone failing."""
    import tempfile

    registry_path = Path(tempfile.mkdtemp()) / "device_keys.json"
    registry = {}

    genuine = SimulatedAuthDevice()
    enroll_device(genuine, genuine.identity(), registry, path=registry_path)

    cases = [
        ("Genuine enrolled device", genuine, genuine.identity()),
        ("Clone with a different key", genuine.clone(), genuine.identity()),
        ("BadUSB copying VID:PID only", NoAuthDevice(), genuine.identity()),
        ("Unrelated ordinary device", NoAuthDevice(),
         {"vendor_id": "046d", "product_id": "c31c"}),
    ]

    print("SYMPACT Cryptographic Authentication Demo")
    print("=========================================")
    for label, transport, identity in cases:
        result = authenticate_device(transport, identity, registry)
        print(f"{label:32} -> {result['status']}")


if __name__ == "__main__":
    demo()
