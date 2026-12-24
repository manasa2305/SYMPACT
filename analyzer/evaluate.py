
# SYMPACT - Device evaluation shared by the scanner, the monitor and the
# service. It never prompts: it returns an assessment and a verdict, and the
# caller decides how to ask the user.

from analyzer.baseline import check_device, interface_warnings
from analyzer.crypto_auth import (
    CRYPTO_FAILED,
    CRYPTO_MISSING,
    CRYPTO_VERIFIED,
    NoAuthDevice,
    authenticate_device,
)
from analyzer.decision import MALICIOUS, decide
from analyzer.risk_engine import calculate_risk

VERDICT_BLOCK_SPOOF = "BLOCKED_SPOOF_SUSPECTED"
VERDICT_TRUSTED_CRYPTO = "TRUSTED_CRYPTO"
VERDICT_TRUSTED = "TRUSTED"
VERDICT_NEEDS_APPROVAL = "NEEDS_APPROVAL"
VERDICT_BLOCK_RISK = "BLOCKED_HIGH_RISK"


def duplicate_key(device):
    if not device.get("serial"):
        return None
    return f"{device['vendor_id']}:{device['product_id']}:sn={device['serial']}"


def evaluate_device(device, transport, baseline, key_registry,
                    duplicates=frozenset(), extra_evidence=None):
    """
    Assess one device. `transport` speaks the crypto protocol on endpoint 0;
    pass None where the platform cannot reach the device (it is then treated
    as a device without crypto support, which fails closed for enrolled
    VID:PIDs).
    """
    identity = check_device(device, baseline)
    crypto = authenticate_device(transport or NoAuthDevice(), device,
                                 key_registry)
    spoof_suspected = crypto["status"] in (CRYPTO_FAILED, CRYPTO_MISSING)
    warnings = interface_warnings(device)
    is_duplicate = duplicate_key(device) in duplicates

    evidence = {
        "unexpected_hid": bool(warnings),
        "duplicate_identity": is_duplicate,
        "automatic_input": False,
        "identity_changed": identity["status"] == "IDENTITY_CHANGED",
        "suspicious_process": False,
        "unexpected_network": False,
        "crypto_auth_failed": spoof_suspected,
    }
    evidence.update(extra_evidence or {})
    risk = calculate_risk(evidence)

    decision = decide(evidence)

    if spoof_suspected:
        verdict = VERDICT_BLOCK_SPOOF
    elif decision["decision"] == MALICIOUS:
        verdict = VERDICT_BLOCK_RISK
    elif crypto["status"] == CRYPTO_VERIFIED and not warnings \
            and not is_duplicate:
        verdict = VERDICT_TRUSTED_CRYPTO
    elif identity["status"] == "TRUSTED" and not is_duplicate:
        verdict = VERDICT_TRUSTED
    else:
        verdict = VERDICT_NEEDS_APPROVAL

    return {
        "device": device,
        "identity_check": identity,
        "crypto_auth": crypto,
        "interface_warnings": warnings,
        "duplicate_identity": is_duplicate,
        "risk": risk,
        "decision": decision["decision"],
        "verdict": verdict,
    }


def describe_assessment(assessment):
    """Human-readable lines for a terminal or a log."""
    device = assessment["device"]
    lines = [
        f"VID:PID: {device.get('vendor_id')}:{device.get('product_id')}",
        f"Manufacturer: {device.get('manufacturer')}",
        f"Product: {device.get('product')}",
        f"Serial: {device.get('serial')}",
        f"Port: {device.get('port_path')}",
        f"Interfaces: {device.get('interface_classes')}",
        f"Identity status: {assessment['identity_check']['status']}",
    ]
    lines += [f"  - {r}" for r in assessment["identity_check"].get("reasons", [])]
    lines += [f"WARNING: {w}" for w in assessment["interface_warnings"]]
    if assessment["duplicate_identity"]:
        lines.append("WARNING: another attached device reports the same VID, "
                     "PID and serial (possible clone or inline implant).")
    crypto = assessment["crypto_auth"]
    lines.append(f"Crypto auth: {crypto['status']} - {crypto['message']}")
    lines.append(f"Risk: {assessment['risk']['score']}/100 "
                 f"({assessment['risk']['status']})")
    lines.append(f"Verdict: {assessment['verdict']}")
    return lines
