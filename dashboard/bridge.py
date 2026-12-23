import asyncio
import json
import logging
import threading
from datetime import datetime, timezone
from typing import Optional

from dashboard import database as db
from dashboard.websocket import (
    broadcast_device_event,
    broadcast_enforcement_event,
    broadcast_threat_alert,
    broadcast_trust_change,
    manager,
)

logger = logging.getLogger("sympact.bridge")

_loop: Optional[asyncio.AbstractEventLoop] = None


def set_event_loop(loop: asyncio.AbstractEventLoop):
    global _loop
    _loop = loop


def _run_async(coro):
    if _loop and _loop.is_running():
        asyncio.run_coroutine_threadsafe(coro, _loop)


def _trust_status_from_verdict(verdict: str) -> str:
    mapping = {
        "TRUSTED": "TRUSTED",
        "TRUSTED_CRYPTO": "TRUSTED",
        "NEEDS_APPROVAL": "PENDING_APPROVAL",
        "BLOCKED_SPOOF_SUSPECTED": "BLOCKED",
    }
    return mapping.get(verdict, "UNKNOWN")


def on_device_arrival(device: dict, assessment: dict):
    risk = assessment.get("risk", {})
    verdict = assessment.get("verdict", "UNKNOWN")

    event_data = {
        "event_type": "DEVICE_ARRIVED",
        "vendor_id": device.get("vendor_id"),
        "product_id": device.get("product_id"),
        "serial": device.get("serial"),
        "port_path": device.get("port_path"),
        "device_name": device.get("product"),
        "risk_score": risk.get("score"),
        "risk_status": risk.get("status"),
        "verdict": verdict,
        "evidence": risk.get("evidence", []),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    db.insert_device_event(event_data)

    snapshot = dict(device)
    snapshot["trust_status"] = _trust_status_from_verdict(verdict)
    snapshot["risk_score"] = risk.get("score")
    db.upsert_device_snapshot(snapshot)

    if risk.get("score", 0) >= 60:
        alert = {
            "alert_type": _alert_type_from_assessment(assessment),
            "severity": "HIGH" if risk["score"] >= 60 else "MEDIUM",
            "device_vendor_id": device.get("vendor_id"),
            "device_product_id": device.get("product_id"),
            "device_name": device.get("product"),
            "description": _alert_description(device, assessment),
            "evidence": risk.get("evidence", []),
            "risk_score": risk.get("score"),
            "detection_sources": _detection_sources(assessment),
            "recommended_action": _recommended_action(verdict),
        }
        db.insert_threat_alert(alert)
        _run_async(broadcast_threat_alert(alert))

    _run_async(broadcast_device_event("device_arrived", device, assessment))


def on_device_removal(device: dict):
    db.insert_device_event({
        "event_type": "DEVICE_REMOVED",
        "vendor_id": device.get("vendor_id"),
        "product_id": device.get("product_id"),
        "serial": device.get("serial"),
        "port_path": device.get("port_path"),
        "device_name": device.get("product"),
    })
    db.mark_device_disconnected(
        device.get("vendor_id", ""),
        device.get("product_id", ""),
        device.get("serial"),
    )
    _run_async(broadcast_device_event("device_removed", device))


def on_trust_decision(device: dict, decision: str, user: str):
    trust_status = "TRUSTED" if decision == "APPROVED" else "BLOCKED"
    db.insert_device_event({
        "event_type": f"TRUST_{decision}",
        "vendor_id": device.get("vendor_id"),
        "product_id": device.get("product_id"),
        "serial": device.get("serial"),
        "device_name": device.get("product"),
        "verdict": decision,
    })
    snapshot = dict(device)
    snapshot["trust_status"] = trust_status
    db.upsert_device_snapshot(snapshot)
    device_id = f"{device.get('vendor_id')}:{device.get('product_id')}"
    _run_async(broadcast_trust_change(device_id, trust_status, user))


def on_anomaly_detected(device: dict, alarm: dict, ml_result: Optional[dict] = None):
    evidence = [f"Rule: {alarm.get('rule', 'unknown')}"]
    if alarm.get("window_ms"):
        evidence.append(f"{alarm['keys']} keys in {alarm['window_ms']:.0f}ms")
    if ml_result:
        if ml_result.get("anomaly_detected"):
            evidence.append(
                f"ML anomaly score: {ml_result.get('anomaly_score', 0):.2f}")
        evidence.extend(ml_result.get("evidence", []))

    alert = {
        "alert_type": "BEHAVIOURAL_ANOMALY",
        "severity": "CRITICAL",
        "device_vendor_id": device.get("vendor_id"),
        "device_product_id": device.get("product_id"),
        "device_name": device.get("product"),
        "description": (
            f"Machine-speed keystroke injection detected from "
            f"{device.get('vendor_id')}:{device.get('product_id')}"
        ),
        "evidence": evidence,
        "risk_score": 100,
        "detection_sources": _anomaly_sources(alarm, ml_result),
        "recommended_action": "Device has been contained. Verify no "
                              "unauthorized commands were executed.",
    }
    db.insert_threat_alert(alert)
    db.insert_device_event({
        "event_type": "BEHAVIOURAL_ANOMALY",
        "vendor_id": device.get("vendor_id"),
        "product_id": device.get("product_id"),
        "device_name": device.get("product"),
        "risk_score": 100,
        "risk_status": "HIGH_RISK",
        "evidence": evidence,
    })
    _run_async(broadcast_threat_alert(alert))


def on_enforcement_action(action: str, device: dict):
    db.insert_device_event({
        "event_type": f"ENFORCEMENT_{action.upper()}",
        "vendor_id": device.get("vendor_id"),
        "product_id": device.get("product_id"),
        "device_name": device.get("product"),
    })
    _run_async(broadcast_enforcement_event(action, device))


def _alert_type_from_assessment(assessment: dict) -> str:
    verdict = assessment.get("verdict", "")
    if verdict == "BLOCKED_SPOOF_SUSPECTED":
        return "CRYPTO_AUTH_FAILURE"
    if assessment.get("duplicate_identity"):
        return "DUPLICATE_IDENTITY"
    warnings = assessment.get("interface_warnings", [])
    if warnings:
        return "SUSPICIOUS_COMPOSITE"
    if assessment.get("identity_check", {}).get("status") == "IDENTITY_CHANGED":
        return "IDENTITY_MISMATCH"
    return "SUSPICIOUS_DEVICE"


def _alert_description(device: dict, assessment: dict) -> str:
    vid_pid = f"{device.get('vendor_id')}:{device.get('product_id')}"
    verdict = assessment.get("verdict", "")
    if verdict == "BLOCKED_SPOOF_SUSPECTED":
        return (f"Device {vid_pid} failed cryptographic authentication. "
                "Possible cloned identity.")
    risk = assessment.get("risk", {})
    return (f"Device {vid_pid} scored {risk.get('score', 0)}/100 risk. "
            f"Triggered: {', '.join(risk.get('evidence', []))}")


def _detection_sources(assessment: dict) -> list[str]:
    sources = ["identity_check", "risk_engine"]
    if assessment.get("crypto_auth", {}).get("status") != "NO_CRYPTO_SUPPORT":
        sources.append("crypto_auth")
    if assessment.get("interface_warnings"):
        sources.append("interface_analysis")
    return sources


def _recommended_action(verdict: str) -> str:
    if verdict == "BLOCKED_SPOOF_SUSPECTED":
        return ("Do not approve. Investigate the device physically. "
                "It may be a clone of an enrolled device.")
    return ("Review the device identity and risk factors. "
            "Approve only if you physically connected this device.")


def _anomaly_sources(alarm: dict, ml_result: Optional[dict]) -> list[str]:
    sources = [f"timing_rule:{alarm.get('rule', 'unknown')}"]
    if ml_result and ml_result.get("model_loaded"):
        sources.append("ml_anomaly_detector")
    if ml_result and ml_result.get("profile_deviation") is not None:
        sources.append("behavioural_profile")
    return sources
