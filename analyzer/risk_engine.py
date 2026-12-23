
# SYMPACT - USB Risk Scoring Engine

RISK_WEIGHTS = {
    "unexpected_hid": 20,
    "automatic_input": 25,
    "identity_changed": 20,
    "suspicious_process": 25,
    "unexpected_network": 15,
    # Two attached devices reporting the same VID, PID and serial.
    "duplicate_identity": 40,
    # A device that claims the identity of an enrolled, key-holding device
    # but cannot prove possession of the key is treated as a spoof.
    "crypto_auth_failed": 60,
    # ML behavioural anomaly (supplementary, not authoritative)
    "ml_anomaly_detected": 15,
    # Cloud threat intelligence match (supplementary evidence only)
    "threat_intel_flagged": 10,
}


def calculate_risk(evidence):
    """
    Calculate a risk score from a dictionary of evidence.
    Each evidence value should be True or False.
    """
    score = 0
    triggered = []

    for indicator, weight in RISK_WEIGHTS.items():
        if evidence.get(indicator, False):
            score += weight
            triggered.append(indicator)

    score = min(score, 100)

    if score >= 60:
        status = "HIGH_RISK"
    elif score >= 25:
        status = "SUSPICIOUS"
    else:
        status = "LOW_RISK"

    return {
        "score": score,
        "status": status,
        "evidence": triggered,
    }


if __name__ == "__main__":
    test_evidence = {
        "unexpected_hid": True,
        "automatic_input": True,
        "identity_changed": False,
        "suspicious_process": False,
        "unexpected_network": False,
    }

    result = calculate_risk(test_evidence)

    print("SYMPACT Risk Analysis")
    print("---------------------")
    print(f"Risk score: {result['score']}/100")
    print(f"Classification: {result['status']}")
    print(f"Evidence: {result['evidence']}")
