# SYMPACT - Turn a risk score into a decision.
#
#   0-24  SAFE         may be offered for approval
#   25-59 SUSPICIOUS   needs a closer look before approval
#   60+   MALICIOUS    blocked, approval is not offered
#
# Some evidence blocks on its own, whatever the total.

from analyzer.risk_engine import calculate_risk

SAFE = "SAFE"
SUSPICIOUS = "SUSPICIOUS"
MALICIOUS = "MALICIOUS"

SUSPICIOUS_AT = 25
MALICIOUS_AT = 60

HARD_BLOCK = ("automatic_input", "crypto_auth_failed")


def decide(evidence):
    risk = calculate_risk(evidence)
    hard = [name for name in HARD_BLOCK if evidence.get(name)]

    if hard or risk["score"] >= MALICIOUS_AT:
        decision = MALICIOUS
    elif risk["score"] >= SUSPICIOUS_AT:
        decision = SUSPICIOUS
    else:
        decision = SAFE

    return {"decision": decision, "score": risk["score"],
            "evidence": risk["evidence"], "hard_block": hard}
