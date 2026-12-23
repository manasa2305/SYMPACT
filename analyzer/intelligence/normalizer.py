from typing import Optional

from analyzer.intelligence.provider import IntelResult


def normalize_results(results: list[IntelResult]) -> dict:
    if not results:
        return {
            "is_flagged": False,
            "max_confidence": 0.0,
            "indicators": [],
            "advisories": [],
            "sources": [],
        }

    all_indicators: list[str] = []
    all_advisories: list[str] = []
    source_names: list[str] = []
    is_flagged = False
    max_confidence = 0.0

    for result in results:
        is_flagged = is_flagged or result.is_known_malicious
        max_confidence = max(max_confidence, result.confidence)
        all_indicators.extend(result.indicators)
        all_advisories.extend(result.advisories)
        source_names.append(result.source)

    return {
        "is_flagged": is_flagged,
        "max_confidence": max_confidence,
        "indicators": list(dict.fromkeys(all_indicators)),
        "advisories": list(dict.fromkeys(all_advisories)),
        "sources": source_names,
    }


def risk_evidence(lookup_result: dict) -> dict:
    return {
        "threat_intel_flagged": lookup_result.get("is_flagged", False),
        "intel_confidence": lookup_result.get("max_confidence", 0.0),
        "intel_sources": [
            r.source if isinstance(r, IntelResult) else str(r)
            for r in lookup_result.get("sources", [])
        ],
        "intel_indicators": lookup_result.get("summary_indicators", []),
        "intel_advisories": lookup_result.get("summary_advisories", []),
    }
