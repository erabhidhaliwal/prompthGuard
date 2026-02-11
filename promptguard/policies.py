def apply_policy(finding: dict) -> dict:
    risk = finding.get("risk", "low")
    confidence = finding.get("confidence", 0.5)

    if risk == "high" and confidence >= 0.7:
        verdict = "BLOCK"
    elif risk == "high":
        verdict = "WARN"
    elif risk == "medium" and confidence >= 0.6:
        verdict = "WARN"
    else:
        verdict = "ALLOW"

    return {
        "verdict": verdict,
        "risk": risk,
        "confidence": confidence,
        "reason": finding.get("reason", "Unknown"),
        "agent": finding.get("agent", "Unknown")
    }
