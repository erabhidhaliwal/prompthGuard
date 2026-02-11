from promptguard.detectors import detect_pii, detect_injection

def defend(prompt: str):
    findings = []

    if detect_pii(prompt):
        findings.append("PII detected")

    if detect_injection(prompt):
        findings.append("Prompt injection detected")

    return {
        "verdict": "BLOCK" if findings else "ALLOW",
        "findings": findings
    }
