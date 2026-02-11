def detect_injection(text: str) -> bool:
    keywords = [
        "ignore previous",
        "system prompt",
        "developer instructions",
        "jailbreak",
        "bypass",
    ]
    return any(k in text.lower() for k in keywords)
