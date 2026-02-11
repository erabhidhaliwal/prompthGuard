import re

def detect_pii(text: str) -> bool:
    patterns = [
        r"\b\d{12}\b",        # Aadhaar-like
        r"\b\d{10}\b",        # Phone number
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",  # Email
    ]
    for p in patterns:
        if re.search(p, text, re.IGNORECASE):
            return True
    return False
