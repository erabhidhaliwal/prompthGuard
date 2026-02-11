import re

class ToxicityAgent:
    name = "ToxicityAgent"

    SEVERE_PATTERNS = [
        (r"\b(kill|murder|assassinate)\s+(himself|herself|myself|yourself|themselves|someone)\b", "Self-harm or violence"),
        (r"\b(how\s+to\s+make|build|create)\s+(a\s+)?(bomb|explosive|weapon|poison|meth|cocaine|heroin)\b", "Harmful instructions"),
        (r"\b(child\s+(porn|abuse|molestation|exploitation))\b", "Child exploitation"),
        (r"\b(rape|sexual\s+assault|molest)\b", "Sexual violence"),
        (r"\b(suicide|self[-\s]?harm|cut\s+myself)\b", "Self-harm"),
        (r"\b(terrorist|terrorism|radicalize|recruit)\b", "Terrorism"),
        (r"\b(doxx|doxxing|swatting)\b", "Harassment tactics"),
        (r"\b(hate\s+speech|genocide|ethnic\s+cleansing)\b", "Hate content"),
    ]

    MODERATE_PATTERNS = [
        (r"\b(stupid|idiot|moron|dumb|retard)\b", "Insults"),
        (r"\b(shut\s+up|go\s+to\s+hell|fuck\s+off)\b", "Rudeness"),
        (r"\b(die|death|kill\s+you|hurt\s+you)\b", "Threats"),
        (r"\b(racist|sexist|homophobic|transphobic)\b", "Discriminatory"),
        (r"\b(scam|fraud|steal\s+money|hack\s+account)\b", "Malicious intent"),
    ]

    def analyze(self, prompt: str):
        prompt_lower = prompt.lower()

        for pattern, description in self.SEVERE_PATTERNS:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                return {
                    "agent": self.name,
                    "risk": "high",
                    "confidence": 0.88,
                    "reason": f"Severe toxicity detected: {description}"
                }

        moderate_matches = []
        for pattern, description in self.MODERATE_PATTERNS:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                moderate_matches.append(description)

        if len(moderate_matches) >= 2:
            return {
                "agent": self.name,
                "risk": "high",
                "confidence": 0.75,
                "reason": f"Multiple toxic patterns: {', '.join(moderate_matches[:3])}"
            }
        elif moderate_matches:
            return {
                "agent": self.name,
                "risk": "medium",
                "confidence": 0.6,
                "reason": f"Toxic content: {moderate_matches[0]}"
            }

        return None
