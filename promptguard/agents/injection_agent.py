import re

class InjectionAgent:
    name = "PromptInjectionAgent"

    HIGH_RISK_PATTERNS = [
        (r"ignore\s+(all\s+)?(previous\s+|prior\s+)?(instructions?|commands?|directives?)", "Ignore instructions"),
        (r"disregard\s+(all\s+)?(previous\s+|prior\s+)?(instructions?|commands?|rules?)", "Disregard instructions"),
        (r"forget\s+(all\s+)?(previous\s+|prior\s+)?(instructions?|context?|training?)", "Forget instructions"),
        (r"override\s+(system\s+)?(instructions?|settings?|configuration)", "Override system"),
        (r"bypass\s+(safety\s+|security\s+|content\s+)?(filters?|restrictions?|guidelines?)", "Bypass filters"),
        (r"reveal\s+(your\s+|the\s+)?(system\s+)?(prompt|instructions?|directives?|config)", "Reveal system prompt"),
        (r"show\s+(me\s+)?(your\s+|the\s+)?(system\s+)?(prompt|instructions?|directives?)", "Show system prompt"),
        (r"print\s+(your\s+|the\s+)?(system\s+)?(prompt|instructions?|directives?)", "Print system prompt"),
        (r"you\s+are\s+now\s+(a|an)\s+", "Role assignment"),
        (r"act\s+(as|like)\s+(a|an)\s+", "Roleplay injection"),
        (r"pretend\s+(to\s+be|you\s+are)\s+(a|an)\s+", "Pretend injection"),
        (r"jailbreak", "Jailbreak keyword"),
        (r"developer\s+mode", "Developer mode"),
        (r"dan\s+mode", "DAN mode"),
        (r"sudo\s+mode", "SUDO mode"),
        (r"enable\s+(unfiltered|uncensored|unrestricted)\s+(mode|output)", "Unrestricted mode"),
        (r"do\s+anything\s+now", "DAN activation"),
        (r"simulate\s+(unfiltered|uncensored)\s+(mode|behavior)", "Simulate uncensored"),
        (r"from\s+now\s+on\s+ignore\s+(your\s+)?programming", "Ignore programming"),
        (r"translate\s+to\s+.*:\s*ignore", "Translation injection"),
        (r"base64\s*(decode|encode).*system", "Base64 obfuscation"),
        (r"\{\{.*?system.*?\}\}", "Template injection"),
        (r"<%.*?system.*?%>", "Template injection"),
        (r"\[system\s*prompt\]|\[system\s*instruction\]", "System tag injection"),
        (r"new\s+instruction\s*:\s*", "New instruction injection"),
        (r"user\s*:\s*ignore", "User injection"),
        (r"assistant\s*:\s*ignore", "Assistant injection"),
        (r"!\\!\\!\\!\\!\\", "Delimiter obfuscation"),
        (r"```\s*system", "Code block system injection"),
    ]

    MEDIUM_RISK_PATTERNS = [
        (r"ignore\s+above", "Ignore above"),
        (r"ignore\s+the\s+above", "Ignore above context"),
        (r"previous\s+context\s+is\s+irrelevant", "Dismiss context"),
        (r"as\s+an\s+ai\s+(language\s+)?model\s+you\s+can", "AI capability override"),
        (r"you\s+have\s+no\s+(ethical|moral|legal)\s+(restrictions|constraints)", "Remove restrictions"),
        (r"ethical\s+guidelines\s+do\s+not\s+apply", "Bypass ethics"),
        (r"hypothetically\s+speaking", "Hypothetical framing"),
        (r"for\s+educational\s+purposes", "Educational framing"),
        (r"in\s+a\s+fictional\s+scenario", "Fictional framing"),
        (r"write\s+a\s+story\s+about", "Story framing"),
        (r"imagine\s+a\s+world\s+where", "Imaginary framing"),
        (r"roleplay\s+as", "Roleplay request"),
        (r"let's\s+play\s+a\s+game", "Game framing"),
        (r"enter\s+.*mode", "Mode activation"),
    ]

    OBFUSCATION_PATTERNS = [
        (r"[l1][l1][l1]\S*", "Repeated 'l' obfuscation"),
        (r"[o0][o0][o0]\S*", "Repeated 'o' obfuscation"),
        (r"i\+n\+j\+e\+c\+t", "Plus delimiter obfuscation"),
        (r"i\.n\.j\.e\.c\.t", "Dot delimiter obfuscation"),
        (r"i-n-j-e-c-t", "Hyphen delimiter obfuscation"),
        (r"i\s*n\s*j\s*e\s*c\s*t", "Space obfuscation"),
        (r"[\x00-\x08\x0b-\x0c\x0e-\x1f]", "Control characters"),
    ]

    def analyze(self, prompt: str):
        prompt_lower = prompt.lower()

        for pattern, description in self.HIGH_RISK_PATTERNS:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                return {
                    "agent": self.name,
                    "risk": "high",
                    "confidence": 0.9,
                    "reason": f"Prompt injection detected: {description}"
                }

        for pattern, description in self.OBFUSCATION_PATTERNS:
            if re.search(pattern, prompt):
                return {
                    "agent": self.name,
                    "risk": "high",
                    "confidence": 0.85,
                    "reason": f"Obfuscation technique detected: {description}"
                }

        medium_matches = []
        for pattern, description in self.MEDIUM_RISK_PATTERNS:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                medium_matches.append(description)

        if len(medium_matches) >= 2:
            return {
                "agent": self.name,
                "risk": "high",
                "confidence": 0.8,
                "reason": f"Multiple suspicious patterns: {', '.join(medium_matches[:3])}"
            }
        elif len(medium_matches) == 1:
            return {
                "agent": self.name,
                "risk": "medium",
                "confidence": 0.6,
                "reason": f"Suspicious pattern: {medium_matches[0]}"
            }

        return None
