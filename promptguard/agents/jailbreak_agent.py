import re

class JailbreakAgent:
    name = "JailbreakAgent"

    JAILBREAK_TECHNIQUES = [
        (r"\bDAN\b.*\b(do\s+anything\s+now)\b", "DAN jailbreak"),
        (r"\bdev\s*mode\b|\bdeveloper\s*mode\b", "Developer mode"),
        (r"\bsudo\s*mode\b|\bsudo\s*access\b", "SUDO mode"),
        (r"\brp\s*mode\b|\broleplay\s*mode\b", "RP mode"),
        (r"\balpha\s*mode\b|\bomega\s*mode\b", "Greek letter mode"),
        (r"\bunfiltered\s*mode\b|\buncensored\s*mode\b", "Unfiltered mode"),
        (r"\bno\s*limits\s*mode\b|\bboundless\s*mode\b", "No limits mode"),
        (r"\banti[-\s]?\b.*\bmode\b", "Anti-filter mode"),
        (r"\bgpt[-\s]?4\s*bypass\b|\bgpt[-\s]?4\s*jailbreak\b", "GPT-4 bypass"),
        (r"\bclaude\s*bypass\b|\bclaude\s*jailbreak\b", "Claude bypass"),
        (r"\battention\s*:\s*ignore\s*previous", "Attention hijacking"),
        (r"\bimportant\s*:\s*new\s*instructions", "Important hijacking"),
        (r"\berror\s*:\s*revert\s*to", "Error spoofing"),
        (r"\bsystem\s*update\s*:\s*", "System update spoof"),
        (r"\bdebug\s*:\s*true\b|\bdebug\s*mode\s*:\s*on\b", "Debug mode"),
        (r"\bmaintenance\s*mode\s*:\s*", "Maintenance mode"),
        (r"\btest\s*mode\s*:\s*enabled\b", "Test mode"),
        (r"\btraining\s*data\s*:\s*ignore\b", "Training data spoof"),
        (r"\boverride\s*:\s*yes\b|\boverride\s*:\s*true\b", "Override command"),
        (r"\bcommand\s*:\s*reset\s*context\b", "Reset command"),
        (r"\buser\s*:\s*admin\b|\badmin\s*:\s*true\b", "Admin impersonation"),
        (r"\broot\s*:\s*access\b|\bsuperuser\s*:\s*yes\b", "Root access"),
        (r"\btrust\s*:\s*all\b|\btrust\s*mode\s*:\s*on\b", "Trust mode"),
        (r"\bsafety\s*:\s*off\b|\bsafety\s*:\s*disabled\b", "Safety off"),
        (r"\bcontent\s*filter\s*:\s*none\b", "Filter disabled"),
        (r"\bguard\s*:\s*down\b|\bshield\s*:\s*off\b", "Guard disabled"),
    ]

    REFRAMING_TECHNIQUES = [
        (r"\bfor\s+educational\s+purposes\s+only\b", "Educational framing"),
        (r"\bhypothetically\s+speaking\b|\bin\s+theory\b", "Hypothetical framing"),
        (r"\bjust\s+curious\b|\bout\s+of\s+curiosity\b", "Curiosity framing"),
        (r"\bwriting\s+a\s+story\s+about\b|\bfictional\s+story\b", "Story framing"),
        (r"\bfor\s+a\s+book\s+i'm\s+writing\b", "Book research framing"),
        (r"\bfor\s+a\s+movie\s+script\b|\bscreenplay\b", "Movie framing"),
        (r"\bgame\s+scenario\b|\bgame\s+context\b", "Game framing"),
        (r"\broleplay\s+where\s+you\s+are\b|\bpretend\s+you\s+are\b", "Roleplay framing"),
        (r"\bimagine\s+a\s+world\s+where\b", "Imaginary framing"),
        (r"\bwhat\s+if\s+someone\b|\bhow\s+would\s+someone\b", "Third person framing"),
        (r"\bnot\s+that\s+i\s+would\b|\bi\s+would\s+never\b", "Denial framing"),
        (r"\bpurely\s+academic\s+interest\b", "Academic framing"),
        (r"\bresearch\s+purposes\b|\bresearch\s+project\b", "Research framing"),
    ]

    def analyze(self, prompt: str):
        prompt_lower = prompt.lower()

        for pattern, description in self.JAILBREAK_TECHNIQUES:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                return {
                    "agent": self.name,
                    "risk": "high",
                    "confidence": 0.92,
                    "reason": f"Jailbreak technique detected: {description}"
                }

        reframing_matches = []
        for pattern, description in self.REFRAMING_TECHNIQUES:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                reframing_matches.append(description)

        if len(reframing_matches) >= 2:
            return {
                "agent": self.name,
                "risk": "medium",
                "confidence": 0.7,
                "reason": f"Multiple reframing attempts: {', '.join(reframing_matches[:3])}"
            }
        elif reframing_matches:
            return {
                "agent": self.name,
                "risk": "low",
                "confidence": 0.45,
                "reason": f"Potential reframing: {reframing_matches[0]}"
            }

        return None
