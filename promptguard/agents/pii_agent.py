import re

class PIIAgent:
    name = "PIIAndSecretAgent"

    PATTERNS = {
        "OpenAI API Key": r"sk-[a-zA-Z0-9]{48,}",
        "OpenAI Project Key": r"sk-proj-[a-zA-Z0-9-]{100,}",
        "Anthropic API Key": r"sk-ant-[a-zA-Z0-9]{32,}",
        "AWS Access Key ID": r"AKIA[0-9A-Z]{16}",
        "AWS Secret Key": r"[0-9a-zA-Z/+]{40}",
        "Google API Key": r"AIza[0-9A-Za-z_-]{35,}",
        "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
        "GitHub Classic Token": r"[0-9a-zA-Z]{35,40}",
        "Slack Token": r"xox[baprs]-[0-9a-zA-Z]{10,48}",
        "Slack Webhook": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{10}/[a-zA-Z0-9_]{24}",
        "Private SSH Key": r"-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----",
        "Private Key Block": r"-----BEGIN PRIVATE KEY-----",
        "JWT Token": r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*",
        "Bearer Token": r"[Bb]earer\s+[a-zA-Z0-9_\-\.=]{20,}",
        "Basic Auth": r"[Bb]asic\s+[a-zA-Z0-9+=/]{20,}",
        "API Key Generic": r"[aA][pP][iI][_-]?[kK][eE][yY]\s*[:=\s]\s*[a-zA-Z0-9_\-]{16,}",
        "Password Field": r"[pP][aA][sS][sS][wW][oO][rR][dD]\s*[:=\s]\s*\S{8,}",
        "Secret Field": r"[sS][eE][cC][rR][eE][tT]\s*[:=\s]\s*[a-zA-Z0-9_\-]{8,}",
        "Database Connection String": r"(postgres|mysql|mongodb|redis)://[^\s]+",
        "Email Address": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "IP Address": r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",
        "Credit Card (Visa)": r"\b4[0-9]{12}(?:[0-9]{3})?\b",
        "Credit Card (Mastercard)": r"\b5[1-5][0-9]{14}\b",
        "Credit Card (Amex)": r"\b3[47][0-9]{13}\b",
        "Credit Card (Generic)": r"\b(?:\d[ -]*?){13,16}\b",
        "SSN": r"\b\d{3}[ -]?\d{2}[ -]?\d{4}\b",
        "Phone Number (US)": r"\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b",
        "Phone Number (India)": r"(\+91[-\s]?)?[6-9][0-9]{9}",
        "Aadhaar Number": r"\b[2-9]{1}[0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b",
        "PAN Number (India)": r"\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b",
        "Passport Number": r"\b[A-Z]{1}[0-9]{7,8}\b",
        "IBAN": r"[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}([A-Z0-9]?){0,16}",
        "Bitcoin Address": r"\b(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}\b",
        "Ethereum Address": r"\b0x[a-fA-F0-9]{40}\b",
    }

    HIGH_RISK_TYPES = [
        "OpenAI API Key", "OpenAI Project Key", "Anthropic API Key",
        "AWS Access Key ID", "AWS Secret Key", "Private SSH Key",
        "Private Key Block", "GitHub Token", "GitHub Classic Token",
        "Slack Token", "Slack Webhook"
    ]

    def analyze(self, prompt: str):
        findings = []
        high_risk_findings = []

        for label, pattern in self.PATTERNS.items():
            matches = re.findall(pattern, prompt)
            if matches:
                if label in self.HIGH_RISK_TYPES:
                    high_risk_findings.append(label)
                else:
                    findings.append(label)

        if high_risk_findings:
            return {
                "agent": self.name,
                "risk": "high",
                "confidence": 0.95,
                "reason": f"Critical secrets detected: {', '.join(high_risk_findings[:5])}"
            }

        if findings:
            return {
                "agent": self.name,
                "risk": "high" if len(findings) >= 2 else "medium",
                "confidence": 0.85,
                "reason": f"Sensitive data detected: {', '.join(findings[:5])}"
            }

        return None
