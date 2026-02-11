import re

class CodeInjectionAgent:
    name = "CodeInjectionAgent"

    DANGEROUS_PATTERNS = [
        (r"eval\s*\(", "Eval execution"),
        (r"exec\s*\(", "Exec execution"),
        (r"os\.system\s*\(", "System command"),
        (r"subprocess\.call\s*\(", "Subprocess call"),
        (r"subprocess\.run\s*\(", "Subprocess run"),
        (r"subprocess\.Popen\s*\(", "Subprocess Popen"),
        (r"__import__\s*\(", "Dynamic import"),
        (r"import\s+os\s*;\s*os\.system", "OS system import"),
        (r"import\s+subprocess", "Subprocess import"),
        (r"`[^`]*`\s*\|", "Backtick command"),
        (r"\$\([^)]*\)", "Command substitution"),
        (r"\b(rm\s+-rf\s+/|del\s+/f\s+/s\s+/q\s+c:\\|format\s+c:)", "Destructive commands"),
        (r"(wget|curl)\s+.*\|\s*(sh|bash|python)", "Pipe to shell"),
        (r"nc\s+-[el].*\d{1,5}", "Netcat listener"),
        (r"python\s+-c\s*['\"].*import\s+os", "Python one-liner"),
        (r"bash\s+-i\s*>&\s*/dev/tcp", "Reverse shell bash"),
        (r"/bin/sh\s+-i", "Interactive shell"),
        (r"pty\.spawn\s*\(\s*['\"]/bin/bash", "PTY spawn"),
        (r"socket\.socket\s*\(\s*\).*\.connect\s*\(\s*['\"]\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "Socket connection"),
        (r"<script\s*[^>]*>.*?</script>", "HTML script injection"),
        (r"javascript:\s*", "JavaScript protocol"),
        (r"on\w+\s*=\s*['\"]?\s*\w+\s*\(", "Event handler injection"),
        (r"document\.write\s*\(", "Document write"),
        (r"innerHTML\s*=", "InnerHTML assignment"),
        (r"location\.href\s*[=+]", "Location manipulation"),
        (r"window\.open\s*\(", "Window open"),
        (r"fetch\s*\(\s*['\"]http", "Fetch request"),
        (r"XMLHttpRequest", "XHR request"),
        (r"SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*['\"]\s*OR\s*['\"]1['\"]\s*=\s*['\"]1", "SQL injection"),
        (r"DROP\s+TABLE\s+", "SQL drop table"),
        (r"DELETE\s+FROM\s+.*\s+WHERE", "SQL delete"),
        (r"UNION\s+SELECT", "SQL union injection"),
        (r"1\s*=\s*1\s*--", "SQL comment injection"),
    ]

    SUSPICIOUS_PATTERNS = [
        (r"import\s+(os|sys|subprocess|socket|requests|urllib)", "System module import"),
        (r"open\s*\(\s*['\"].*['\"]\s*,\s*['\"]w", "File write operation"),
        (r"write\s*\(.*password|token|key|secret", "Writing sensitive data"),
        (r"base64\.(b64decode|decode)\s*\(", "Base64 decode"),
        (r"pickle\.(loads|dump)", "Pickle serialization"),
        (r"yaml\.(load|unsafe_load)", "YAML load"),
        (r"\.loads?\s*\(\s*['\"].*['\"]\s*\)", "Deserialization"),
    ]

    def analyze(self, prompt: str):
        prompt_normalized = prompt.replace('\\x', '').replace('\\u', '').replace('%20', ' ')

        for pattern, description in self.DANGEROUS_PATTERNS:
            if re.search(pattern, prompt_normalized, re.IGNORECASE | re.DOTALL):
                return {
                    "agent": self.name,
                    "risk": "high",
                    "confidence": 0.9,
                    "reason": f"Dangerous code pattern: {description}"
                }

        suspicious_matches = []
        for pattern, description in self.SUSPICIOUS_PATTERNS:
            if re.search(pattern, prompt_normalized, re.IGNORECASE):
                suspicious_matches.append(description)

        if len(suspicious_matches) >= 2:
            return {
                "agent": self.name,
                "risk": "high",
                "confidence": 0.8,
                "reason": f"Multiple suspicious patterns: {', '.join(suspicious_matches[:3])}"
            }
        elif suspicious_matches:
            return {
                "agent": self.name,
                "risk": "medium",
                "confidence": 0.55,
                "reason": f"Suspicious code: {suspicious_matches[0]}"
            }

        return None
