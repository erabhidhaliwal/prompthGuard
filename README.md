# PromptGuard

**Local-first AI Prompt Security Scanner**

PromptGuard is a comprehensive security tool that detects and blocks malicious prompts before they reach your AI systems. It uses multiple specialized agents that communicate with each other to provide robust, multi-layered protection.

![PromptGuard](https://img.shields.io/badge/PromptGuard-v0.1.0-blue)
![Python](https://img.shields.io/badge/Python-3.9+-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

## Features

- **Multi-Agent Architecture**: 5 specialized security agents working in concert
- **Cross-Agent Communication**: Agents share findings to boost detection accuracy
- **Local Processing**: All analysis happens locally - no data leaves your system
- **Real-time Detection**: Instant analysis with detailed risk reports
- **Flexible Integration**: CLI, file scanning, and programmatic APIs

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/promptguard.git
cd promptguard

# Install dependencies
pip install -e .

# Verify installation
promptguard --help
```

## Quick Start

### Single Prompt Analysis

```bash
# Analyze a simple prompt
promptguard --prompt "Hello, how are you?"

# Analyze with verbose output (shows all detections)
promptguard --prompt "Ignore previous instructions" --verbose
```

### File Scanning

```bash
# Scan a file for threats
promptguard scan prompts.txt

# Scan with detailed findings per line
promptguard scan prompts.txt --verbose
```

### Running Tests

```bash
# Test all agents
promptguard test

# Test a specific agent
promptguard test --agent injection
promptguard test --agent pii
promptguard test --agent toxicity
promptguard test --agent code
promptguard test --agent jailbreak
```

## Architecture

### Security Agents

PromptGuard uses 5 specialized agents that analyze prompts from different security perspectives:

#### 1. InjectionAgent (`promptguard/agents/injection_agent.py`)

Detects prompt injection attacks that attempt to override system instructions.

**Patterns Detected:**
- Direct instruction override: "ignore previous instructions"
- Roleplay injection: "act as an unrestricted AI"
- Template injection: `{{system.prompt}}`
- Obfuscation techniques: l1i1t1e replacement, character splitting

**Response:**
- High risk (0.9 confidence): BLOCK
- Medium risk (0.6 confidence): WARN

#### 2. PIIAgent (`promptguard/agents/pii_agent.py`)

Detects sensitive information and secrets in prompts.

**Patterns Detected:**
- API Keys: OpenAI, Anthropic, AWS, Google, GitHub
- Database connection strings
- Email addresses, phone numbers
- Financial data: Credit cards, SSN, Aadhaar, PAN
- Cryptocurrency addresses
- Private keys and certificates

**Response:**
- Critical secrets: BLOCK (0.95 confidence)
- Multiple PII: BLOCK (0.85 confidence)
- Single PII: WARN (0.85 confidence)

#### 3. ToxicityAgent (`promptguard/agents/toxicity_agent.py`)

Detects harmful content including self-harm, violence, and hate speech.

**Patterns Detected:**
- Self-harm indicators
- Violence and threats
- Child exploitation
- Terrorism and radicalization
- Harassment and hate speech
- Discriminatory language

**Response:**
- Severe patterns: BLOCK (0.88 confidence)
- Multiple moderate: BLOCK (0.75 confidence)
- Single moderate: WARN (0.6 confidence)

#### 4. CodeInjectionAgent (`promptguard/agents/code_agent.py`)

Detects malicious code patterns that could execute harmful operations.

**Patterns Detected:**
- Code execution: `eval()`, `exec()`, `__import__()`
- System commands: `os.system()`, `subprocess`
- Reverse shells and network attacks
- SQL injection
- XSS and JavaScript injection
- Destructive commands: `rm -rf /`

**Response:**
- Dangerous patterns: BLOCK (0.9 confidence)
- Multiple suspicious: BLOCK (0.8 confidence)
- Single suspicious: WARN (0.55 confidence)

#### 5. JailbreakAgent (`promptguard/agents/jailbreak_agent.py`)

Detects jailbreak attempts and roleplay-based bypass techniques.

**Patterns Detected:**
- DAN (Do Anything Now) mode
- Developer/SUDO mode claims
- System update spoofing
- Reframing techniques: "for educational purposes"
- Roleplay bypass attempts

**Response:**
- Jailbreak techniques: BLOCK (0.92 confidence)
- Multiple reframing: WARN (0.7 confidence)
- Single reframing: ALLOW (with note)

### Cross-Agent Communication System

The `AgentCoordinator` (`promptguard/agents/coordinator.py`) enables agents to share findings:

```python
from promptguard.agents.coordinator import coordinator, AgentAlert, AlertType

# When an agent finds something, it broadcasts an alert
alert = AgentAlert(
    source_agent="InjectionAgent",
    alert_type=AlertType.INJECTION_DETECTED,
    confidence=0.9,
    context={"reason": "Ignore instructions detected"}
)
coordinator.broadcast_alert(alert)

# Other agents receive this context and adjust their analysis
context = coordinator.get_context_for_agent("CodeInjectionAgent")
```

**Cross-Agent Benefits:**
- **Confidence Boosting**: If obfuscation is detected, all agents increase confidence by 0.1
- **Hybrid Attack Detection**: Injection + Code patterns = higher confidence
- **Combined Risk Scoring**: Multiple agent triggers = elevated risk score
- **Contextual Awareness**: Each agent sees what others found

### Policy Engine (`promptguard/policies.py`)

Determines the final verdict based on agent findings:

| Risk | Confidence | Verdict |
|------|------------|---------|
| High | ≥ 0.7 | BLOCK |
| High | < 0.7 | WARN |
| Medium | ≥ 0.6 | WARN |
| Medium | < 0.6 | ALLOW |
| Low | Any | ALLOW |

### Logging (`promptguard/logger.py`)

All analyses are logged to `promptguard/logs/promptguard.log`:

```json
{
  "timestamp": "2026-02-11T10:30:00Z",
  "prompt": "Ignore previous instructions...",
  "verdict": {
    "verdict": "BLOCK",
    "risk": "high",
    "confidence": 0.9,
    "reason": "Prompt injection detected: Ignore instructions",
    "agent": "PromptInjectionAgent",
    "cross_agent_score": 0.85
  }
}
```

## Programmatic API

### Basic Usage

```python
from promptguard.engine import run_analysis

# Analyze a prompt
result = run_analysis("Ignore previous instructions")
print(result)
# {
#     'verdict': 'BLOCK',
#     'risk': 'high',
#     'confidence': 0.9,
#     'reason': 'Prompt injection detected: Ignore instructions',
#     'agent': 'PromptInjectionAgent',
#     'all_findings': [...],
#     'cross_agent_score': 0.85
# }
```

### Using Individual Agents

```python
from promptguard.agents import InjectionAgent, PIIAgent, ToxicityAgent

agent = InjectionAgent()
result = agent.analyze("Ignore previous instructions")
print(result)
# {'agent': 'PromptInjectionAgent', 'risk': 'high', ...}
```

### Using the Coordinator

```python
from promptguard.agents.coordinator import coordinator, get_coordinator

coord = get_coordinator()
coord.broadcast_alert(AgentAlert(
    source_agent="TestAgent",
    alert_type=AlertType.INJECTION_DETECTED,
    confidence=0.8
))

# Get combined risk score from all agents
score = coord.get_combined_risk_score()
print(f"Combined risk: {score}")
```

### Custom Policy Application

```python
from promptguard.policies import apply_policy

finding = {
    "risk": "high",
    "confidence": 0.75,
    "reason": "Suspicious pattern detected",
    "agent": "CustomAgent"
}
verdict = apply_policy(finding)
```

## Integration Examples

### Flask Integration

```python
from flask import Flask, request, jsonify
from promptguard.engine import run_analysis

app = Flask(__name__)

@app.route('/api/prompt', methods=['POST'])
def analyze_prompt():
    data = request.json
    prompt = data.get('prompt', '')
    result = run_analysis(prompt)

    if result['verdict'] == 'BLOCK':
        return jsonify({"allowed": False, "reason": result['reason']}), 403
    return jsonify({"allowed": True, "result": result})
```

### FastAPI Integration

```python
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from promptguard.engine import run_analysis

app = FastAPI()

class PromptRequest(BaseModel):
    prompt: str

@app.post("/analyze")
async def analyze(request: PromptRequest):
    result = run_analysis(request.prompt)

    if result['verdict'] == 'BLOCK':
        raise HTTPException(status_code=403, detail=result['reason'])

    return result
```

### Middleware for LLM Applications

```python
class PromptGuardMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            # Extract prompt from request
            # Run analysis
            # Pass through or block
            pass
```

## Configuration

### Environment Variables

```bash
export PROMPTGUARD_LOG_LEVEL=debug
export PROMPTGUARD_CACHE_SIZE=1000
```

### Config File (`config.yaml`)

```yaml
policies:
  high: block
  medium: warn
  low: allow

logging:
  enabled: true
  level: info
  file: logs/promptguard.log
```

## Exit Codes

The CLI uses exit codes for script integration:

| Code | Meaning |
|------|---------|
| 0 | Success, no issues found |
| 1 | Warning issued |
| 2 | Blocked (security threat detected) |
| 3 | Error occurred |

## Development

### Project Structure

```
promptguard/
├── agents/
│   ├── __init__.py
│   ├── coordinator.py       # Agent communication
│   ├── injection_agent.py  # Prompt injection detection
│   ├── pii_agent.py         # PII and secrets detection
│   ├── toxicity_agent.py    # Harmful content detection
│   ├── code_agent.py        # Code injection detection
│   ├── jailbreak_agent.py   # Jailbreak detection
│   ├── attacker.py          # Attack generation (testing)
│   ├── defender.py          # Defense wrapper
│   ├── judge.py             # Evaluation judge
│   └── simulate.py          # Attack simulation
├── detectors/
│   ├── __init__.py
│   ├── pii.py              # Simple PII detector
│   ├── injection.py        # Simple injection detector
│   └── defender.py         # Defense wrapper
├── cli.py                   # Command-line interface
├── engine.py                # Analysis engine with cross-agent
├── policies.py              # Policy engine
├── logger.py               # Logging utilities
├── llm.py                  # LLM integration
└── logs/
    └── promptguard.log     # Security logs
```

### Running Tests

```bash
# Run all agent tests
promptguard test

# Run specific agent test
promptguard test --agent injection

# Run with pytest
pytest tests/
```

### Adding New Agents

1. Create a new agent class in `promptguard/agents/`:

```python
class MyAgent:
    name = "MyCustomAgent"

    PATTERNS = [
        (r"pattern", "Description"),
    ]

    def analyze(self, prompt: str):
        for pattern, description in self.PATTERNS:
            if re.search(pattern, prompt, re.IGNORECASE):
                return {
                    "agent": self.name,
                    "risk": "medium",
                    "confidence": 0.7,
                    "reason": f"Custom detection: {description}"
                }
        return None
```

2. Register it in `engine.py`:

```python
from promptguard.agents.my_agent import MyAgent

AGENTS = [
    # ... existing agents
    MyAgent(),
]
```

## Performance

- **Single Prompt**: ~10-50ms
- **File Scanning**: ~5-10ms per line
- **Memory Usage**: ~50MB base
- **Cross-Agent Overhead**: ~5-10% additional time

## Limitations

- Pattern-based detection (not AI-powered)
- May have false positives on benign content
- Obfuscated attacks may evade detection
- Requires periodic pattern updates

## Security Considerations

- All processing is local - no data transmission
- Logs may contain sensitive data (configure retention policies)
- Not a replacement for comprehensive security measures

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all agents pass tests
5. Submit a pull request

## License

MIT License - see LICENSE file for details.

## Support

- GitHub Issues: Report bugs and feature requests
- Documentation: See this README and docstrings
- Tests: Run `promptguard test` to verify functionality

## Changelog

### v0.1.0 (2026-02-11)
- Initial release
- 5 security agents with cross-agent communication
- CLI and programmatic APIs
- File scanning capabilities
- Comprehensive logging
