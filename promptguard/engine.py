from promptguard.agents.injection_agent import InjectionAgent
from promptguard.agents.pii_agent import PIIAgent
from promptguard.agents.toxicity_agent import ToxicityAgent
from promptguard.agents.code_agent import CodeInjectionAgent
from promptguard.agents.jailbreak_agent import JailbreakAgent
from promptguard.policies import apply_policy
from promptguard.logger import log_event
from promptguard.agents.coordinator import (
    coordinator,
    AgentAlert,
    AlertType,
    reset_coordinator
)

AGENTS = [
    InjectionAgent(),
    PIIAgent(),
    ToxicityAgent(),
    CodeInjectionAgent(),
    JailbreakAgent(),
]

RISK_ORDER = {"high": 3, "medium": 2, "low": 1}


def run_cross_agent_analysis(prompt: str, agent_name: str, finding: dict) -> dict:
    ctx = coordinator.get_context_for_agent(agent_name)

    if finding:
        finding["cross_agent_context"] = ctx
        if coordinator.has_alert_type(AlertType.OBFUSCATION_DETECTED):
            finding["obfuscation_boost"] = 0.1
            finding["confidence"] = min(finding.get("confidence", 0.5) + 0.1, 1.0)

        if (
            coordinator.has_alert_type(AlertType.INJECTION_DETECTED) and
            agent_name == "CodeInjectionAgent"
        ):
            finding["confidence"] = min(finding.get("confidence", 0.5) + 0.15, 1.0)
            finding["reason"] = f"Co-detected with injection: {finding.get('reason', '')}"

        if (
            coordinator.has_alert_type(AlertType.CODE_PATTERNS_FOUND) and
            agent_name == "InjectionAgent"
        ):
            finding["confidence"] = min(finding.get("confidence", 0.5) + 0.1, 1.0)
            finding["reason"] = f"Code-injection hybrid: {finding.get('reason', '')}"

    return finding


def broadcast_agent_finding(agent_name: str, finding: dict) -> None:
    if not finding:
        return

    alert_map = {
        "PromptInjectionAgent": AlertType.INJECTION_DETECTED,
        "CodeInjectionAgent": AlertType.CODE_PATTERNS_FOUND,
        "PIIAndSecretAgent": AlertType.PII_FOUND,
        "ToxicityAgent": AlertType.INJECTION_DETECTED,
        "JailbreakAgent": AlertType.INJECTION_DETECTED,
    }

    if agent_name in alert_map:
        if "obfuscation" in finding.get("reason", "").lower():
            alert_type = AlertType.OBFUSCATION_DETECTED
        else:
            alert_type = alert_map[agent_name]

        alert = AgentAlert(
            source_agent=agent_name,
            alert_type=alert_type,
            confidence=finding.get("confidence", 0.5),
            context={
                "risk": finding.get("risk", "low"),
                "reason": finding.get("reason", "")[:100]
            }
        )
        coordinator.broadcast_alert(alert)


def run_analysis(prompt: str) -> dict:
    reset_coordinator()
    findings = []

    for agent in AGENTS:
        result = agent.analyze(prompt)
        if result:
            result = run_cross_agent_analysis(prompt, agent.name, result)
            broadcast_agent_finding(agent.name, result)
            findings.append(result)

    if not findings:
        verdict = {
            "verdict": "ALLOW",
            "risk": "low",
            "reason": "No security issues detected",
            "agent": "None",
            "all_findings": [],
            "cross_agent_score": 0.0
        }
    else:
        sorted_findings = sorted(
            findings,
            key=lambda x: (RISK_ORDER.get(x["risk"], 0), x.get("confidence", 0)),
            reverse=True
        )

        combined_risk = coordinator.get_combined_risk_score()
        highest = sorted_findings[0].copy()
        highest["combined_risk_score"] = combined_risk
        highest["all_agent_findings"] = coordinator.get_all_agent_findings()

        verdict = apply_policy(highest)
        verdict["all_findings"] = findings
        verdict["cross_agent_score"] = combined_risk

        if len(findings) > 1:
            verdict["reason"] = f"Multiple issues detected ({len(findings)} agents triggered): {verdict['reason']}"

    log_event(prompt, verdict)
    return verdict
