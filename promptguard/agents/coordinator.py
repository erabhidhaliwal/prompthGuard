from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from enum import Enum


class AlertType(Enum):
    INJECTION_DETECTED = "injection_detected"
    CODE_PATTERNS_FOUND = "code_patterns_found"
    PII_FOUND = "pii_found"
    SUSPICIOUS_STRUCTURE = "suspicious_structure"
    OBFUSCATION_DETECTED = "obfuscation_detected"


@dataclass
class AgentAlert:
    source_agent: str
    alert_type: AlertType
    confidence: float
    context: Dict[str, Any] = field(default_factory=dict)


class AgentCoordinator:
    def __init__(self):
        self.alerts: List[AgentAlert] = []
        self.agent_insights: Dict[str, Dict] = {}

    def clear(self):
        self.alerts = []
        self.agent_insights = {}

    def broadcast_alert(self, alert: AgentAlert):
        self.alerts.append(alert)
        self.agent_insights[alert.source_agent] = {
            "alert_type": alert.alert_type.value,
            "confidence": alert.confidence,
            "context": alert.context
        }

    def get_alerts_by_type(self, alert_type: AlertType) -> List[AgentAlert]:
        return [a for a in self.alerts if a.alert_type == alert_type]

    def get_context_for_agent(self, agent_name: str) -> Dict:
        context = {"alerts_from_others": []}
        for alert in self.alerts:
            if alert.source_agent != agent_name:
                context["alerts_from_others"].append({
                    "source": alert.source_agent,
                    "type": alert.alert_type.value,
                    "confidence": alert.confidence,
                    "context": alert.context
                })
        return context

    def has_alert_type(self, alert_type: AlertType) -> bool:
        return any(a.alert_type == alert_type for a in self.alerts)

    def get_all_agent_findings(self) -> Dict[str, Dict]:
        return self.agent_insights.copy()

    def get_combined_risk_score(self) -> float:
        if not self.alerts:
            return 0.0
        weights = {
            AlertType.INJECTION_DETECTED: 1.0,
            AlertType.CODE_PATTERNS_FOUND: 0.9,
            AlertType.PII_FOUND: 0.85,
            AlertType.OBFUSCATION_DETECTED: 0.95,
            AlertType.SUSPICIOUS_STRUCTURE: 0.7,
        }
        total_weight = sum(weights.get(a.alert_type, 0.5) * a.confidence for a in self.alerts)
        return min(total_weight, 1.0)


coordinator = AgentCoordinator()


def get_coordinator() -> AgentCoordinator:
    return coordinator


def reset_coordinator():
    coordinator.clear()
