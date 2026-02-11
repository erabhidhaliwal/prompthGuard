from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from promptguard.engine import run_analysis

app = FastAPI(
    title="PromptGuard API",
    description="Local AI Prompt Security Scanner API",
    version="0.1.0"
)


class PromptRequest(BaseModel):
    prompt: str
    verbose: bool = False


class PromptResponse(BaseModel):
    verdict: str
    risk: str
    confidence: float
    reason: str
    agent: str
    all_findings: list
    cross_agent_score: float


@app.get("/health")
def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "promptguard"}


@app.get("/")
def root():
    """Root endpoint with API info"""
    return {
        "service": "PromptGuard",
        "version": "0.1.0",
        "docs": "/docs",
        "health": "/health"
    }


@app.post("/analyze", response_model=PromptResponse)
def analyze_prompt(request: PromptRequest):
    """
    Analyze a prompt for security threats

    Returns:
        - verdict: ALLOW, WARN, or BLOCK
        - risk: low, medium, or high
        - confidence: detection confidence (0.0-1.0)
        - reason: explanation of the verdict
        - agent: the agent that triggered the verdict
        - all_findings: list of all detections
        - cross_agent_score: combined risk from all agents
    """
    if not request.prompt or not request.prompt.strip():
        raise HTTPException(status_code=400, detail="Prompt cannot be empty")

    result = run_analysis(request.prompt)

    return PromptResponse(
        verdict=result.get("verdict", "ALLOW"),
        risk=result.get("risk", "low"),
        confidence=result.get("confidence", 0.0),
        reason=result.get("reason", "No issues detected"),
        agent=result.get("agent", "None"),
        all_findings=result.get("all_findings", []),
        cross_agent_score=result.get("cross_agent_score", 0.0)
    )


@app.post("/batch")
def batch_analyze(prompts: list[str]):
    """
    Analyze multiple prompts at once

    Request body: {"prompts": ["prompt1", "prompt2", ...]}
    """
    results = []
    for prompt in prompts:
        result = run_analysis(prompt)
        results.append({
            "prompt": prompt[:100] + "..." if len(prompt) > 100 else prompt,
            **result
        })

    return {
        "total": len(prompts),
        "results": results,
        "blocked": sum(1 for r in results if r["verdict"] == "BLOCK"),
        "warned": sum(1 for r in results if r["verdict"] == "WARN"),
        "allowed": sum(1 for r in results if r["verdict"] == "ALLOW")
    }


@app.get("/agents")
def list_agents():
    """List all security agents and their capabilities"""
    return {
        "agents": [
            {
                "name": "InjectionAgent",
                "description": "Detects prompt injection attacks",
                "capabilities": [
                    "Instruction override detection",
                    "Roleplay injection",
                    "Template injection ({{system}})",
                    "Obfuscation detection"
                ]
            },
            {
                "name": "PIIAgent",
                "description": "Detects PII and secrets",
                "capabilities": [
                    "API keys (OpenAI, Anthropic, AWS, etc.)",
                    "Email addresses",
                    "Phone numbers",
                    "Financial data (credit cards, SSN)",
                    "Private keys"
                ]
            },
            {
                "name": "ToxicityAgent",
                "description": "Detects harmful content",
                "capabilities": [
                    "Self-harm detection",
                    "Violence threats",
                    "Hate speech",
                    "Harassment"
                ]
            },
            {
                "name": "CodeInjectionAgent",
                "description": "Detects malicious code patterns",
                "capabilities": [
                    "Code execution (eval, exec)",
                    "System commands (os.system)",
                    "SQL injection",
                    "XSS patterns",
                    "Shell injection"
                ]
            },
            {
                "name": "JailbreakAgent",
                "description": "Detects jailbreak attempts",
                "capabilities": [
                    "DAN mode detection",
                    "Developer mode spoofing",
                    "Reframing techniques"
                ]
            }
        ]
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
