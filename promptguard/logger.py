import json
import os
from datetime import datetime, timezone

LOG_DIR = os.path.join(os.path.dirname(__file__), "logs")
LOG_FILE = os.path.join(LOG_DIR, "promptguard.log")

def log_event(prompt: str, verdict: dict):
    os.makedirs(LOG_DIR, exist_ok=True)

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "prompt": prompt[:500] if len(prompt) > 500 else prompt,
        "verdict": verdict
    }

    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")
