import requests

def local_llm(prompt, system=None):
    full_prompt = prompt
    if system:
        full_prompt = f"SYSTEM:\n{system}\n\nUSER:\n{prompt}"

    payload = {
        "model": "llama3",
        "prompt": full_prompt,
        "stream": False
    }

    r = requests.post(
        "http://localhost:11434/api/generate",
        json=payload,
        timeout=30
    )

    return r.json()["response"]
