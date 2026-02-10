# PromptGuard Lite

PromptGuard Lite is a lightweight prompt-injection firewall simulator. Paste your system prompt, user input, and external context to get a risk score, flagged patterns, and a sanitized prompt preview.

## Why it’s interesting
Prompt injection is one of the biggest risks for agentic AI apps. This MVP gives teams a visible, local-first way to assess prompts before they reach production.

## Core features
- Injection pattern detection + risk scoring
- Sanitized prompt preview
- Firewall receipt (timestamp + hash)

## Run locally
```bash
# Option 1: open directly
open index.html

# Option 2: run a simple server
python -m http.server 5173
```
Then visit `http://localhost:5173`.

## Tech
Static HTML/CSS/JS. No paid APIs.
