# Enhancements backlog

The Enhancements round comes after P3 (Cockpit v2) and Validation (see `docs/DESIGN_V2.md` §4). Items here are
queued or proposed; each one becomes a brief when that round starts.

## Queued

### Custom model providers
- **Today:** Atlas supports six built-in providers: OpenAI, Anthropic, Gemini, xAI Grok, Ollama and LM Studio.
  They're hard-coded in `src/atlas/providers/registry.py`, and there's no setting for another endpoint.
- **Add:** a `custom` provider entry in config:
  - a name;
  - an OpenAI-compatible `base_url`;
  - the name of its secret (stored with `atlas secrets set`, so keys stay in the keyring, never in config);
  - optional extra headers.

  This covers OpenRouter, Groq, Mistral, DeepSeek, Together, Fireworks and self-hosted vLLM.
- **Azure OpenAI** is handled separately, because it identifies models by deployment name and needs an
  `api-version` setting.
- **Show it:** `atlas doctor` and the cockpit's Settings screen show the provider and where its key comes from,
  never the key itself.
- **Tests:**
  - a fake OpenAI-compatible server;
  - a missing key gives a clear error;
  - the key never appears in logs, the audit log, or `/api/policy`.

### A model per task
- Let a skill or job name its own `provider` and `model`, so a research skill can use a stronger model while chat
  stays on a cheap local one.
- Add an optional fallback provider for when the main one is down or rate-limited, and log which one answered.

## Proposed (not yet agreed)
- **A `research` skill template.** It searches, reads the best sources, and writes a Markdown report with a
  summary, key findings, linked sources and an FAQ. Inputs: the topic and how deep to go.
- **PDF reading for `web_fetch`.** Today a PDF comes back as raw bytes. Add text extraction, with a size cap.
- **Citation checks.** Re-open each cited page, and flag claims whose quote isn't on it.
