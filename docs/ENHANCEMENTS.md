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
- **Atlas's own accounts (to regroup on with the user, proposed 2026-11-28).** Give Atlas a separate mailbox and,
  later, a separate X account, so it never acts through the user's own accounts. Gmail comes first, because its
  API is free.
  - **The user creates each account,** and handles phone verification, CAPTCHAs and the terms. Atlas never creates
    accounts or solves CAPTCHAs. An X account must be labelled as automated and linked to the user, per X's
    rules.
  - **Atlas connects with the official sign-in (OAuth), with the narrowest permissions** (for Gmail: read, draft,
    send). It never gets a password. The token lives in the OS keychain, like the other keys, and the user can
    revoke it.
  - **Inbound is untrusted:** incoming mail and DMs taint the turn, can't trigger actions or teach routines, and
    are summarised rather than obeyed. This is the main risk: an inbox lets anyone send Atlas instructions.
  - **Outbound always asks:** every send or post shows the exact text and recipients, can't be allowed for the
    whole conversation, and is denied when unattended. Approvals can come from the phone, once P5b exists.
  - **Small blast radius:** the account holds only what the user forwards to it.
  - **Uses:** forwarded bills and receipts filed with reminders added; drafted replies for approval; a daily
    summary email; scheduled X posts after review.
  - **Open questions:** whether a scheduled job may send at all (proposed: no, it only drafts); what the
    retention for fetched mail should be; whether attachments are read (PDF reading above); and X API cost.
