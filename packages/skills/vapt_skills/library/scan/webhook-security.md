---
id: scan-webhook-security
title: Webhook security testing
phase: scan
when_to_use: >-
  Test webhook endpoints for signature verification, forgery potential, and
  information disclosure. Use when the target application integrates with
  third-party services via webhooks (WhatsApp, Stripe, Slack, Twilio, GitHub,
  etc.) or when recon discovers /webhooks/*, /hooks/*, or /callbacks/* paths.
tools_available: [webhook_probe, vapt_http_fetch]
target_kinds: [web]
auth_sensitive: false
mitre_attack: [T1190, T1565]
cwe: [CWE-345, CWE-347]
owasp: [A02:2021, A07:2021, A08:2021]
confidence: high
version: 1
---

## Workflow

1. **Webhook discovery + signature test** — `webhook_probe` with `target` and
   optionally known `paths` (comma-separated). The probe:
   - Discovers active webhook endpoints from 30+ common paths
   - Sends unsigned JSON payloads to each discovered endpoint
   - Checks if webhooks are accepted without signature verification
   - Detects error messages that reveal configuration state
     ("signature verification is not configured", "webhook secret not set")
   - Reports server header disclosure on webhook paths

2. **Manual follow-up** — for each discovered webhook:
   - Use `vapt_http_fetch` to send crafted payloads mimicking real webhook
     events (WhatsApp message delivery, Stripe payment events, etc.)
   - Check if the application processes forged events (creates records,
     triggers workflows, sends notifications)

## Thinking guidance for the LLM agent

When you discover webhook endpoints:
- **Missing signature verification is MEDIUM severity** — attackers can forge
  webhook callbacks to trigger application actions (fake payment confirmations,
  fake message deliveries, fake deployment events).
- **Error messages that reveal "not configured" are more severe** than generic
  errors — they confirm the developer hasn't set up signatures at all vs
  having them but failing validation.
- **WhatsApp/Twilio webhooks** often lack signatures on staging/new deployments
  because the developer hasn't configured the shared secret yet. The endpoint
  still processes messages.
- **Stripe webhook forgery** can confirm fake payments — always flag this as
  business-critical.

## Notes
- Webhook endpoints are often NOT behind authentication (they receive callbacks
  from third-party services), so test them without auth tokens.
- Some frameworks return 200 even on invalid webhooks (they acknowledge receipt
  but don't process) — check if the response body indicates processing vs error.
