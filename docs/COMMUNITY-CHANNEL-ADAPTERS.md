# Community Channel Adapter Boundary

**Status:** Normalization contract implemented; platform SDK/webhook adapters are not yet implemented.

## Purpose

Discord, Telegram, and X can provide community intake and status distribution around an OIX deployment. They are not trusted execution channels and are not substitutes for OIX identity, trust enrollment, capability policy, or operator approval.

The initial reusable boundary is implemented in src/oix/community.py. It accepts normalized platform fields and creates a bounded intake record. It does not connect to any platform, authenticate webhook signatures, fetch attachments, execute commands, or authorize repository/deployment actions.

## Normalized record

The record carries:
- platform identifier: discord, telegram, or x;
- platform message ID, actor ID, and channel ID;
- bounded UTF-8 message text and received timestamp;
- optional attachment metadata only (basename, SHA-256, byte size, media type);
- fixed trust state UNTRUSTED;
- fixed review state PENDING_REVIEW;
- fixed execution_authorized false.

The implementation limits message text to 16 KiB, attachments to eight records, each attachment metadata size to 50 MiB, and the complete canonical record to 64 KiB. It rejects path-like attachment filenames, malformed digests, invalid timestamps, control characters, and unsupported platforms.

Attachment bytes are not downloaded or opened. A platform adapter must separately implement safe download, content-type verification, size enforcement, malware scanning where appropriate, and content hashing before it supplies attachment metadata.

## Required adapter behavior

A future adapter must:
1. Verify the platform's webhook or event authenticity using the current official platform mechanism.
2. Verify the configured application/bot identity and intended channel/guild/account.
3. Apply platform-specific rate limits, replay protection, request-size limits, and timestamp checks.
4. Normalize the event through the shared OIX community intake contract.
5. Persist it to a review queue with a stable correlation ID and source reference.
6. Redact secrets and protect personal data according to the deployment's retention policy.
7. Return a bounded acknowledgement without exposing internal credentials or private task data.

No message may directly execute a shell command, run a model with privileged tools, write to a repository, create a release, deploy software, change access policy, or rotate credentials.

## Approval and command flow

Inbound content is a lead or request, not authority. The safe flow is:

Platform event -> webhook authentication -> bounded normalization -> UNTRUSTED review queue -> human/operator approval -> versioned OIX task contract -> local policy admission -> bounded worker execution -> independent verification -> approved response

A message that says "run this command" does not authorize execution. A message that mentions a repository does not grant repository access. A signed OIX message does not override local policy.

## Platform responsibilities

| Platform | Intended use | Default policy |
|---|---|---|
| Discord | Community intake, contributor support, project status, approved notifications | Role-checked bot; no privileged command execution from chat |
| Telegram | Community intake, opt-in notifications, support workflows | Explicit channel/chat allowlist; no privileged command execution from chat |
| X | Public progress and release announcements | Outbound publishing only after human approval; mentions are untrusted leads |

The core OIX library must remain usable with all three platforms disconnected. Platform SDKs belong in optional adapters, not mandatory core dependencies.

## Security and privacy

- Never log bot tokens, webhook secrets, OAuth tokens, private keys, or full authorization headers.
- Treat text, links, attachments, and quoted messages as untrusted data and possible prompt-injection content.
- Do not use public channel membership as proof of a person's identity or project authority.
- Do not expose private repository names, internal handoffs, or restricted evidence in public replies.
- Use least-privilege bot scopes and rotate/revoke credentials after suspected exposure.
- Apply retention limits and deletion procedures for personal data and attachments.
- Keep platform IDs separate from OIX cryptographic agent identities.
- Require explicit approval for outbound messages that make security, release, benchmark, or capability claims.

## Not implemented

This specification and normalizer do not constitute working Discord, Telegram, or X integrations. There is no webhook server, platform authentication, outbound publisher, attachment downloader, moderation queue service, or live bot deployment yet.


## Current webhook authentication implementation

The OIX shared library now includes reusable verification primitives in src/oix/community.py:

- Discord HTTP interactions: Ed25519 verification over the exact timestamp bytes concatenated with the raw request body, with a default five-minute timestamp-freshness window and a 1 MiB body limit. The HTTP server must still handle Discord PING/PONG and preserve raw body bytes. A Gateway adapter has different lifecycle and reconnect requirements.
- Telegram: constant-time comparison for the configured X-Telegram-Bot-Api-Secret-Token header, with the documented 1–256 character alphabet. Webhook setup must use HTTPS and configure the same secret_token. Consumers must deduplicate by update_id.
- X: HMAC-SHA256 verification over exact raw POST body bytes, preferring X-Twitter-Webhooks-Signature-OAuth2 and supporting the legacy X-Twitter-Webhooks-Signature only when the OAuth2 header is absent. CRC handling validates the 48-character URL-safe token and verifies the signed crc_token/nonce challenge before producing the response_token.

These functions verify cryptographic/authentication inputs; they do not run an HTTP server, persist replay state, deduplicate platform events, or authorize a task. The calling adapter must fail closed when verification fails.

## Platform access and cost constraints

- Discord bot users are separate application identities. Do not automate ordinary user accounts or use self-bots. HTTP interaction endpoints must answer PING and verify X-Signature-Ed25519 and X-Signature-Timestamp on every request.
- Telegram's official Bot API supports long polling or HTTPS webhooks. When using webhooks, setWebhook can configure a secret_token that is sent in X-Telegram-Bot-Api-Secret-Token. Keep the bot token server-side.
- X API access is not a zero-cost substitute for a paid bot marketplace. The official X API currently uses pay-per-use credits, and endpoint costs can apply to reads, webhook events, and writes. Keep X integration optional and disabled by default. Manual human-approved publishing must remain available without an X API credential. Check current rates before enabling any API operation.

Official references:
- Discord interactions overview: https://docs.discord.com/developers/interactions/overview
- Discord OAuth2 and bot-user model: https://docs.discord.com/developers/topics/oauth2
- Telegram Bot API and setWebhook: https://core.telegram.org/bots/api
- Telegram webhook deployment guide: https://core.telegram.org/bots/webhooks
- X webhook quickstart and CRC/signature verification: https://docs.x.com/x-api/webhooks/quickstart
- X API introduction and pay-per-use model: https://docs.x.com/x-api/introduction
- X API pricing: https://docs.x.com/x-api/getting-started/pricing

## Remaining adapter work

The verification primitives and normalized intake record are implemented, but live adapters remain separate work. The next implementation must add durable replay/deduplication stores, HTTP endpoint integration, Discord PING/PONG, Telegram webhook setup/allowlists, X CRC endpoint and event delivery, outbound response approval, rate-limit handling, and end-to-end tests using signed fixtures. No production credentials or bot tokens belong in this repository.


## Durable review inbox

The optional SQLiteCommunityInbox stores normalized community records under a unique platform/message ID. Identical deliveries are idempotent; reusing the same platform/message ID with different normalized content raises a conflict. New records enter PENDING_REVIEW. Operators may record APPROVED or REJECTED with an actor label and reason.

An APPROVED review state is not execution authorization: the stored normalized record remains execution_authorized=false. A separate authenticated policy decision and versioned OIX task contract are required before any worker can receive work. The inbox does not authenticate the operator label; production deployments must place it behind a real operator identity and authorization layer.

The store uses SQLite transactions, WAL mode, bounded busy timeout, and owner-only POSIX database-file permissions. It is a local durable queue, not a multi-host distributed database or moderation service. It does not publish responses, execute tasks, or fetch attachments.
