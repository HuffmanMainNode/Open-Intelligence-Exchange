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
