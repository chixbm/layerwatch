# Threat model and trust boundaries

Scope: telemetry from systems the tenant owns or is authorised to monitor. The service only observes and reports.
Requests to add detection-evasion, traffic-disguise or ban-circumvention features are out of scope.

## Boundaries

| Boundary | Crossing it | Control |
|---|---|---|
| Internet → Caddy | Anyone | TLS 1.2+, timeouts, body cap; metrics, readiness and docs return 404 |
| Caddy → API | HTTP on a private network | Client address is believed only from Caddy's fixed IP |
| API → tenant data | Holder of a valid key | Tenant comes from the key, never from the request; scopes; limits |
| API and worker → database | Unprivileged role | Filter required by `db.Tx`, then row-level security; audit rows cannot be changed |
| Telemetry → worker | Untrusted content | Strict schema, bounded sizes, no execution or fetching of anything in a record |
| Operator → tenants | Shell access | Tenants are created by CLI only; there is no cross-tenant HTTP endpoint |

## Threats

| Threat | Mitigation | What remains |
|---|---|---|
| Reading another tenant's data | Two independent layers; foreign IDs give the same 404 as absent ones | SQL injection could set the tenant variable itself. All values are bound parameters |
| Stolen database | Keys are salted HMAC-SHA-256 of 256-bit secrets, with a pepper kept outside the database | Telemetry is readable: use encrypted disks and backups |
| Stolen API key | Narrow scopes, expiry (90 days by default), rotation with grace, immediate revocation, audit trail | Valid until noticed. Alert on unusual IPs in the audit log |
| Key guessing | 256-bit secrets, constant-time check, failed logins limited per address | That limit is per API replica, and addresses behind one NAT share it |
| Floods | Limits per key and tenant on requests and records, body cap, queue cap, fair scheduling between tenants | Volumetric attacks need protection upstream |
| Replayed or duplicated batches | Idempotency key plus unique event IDs; same ID with different content is quarantined | Idempotency keys last 48 hours; event IDs as long as the event |
| Secrets inside telemetry | Redacted before storage by field name and by pattern; unreadable records keep only a hash and size | Pattern matching is best effort. Do not send secrets on purpose |
| Script injected through telemetry into the dashboard | Data is shown as text only; the page may run only its own script; no framing | The sign-in key is in the tab's session storage: sign out on shared computers |
| Public scan used to reach private systems (SSRF) | Ports 80 and 443 only; every resolved address must be public; the connection goes to the checked address; each redirect is checked again; size, time and rate limits | It can still be used to send a few requests a minute to public sites |
| Forged telemetry | A sensor key can only affect its own tenant | A compromised sensor can lie about its hosts. Use one key per sensor |
| Attacker trains the baseline | Entities in active alerts are not learned; learning needs 24 hours | Slow activity below every threshold can still become familiar |
| Hiding behind volume | A window holds 20,000 events; an alert from a larger one is marked `window_truncated` | Events past the cap are stored but not evaluated |
| Altered audit log | Append-only triggers, no change rights for the app role, per-tenant hash chain | A database owner could rebuild the chain; it would then contradict heads in earlier signed exports |
| Disputed alert | Replay from stored evidence; signed exports verifiable offline | The signing key sits in the API's environment. Move it to a KMS for higher assurance |

## Account integrity: risks to people

A wrong result here can cost someone their income, so these limits matter as much as the attacks.

| Risk | Mitigation | What remains |
|---|---|---|
| An honest person is flagged | Network and device signals never rise above "low" alone; country is never scored; a person decides | Low cases will include honest VPN users and families. Never act on one without asking |
| The original author is blamed for a copy | Only the later answer counts | Wrong timestamps from your backend would reverse this |
| Automated decisions with legal effect | The API only recommends | GDPR Article 22 and similar laws may still apply. Tell people, and offer an appeal |
| Stored personal data leaks | Keyed per-tenant hashes; raw values and answers are discarded; erasure endpoint | Hashes are still personal data. With the pepper, phone numbers and IPs could be guessed |
| Evasion with fresh devices and identities | Behaviour and copied-answer checks do not depend on either | Someone who keeps every signal separate will not be found |

## What a client can check without trusting us

- Recompute any alert with `POST /v1/alerts/{id}/replay`, or run this code on the exported evidence.
- Recompute the audit chain from `GET /v1/audit`: SHA-256 over each entry's canonical JSON.
- Verify a report offline: `layerwatch verify-bundle report.json --public-key ...`. Get the public key once, through
  a separate channel, and keep it.
- Keep signed exports: each one pins the audit log as it stood that day.

## Before serving clients

These are not provided by the code: an independent penetration test, a data processing agreement and privacy notice
(command lines, user names and DNS queries can be personal data), encrypted and restore-tested backups, an incident
contact, and any certification you intend to claim, such as SOC 2 or ISO 27001. Do not advertise one you do not hold.

## Known detection limits

Beacons slower than about six minutes do not repeat often enough in an hour to be recognised. Domain grouping uses
a small fixed suffix list. Traffic that no sensor reports is invisible. Thresholds were tuned on synthetic data: run
on a client's real telemetry and review the false positives before promising accuracy.
