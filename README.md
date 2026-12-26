# Layerwatch

Multi-tenant detection service. It takes telemetry from four layers (network, TLS, DNS, host processes),
correlates it per host over a sliding hour, and raises alerts that can be explained and recomputed.
A second module, [account integrity](#account-integrity), finds duplicate and fake accounts on a platform you run.

For authorised, defensive monitoring of systems you own or are engaged to monitor. It has no evasion,
blocking or ban-circumvention features. Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before deploying.

```
sensors ──HTTPS──> Caddy ──> API (ingest, query) ──> PostgreSQL <── worker(s)
                   TLS       auth, limits,           row-level      windows, baselines,
                             redaction, audit        security       scoring, alerts
```

## Download

**[Download layerwatch.zip](https://github.com/chixbm/layerwatch/releases/latest/download/layerwatch.zip)** for Windows
or Linux, extract it, and follow [READ-ME-FIRST.txt](READ-ME-FIRST.txt).

## Start in two minutes

**On your own computer.** You need [Python 3.12 or newer](https://www.python.org/downloads/) (on Windows, tick
"Add python.exe to PATH" while installing).

1. Windows: double-click `start.bat`. Mac or Linux: run `sh start.sh`. Short guide to give to others: [READ-ME-FIRST.txt](READ-ME-FIRST.txt).
2. Your browser opens. Copy the sign-in key from the black window, save it in a password manager, and sign in.
3. Open **Import data**, download the CSV template, fill it from your platform and import it.
4. Look at **Accounts**. Confirm or dismiss each case; **Overview** then shows how often it was right for you.

Everything stays in the `layerwatch-data` folder on that computer, and no other computer can connect.
Lost the key? Run `start.bat --new-key`. To back up, stop Layerwatch and copy the whole folder: `secrets.json` is as
important as the database, and whoever has both can read your data.

**On a server, for customers.** You need a Linux server with [Docker](https://docs.docker.com/engine/install/), ports
80 and 443 open, and a domain pointing at it.

```sh
./deploy/setup.sh detect.example.com "Customer name"
```

This creates the secrets, starts PostgreSQL, the API, a worker and HTTPS, and prints the customer's sign-in key.
Use this for anyone but yourself: it is the setup with database-enforced separation between customers.

For development: `pip install -c requirements.lock -e ".[dev]"`, then see [Tests](#tests).

## Connect your platform

```sh
# Or create it on the Keys page. Give every system its own key.
curl $URL/v1/keys -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
     -d '{"name":"sensor-1","scopes":["ingest"]}'

curl $URL/v1/ingest -H "Authorization: Bearer $INGEST" -H "Idempotency-Key: $(uuidgen)" \
     -H 'Content-Type: application/x-ndjson' --data-binary @events.jsonl
```

One record per line, for example:

```json
{"layer":"network","event_id":"n-1","ts":"2026-12-26T10:00:00Z","host_id":"ws-1","process_guid":"p-9","dst_ip":"203.0.113.9","dst_port":443,"bytes_out":512,"bytes_in":300}
{"layer":"tls","event_id":"t-1","ts":"2026-12-26T10:00:00Z","host_id":"ws-1","process_guid":"p-9","dst_ip":"203.0.113.9","server_name":"cdn.example","self_signed":true}
{"layer":"dns","event_id":"d-1","ts":"2026-12-26T09:59:59Z","host_id":"ws-1","process_guid":"p-9","qname":"cdn.example","answers":["203.0.113.9"]}
{"layer":"host","event_id":"h-1","ts":"2026-12-26T09:59:58Z","host_id":"ws-1","process_guid":"p-9","pid":410,"image":"powershell.exe","parent_image":"WINWORD.EXE"}
```

Send `process_guid` when you have it: it is what ties layers together most strongly.

| Endpoint | Scope | Purpose |
|---|---|---|
| `POST /v1/ingest` | ingest | JSON or JSONL batch; needs `Idempotency-Key` |
| `GET /v1/alerts`, `/v1/alerts/{id}` | read | Alerts with evidence; `status=open\|suppressed\|superseded\|all` |
| `POST /v1/alerts/{id}/replay` | read | Recompute an alert and compare hashes |
| `GET /v1/baselines`, `/v1/baselines/{host}` | read | What is normal for a host |
| `DELETE /v1/baselines/{host}` | admin | Start learning again |
| `GET`, `POST`, `DELETE /v1/suppressions` | read, admin | Suppression rules; they always expire |
| `GET /v1/audit`, `/v1/audit/verify` | admin | Audit log and chain check |
| `POST /v1/exports`, `GET /v1/signing-key` | read | Signed report bundle |
| `GET /v1/dead-letters`, `/v1/pipeline` | read | Rejected records; processing state |
| `POST /v1/accounts/ingest` | ingest | Signup, login, identity and work events |
| `GET /v1/account-cases`, `/{id}`, `POST /{id}/replay` | read | Accounts recommended for review |
| `POST /v1/account-cases/{id}/review` | admin | Record a person's decision |
| `GET`, `DELETE /v1/accounts/{id}` | read, admin | Current score and links; erase an account's data |
| `/v1/keys` | admin | Create, rotate, revoke keys |
| `GET /v1/me` | any | Organisation and permissions of a key |

`/healthz`, `/readyz` and `/metrics` are for the private network; Caddy does not expose the last two.
Settings are `LW_*` environment variables, listed in [config.py](src/layerwatch/config.py).

## How a decision is made

1. Records fall into 10-minute buckets per host. When a bucket closes, the hour ending there is evaluated.
   Alerts therefore arrive up to about 11 minutes after the activity.
2. Rules produce findings with scores: beaconing and bulk upload; self-signed, invalid, expired or new
   certificates; DNS tunnelling, bulk TXT and generated domains; suspicious process parents, encoded commands,
   download cradles and unsigned binaries in user folders.
3. Findings are joined when they share an address, domain or process. Busy hubs such as browsers do not join
   things. Findings that only share the time window count at half weight.
4. Layer scores combine into 0-100: medium from 50, high from 70, critical from 85. No layer can reach high alone.
5. The baseline is seven days of history with a 48-hour half-life, used once a host has 24 hours of activity.
   Whatever is in an active alert is not learned, so persistence does not become "normal".
6. A repeat for the same target within four hours is stored as `suppressed`, unless it is more severe.

**Reproducibility.** Every alert stores its rule set version and digest, exact event list, baseline and a decision
hash. Scores use integers; the engine has no clock or randomness. Late data creates a new alert and marks the
old one `superseded`; it is not edited. Published rule sets are frozen by a test. To change detection, add a version in
[rulesets.py](src/layerwatch/detection/rulesets.py), and a new engine module if the logic changes.

## Check before you join

`/check` is a public page for people about to join a site that pays for online tasks. It asks no questions: it scans.

| Scan | Detects | How |
| --- | --- | --- |
| Connection | Tor, VPN or server network, privacy relay, clock that does not match the country | The visitor's address at RIPE NCC and the Tor Project |
| Device | Automated browser, virtual or remote computer, disguised browser | What the browser shows to every website |
| Website | Copies of 16 known work sites, very new sites, bad encryption, free page builders, requests for payment, password theft forms, missing terms | Opens the page and asks the domain registry |

A look-up that fails is shown as "Not checked", never as safe. The scan gives honest advice only and never explains how
to hide something. Limits to tell people about: VPNs that use home connections look like normal providers, pages built
only with JavaScript cannot be read, and a site's private rules cannot be known.

Nothing about the visitor is stored. Limits are 6 scans a minute per visitor and 60 in total (`LW_SCANS_PER_MINUTE`,
`LW_ALL_SCANS_PER_MINUTE`); `LW_PUBLIC_CHECK=false` turns the page off. The server needs outgoing HTTPS. The look-up
services are free and shared: read [RIPEstat's terms](https://stat.ripe.net/docs/) before heavy commercial use.

## Account integrity

For the operator of a platform with user or worker accounts. Your own backend sends the events; nothing is
installed on people's computers.

| Layer | What it looks for | Case it opens alone |
|---|---|---|
| Network | Mostly VPN, proxy or hosting addresses; travel faster than a plane | Low |
| Device | The same device on several accounts | Low |
| Identity | The same document or payout / the same phone or email | Medium or higher / low or higher |
| Behaviour | Answers copied from another account / implausible speed, mostly pasted text, low quality | Low to medium / low |

Signals add up: a shared payout and a shared device together are high. **Low** means "worth a look", and honest people
will be among them; **medium** and above has stronger evidence. To see only those, use
`GET /v1/account-cases?min_severity=medium`. Network and device signals never rise above low without identity or
behaviour evidence. An IP address shared by 2-11 accounts adds weight but opens nothing alone, since every household
would match. To go back to fewer cases, set `LW_ACCOUNT_RULE_SET_VERSION=accounts-2026.12.1`.

```json
{"kind":"login","event_id":"e-1","account_id":"u-81","ts":"2026-12-26T10:00:00Z","ip":"203.0.113.9","network_type":"residential","device_id":"d-7","latitude":36.8,"longitude":10.2}
{"kind":"identity","event_id":"e-2","account_id":"u-81","ts":"2026-12-26T10:01:00Z","payout":"TN59...","phone":"+216..."}
{"kind":"work","event_id":"e-3","account_id":"u-81","ts":"2026-12-26T10:30:00Z","task_id":"t-5","seconds_spent":240,"expected_seconds":600,"quality_permille":870,"pasted_permille":40,"answer":"..."}
```

- **You supply** `network_type`, location and `device_id`, for example from an IP-intelligence provider and your
  login page. Layerwatch does not look them up. Score fields are per mille: 870 means 87.0 %.
- **People decide.** A case is a recommendation. Layerwatch never blocks anyone, and a dismissed case returns only
  if the facts change. Every case can be replayed, which helps with appeals.
- **Private by design.** Identifiers are stored as keyed hashes that differ per tenant, answers as a similarity
  signature, location to about 11 km. Use opaque account ids: the audit log keeps them after an erasure.
- **Copying** is held against the later account, not the original author. Answers under 20 words are not compared.
- **Measure it.** Before relying on results, review at least 30 cases and check the accuracy shown on Overview.

These are common industry signals. This is not the system of any particular company.

## Tests

```sh
pytest                                                       # SQLite
LW_TEST_PG_URL=postgresql://postgres:pw@host/postgres pytest # and PostgreSQL, as an unprivileged role
```

Point `LW_TEST_PG_URL` at a disposable server: the tests create and drop databases and roles.

## Operating it

- **Scale:** add `api` or `worker` replicas; the database hands each host to one worker at a time.
- **Watch:** `layerwatch_queue_lag_seconds`, `layerwatch_windows_evaluated_total{outcome="failed"}`,
  `layerwatch_auth_failures_total`, `layerwatch_rate_limited_total`.
- **Back up** the database and `.env` separately. Losing `LW_KEY_PEPPER` invalidates every API key.
- **Retention:** events 30 days, alerts and their evidence 365 days, audit log kept indefinitely.

## License

[MIT](LICENSE): free to use, change and sell, with no warranty.
