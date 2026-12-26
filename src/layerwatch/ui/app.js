"use strict";
// All server data reaches the page through textContent, never as HTML.

const RULES = {
  NET_BEACON: "Contacts the same address at regular intervals, as malware checking in does",
  NET_EGRESS_SPIKE: "Sent an unusually large amount of data out",
  TLS_SELF_SIGNED: "The server's certificate is self-signed",
  TLS_VALIDATION_FAILED: "The server's certificate is not valid",
  TLS_EXPIRED_CERT: "The server's certificate has expired",
  TLS_NEW_CERT: "The server's certificate is less than a week old",
  TLS_NO_SNI: "Encrypted connection without a server name",
  TLS_NEW_CLIENT_FINGERPRINT: "A program this computer has not used before made the connection",
  DNS_TUNNEL: "Data appears to be hidden in DNS lookups",
  DNS_TXT_VOLUME: "Very many bulk DNS lookups to one domain",
  DNS_NEW_DOMAIN: "Domain not seen on this computer before",
  DNS_DGA: "Looked up many random-looking domains that do not exist",
  HOST_SUSPICIOUS_LINEAGE: "A document, browser or server program started a command shell",
  HOST_ENCODED_COMMAND: "Ran a hidden (encoded) PowerShell command",
  HOST_DOWNLOAD_CRADLE: "A command downloaded and ran something",
  HOST_UNSIGNED_USER_PATH: "Ran an unsigned program from a temporary or download folder",
  HOST_NEW_LINEAGE: "One program started another for the first time",
  ACCT_ANONYMOUS_NETWORK: "Mostly signs in through a VPN, proxy or data centre",
  ACCT_IMPOSSIBLE_TRAVEL: "Signed in from places too far apart for the time between",
  ACCT_SHARED_IP: "Uses the same internet address as other accounts",
  ACCT_SHARED_DEVICE: "Uses the same device as another account",
  ACCT_SHARED_DOCUMENT: "Uses the same identity document as another account",
  ACCT_SHARED_PAYOUT: "Is paid to the same payout details as another account",
  ACCT_SHARED_PHONE: "Uses the same phone number as another account",
  ACCT_SHARED_EMAIL: "Uses the same email address as another account",
  ACCT_IMPLAUSIBLE_SPEED: "Finishes tasks far faster than expected",
  ACCT_MOSTLY_PASTED: "Pastes most of its answers",
  ACCT_LOW_QUALITY: "Most reviewed work is low quality",
  ACCT_COPIED_ANSWERS: "Gave nearly the same answers as another account, later",
};
const VIEWS = { overview: ["Overview", overview, "read"], cases: ["Accounts", cases, "read"], alerts: ["Computers", alerts, "read"],
  send: ["Import data", send, "ingest"], keys: ["Keys", keys, "admin"], activity: ["Activity log", activity, "admin"] };
const $ = (id) => document.getElementById(id);
let me = null, drawing = 0;

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k in node ? (node[k] = v) : node.setAttribute(k, v);
  node.append(...children.flat().filter((c) => c != null));
  return node;
}
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "never");
const words = (key) => key.replaceAll("_", " ");
const can = (scope) => me.scopes.includes(scope);
const severity = (s) => el("span", { className: `sev sev-${s}` }, s[0].toUpperCase() + s.slice(1));
let toastTimer;
function toast(text) { $("toast").textContent = text; clearTimeout(toastTimer); toastTimer = setTimeout(() => ($("toast").textContent = ""), 6000); }

async function api(method, path, body, headers = {}) {
  const options = { method, headers: { Authorization: `Bearer ${sessionStorage.getItem("key")}`, ...headers } };
  if (body !== undefined) { options.body = JSON.stringify(body); options.headers["Content-Type"] = "application/json"; }
  let reply;
  try { reply = await fetch(`/v1${path}`, options); } catch { throw new Error("Cannot reach Layerwatch. Is it still running?"); }
  if (reply.status === 204) return null;
  const data = await reply.json().catch(() => ({}));
  if (reply.ok) return data;
  if (reply.status === 401 && me) signOut("Your key has expired or was revoked. Sign in with another one.");
  const error = new Error((data.errors || []).map((e) => `${e.field}: ${e.message}`).join("; ") || data.detail || `Error ${reply.status}`);
  error.status = reply.status; error.retry = Number(reply.headers.get("Retry-After")) || 5;
  throw error;
}
function busy(button, work) {
  return async (event) => {
    event?.preventDefault();
    button.disabled = true;
    try { await work(); } catch (e) { toast(e.message); } finally { button.disabled = false; }
  };
}

// --- sign in ---
function signOut(message = "") {
  sessionStorage.removeItem("key"); me = null;
  $("app").hidden = true; $("signin").hidden = false; $("signin-error").textContent = message; $("view").replaceChildren(); $("key").focus();
}
async function signIn() {
  try { me = await api("GET", "/me"); } catch (e) { signOut(e.status === 401 ? "That key is not valid. Check that you copied all of it." : e.message); return; }
  $("signin").hidden = true; $("app").hidden = false; $("signin-error").textContent = ""; $("org").textContent = me.organisation;
  $("nav").replaceChildren(...Object.entries(VIEWS).filter(([, v]) => can(v[2])).map(([id, v]) => el("a", { href: `#${id}` }, v[0])));
  draw();
}
async function draw() {
  if (!me) return;
  const allowed = Object.keys(VIEWS).filter((id) => can(VIEWS[id][2]));
  const id = allowed.includes(location.hash.slice(1)) ? location.hash.slice(1) : allowed[0];
  for (const a of $("nav").children) a.hash === `#${id}` ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  const turn = ++drawing, box = el("div");
  $("view").replaceChildren(el("p", { className: "muted" }, "Loading..."));
  try { await VIEWS[id][1](box); } catch (e) { box.replaceChildren(el("p", { className: "error" }, e.message), el("button", { onclick: draw }, "Try again")); }
  if (turn === drawing) $("view").replaceChildren(box);
}

// --- overview ---
async function overview(box) {
  const [state, open, danger] = await Promise.all([api("GET", "/pipeline"), api("GET", "/account-cases?limit=200"), api("GET", "/alerts?limit=200")]);
  const count = (page) => page.items.length + (page.next_cursor ? "+" : "");
  const waiting = state.windows_pending + state.accounts_pending, failed = state.windows_failed + state.accounts_failed;
  const tile = (n, text, href) => el(href ? "a" : "div", { className: "tile", ...(href && { href }) }, el("b", {}, String(n)), text);
  box.append(el("h1", {}, "Overview"), el("div", { className: "tiles" },
    tile(count(open), "accounts to review", "#cases"), tile(count(danger), "computer alerts", "#alerts"), tile(waiting, "checks waiting")));
  if (failed) box.append(el("p", { className: "error" }, `${failed} checks failed and stopped. Look in service.log or the worker's log.`));
  if (waiting && state.next_evaluation_at) box.append(el("p", { className: "muted" }, `Next check: ${when(state.next_evaluation_at)}. Computer activity is checked when each 10-minute period ends.`));
  const checked = state.windows_evaluated + state.accounts_evaluated, { confirmed, dismissed } = state.reviews_medium_and_above, reviewed = confirmed + dismissed;
  if (!checked && !waiting) box.append(el("p", {}, "No data yet."), ...(can("ingest") ? [el("p", {}, "To begin, ", el("a", { href: "#send" }, "import a file"), " or connect your platform.")] : []));
  else if (!open.items.length && !danger.items.length) box.append(el("p", {}, waiting ? "Nothing suspicious so far." : "Nothing left to review."));
  if (checked) box.append(el("h2", {}, "How accurate is it for you?"), el("p", {}, reviewed
    ? `You reviewed ${reviewed} account cases of medium severity or above and confirmed ${confirmed} (${Math.round((100 * confirmed) / reviewed)}%).${reviewed < 30 ? " Review at least 30 before relying on this figure." : ""}`
    : "Confirm or dismiss account cases, and the share that was right appears here. It counts cases of medium severity and above."));
}

// --- lists ---
function finding(f) {
  const facts = Object.entries(f.evidence).filter(([, v]) => v != null && typeof v !== "object").map(([k, v]) => `${words(k)}: ${v}`);
  return el("li", {}, RULES[f.code] || f.code, f.accounts?.length ? el("div", {}, `Also: ${f.accounts.join(", ")}`) : null,
    el("div", { className: "muted code" }, facts.join(" · ")));
}
function item(record, title, base, extra) {
  const e = record.evidence, main = [...new Set(e.findings.map((f) => f.code))].slice(0, 3).map((c) => RULES[c] || c).join(". ");
  const result = el("p", { role: "status" }), check = el("button", {}, "Recheck this result");
  check.onclick = busy(check, async () => {
    const r = await api("POST", `${base}/replay`);
    result.textContent = r.match ? "Confirmed: recalculating from the stored evidence gives exactly the same result." : "WARNING: the stored evidence no longer gives this result. It may have been changed.";
  });
  return el("details", { className: "item" }, el("summary", {}, severity(record.severity), el("h3", {}, title), el("span", { className: "muted" }, `${record.score}/100 · ${when(record.created_at)} · ${record.status}`), el("span", { className: "why" }, main)),
    el("div", {}, el("ul", { className: "findings" }, [...e.findings, ...(e.same_window_findings || [])].map(finding)), extra, el("div", { className: "row" }, check), result));
}
async function list(box, path, statuses, render, empty) {
  const status = el("select", {}, statuses.map(([v, t]) => el("option", { value: v }, t)));
  const level = el("select", {}, [["low", "All"], ["medium", "Medium and above"], ["high", "High and above"], ["critical", "Critical only"]].map(([v, t]) => el("option", { value: v }, t)));
  const items = el("div"), more = el("button", { hidden: true }, "Show more");
  let cursor = null, turn = 0;
  const load = async (fresh) => {
    const mine = ++turn;
    const page = await api("GET", `${path}?limit=50&status=${status.value}&min_severity=${level.value}${!fresh && cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
    if (mine !== turn) return;
    if (fresh) items.replaceChildren();
    items.append(...page.items.map((r) => render(r, () => load(true))));
    if (!items.children.length) items.append(el("p", {}, empty));
    cursor = page.next_cursor; more.hidden = !cursor;
  };
  status.onchange = level.onchange = () => load(true).catch((e) => toast(e.message));
  more.onclick = busy(more, () => load(false));
  box.append(el("div", { className: "row" }, el("label", {}, "Show", status), el("label", {}, "Severity", level)), items, more);
  await load(true);
}
async function cases(box) {
  box.append(el("h1", {}, "Accounts to review"), el("p", { className: "muted" }, "These are recommendations, not verdicts. Low means worth a look: honest people use VPNs and share computers too. Ask before you act."));
  await list(box, "/account-cases", [["open", "To review"], ["confirmed", "Confirmed"], ["dismissed", "Dismissed"], ["all", "Everything"]], (c, reload) => {
    let extra = c.review ? el("p", {}, `${words(c.status)} on ${when(c.review.at)}: ${c.review.note}`) : null;
    if (c.status === "open" && can("admin")) {
      const note = el("textarea", { rows: 2, minLength: 10, maxLength: 1000, id: `note-${c.case_id}` });
      const decide = (decision, text) => {
        const b = el("button", {}, text);
        b.onclick = busy(b, async () => {
          if (note.value.trim().length < 10) { note.focus(); throw new Error("Write your reason first (at least 10 characters)."); }
          await api("POST", `/account-cases/${c.case_id}/review`, { decision, note: note.value.trim() });
          toast("Decision saved."); await reload();
        });
        return b;
      };
      extra = el("div", {}, el("label", { htmlFor: note.id }, "Your decision and why"), note, el("div", { className: "row" }, decide("confirmed", "Confirm problem"), decide("dismissed", "Dismiss, account is fine")));
    }
    return item(c, c.account_id, `/account-cases/${c.case_id}`, extra);
  }, "No accounts here.");
}
async function alerts(box) {
  box.append(el("h1", {}, "Computer alerts"), el("p", { className: "muted" }, "Signs that a computer may be hacked. Repeats within four hours are listed under Repeats and suppressed."));
  await list(box, "/alerts", [["open", "Open"], ["suppressed", "Repeats and suppressed"], ["superseded", "Replaced by newer data"], ["all", "Everything"]],
    (a) => item(a, a.host_id, `/alerts/${a.alert_id}`, el("p", { className: "code" }, `Main target: ${a.evidence.primary_entity}`)), "No alerts here.");
}

// --- import ---
const PROBLEMS = { missing: "is missing", extra_forbidden: "is not a known column", string_pattern_mismatch: "has characters that are not allowed (use letters, digits and . _ : -)",
  ip_any_address: "is not an internet address", union_tag_not_found: "is missing (signup, login, identity or work)", union_tag_invalid: "has a value that is not recognised", timezone_aware: "needs a time zone, for example 2026-01-31T09:00:00Z",
  datetime_from_date_parsing: "is not a valid time, for example 2026-01-31T09:00:00Z", datetime_parsing: "is not a valid time, for example 2026-01-31T09:00:00Z", int_type: "must be a whole number", int_from_float: "must be a whole number", float_type: "must be a number", string_type: "must be text",
  literal_error: "has a value that is not recognised", less_than_equal: "is too large", greater_than_equal: "is too small", string_too_long: "is too long" };
const REASONS = { timestamp_out_of_range: "the time is in the future or more than 30 days ago", event_id_conflict: "this event_id was already used for different data" };
function explain(letter) {
  if (REASONS[letter.reason]) return REASONS[letter.reason];
  return letter.errors.map((e) => e.type ? `${(e.field || "kind or layer").split(".").pop()} ${PROBLEMS[e.type] || `is not valid (${words(e.type)})`}` : e.message || "is not valid").join("; ");
}
const NUMBERS = new Set(["latitude", "longitude", "seconds_spent", "expected_seconds", "quality_permille", "pasted_permille", "dst_port", "bytes_out", "bytes_in", "duration_ms", "pid", "ppid"]);
const TEMPLATE = `kind,account_id,ts,ip,network_type,device_id,latitude,longitude,payout,document,phone,email,task_id,seconds_spent,expected_seconds,quality_permille,pasted_permille,answer
login,user-1,2026-01-31T09:00:00Z,203.0.113.5,residential,device-1,36.8,10.2,,,,,,,,,,
identity,user-1,2026-01-31T09:01:00Z,,,,,,ACCOUNT-NUMBER,,+21600000000,,,,,,,
work,user-1,2026-01-31T09:30:00Z,,,,,,,,,,task-1,480,600,900,50,The answer text
`;
function parseCsv(text) {
  const rows = [[""]]; let quoted = false;
  const first = text.slice(0, text.search(/\r?\n|$/)), comma = first.split(";").length > first.split(",").length ? ";" : ",";
  for (let i = 0; i < text.length; i++) {
    const c = text[i], row = rows[rows.length - 1];
    if (quoted) { if (c !== '"') row[row.length - 1] += c; else if (text[i + 1] === '"') { row[row.length - 1] += '"'; i++; } else quoted = false; }
    else if (c === '"') quoted = true;
    else if (c === comma) row.push("");
    else if (c === "\n") rows.push([""]);
    else if (c !== "\r") row[row.length - 1] += c;
  }
  if (quoted) throw new Error("The CSV has a quotation mark that is never closed.");
  const names = rows.shift().map((n) => n.trim());
  return rows.filter((r) => r.some((v) => v.trim())).map((r) => Object.fromEntries(r.map((v, i) => [names[i] || `column_${i + 1}`, v.trim()]).filter(([, v]) => v !== "")
    .map(([k, v]) => [k, NUMBERS.has(k) && v !== "" && !Number.isNaN(Number(v)) ? Number(v) : v])));
}
async function readRecords(file) {
  const text = (await file.text()).replace(/^\ufeff/, "");
  if (/\.csv$/i.test(file.name)) return parseCsv(text);
  try { const data = JSON.parse(text); return Array.isArray(data) ? data : data.records || [data]; } catch { /* one record per line instead */ }
  return text.split("\n").filter((l) => l.trim()).map((l, i) => { try { return JSON.parse(l); } catch { throw new Error(`Line ${i + 1} is not valid JSON.`); } });
}
async function hash(value) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(typeof value === "string" ? value : JSON.stringify(value)));
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}
async function send(box) {
  const file = el("input", { type: "file", id: "file", accept: ".csv,.json,.jsonl,.ndjson" }), go = el("button", { className: "primary" }, "Import");
  const status = el("div", { role: "status" });
  const template = URL.createObjectURL(new Blob([TEMPLATE], { type: "text/csv" }));
  const run = busy(go, async () => {
    if (!file.files[0]) throw new Error("Choose a file first.");
    status.replaceChildren("Reading the file...");
    try {
      const records = await readRecords(file.files[0]);
      if (!records.length) throw new Error("The file has no records.");
      const offsets = {}, accounts = records.some((r) => r && r.kind), total = { accepted: 0, duplicates: 0, quarantined: 0 };
      // Rows without an id get one from their content, so importing a file twice adds nothing.
      for (const r of records) if (r && typeof r === "object" && !r.event_id) r.event_id = `import-${(await hash(r)).slice(0, 40)}`;
      for (let i = 0; i < records.length;) {
        const part = records.slice(i, i + 400);
        try {
          const done = await api("POST", accounts ? "/accounts/ingest" : "/ingest", part, { "Idempotency-Key": `import-${await hash(part)}` });
          offsets[done.request_id] = i;
          for (const k in total) total[k] += done[k];
          i += part.length; status.replaceChildren(`Imported ${i} of ${records.length}...`);
        } catch (e) {
          if (e.status !== 429) throw e;
          status.replaceChildren(`Limit reached at ${i} of ${records.length}. Continuing in ${e.retry} seconds...`);
          await new Promise((r) => setTimeout(r, e.retry * 1000));
        }
      }
      status.replaceChildren(el("p", {}, `Done. ${total.accepted} new, ${total.duplicates} already imported, ${total.quarantined} rejected.`));
      if (total.quarantined && can("read")) {
        const bad = await api("GET", "/dead-letters?limit=20");
        status.append(el("h2", {}, "Rejected records"), el("ul", {}, bad.items.filter((b) => b.request_id in offsets).map((b) => el("li", {}, b.record_index < 0 ? "A record: " : `Record ${offsets[b.request_id] + b.record_index + 1}: `, explain(b)))),
          total.quarantined > 20 ? el("p", { className: "muted" }, "Only the latest 20 are shown.") : "");
      }
    } catch (e) { status.replaceChildren(el("p", { className: "error" }, e.message)); }
  });
  box.append(el("h1", {}, "Import data"), el("p", {}, "Use a file exported from your platform, up to 30 days old. Phones, emails, payout details and addresses are turned into codes before they are saved."),
    el("form", { className: "box", onsubmit: run }, el("label", { htmlFor: "file" }, "CSV, JSON or JSONL file"), file, go, status),
    el("h2", {}, "Accounts"), el("p", {}, el("a", { href: template, download: "layerwatch-accounts.csv" }, "Download the CSV template"), " and fill one row per event. Leave cells that do not apply empty. Quality and pasted are out of 1000."),
    el("h2", {}, "Computers"), el("p", {}, "Network, TLS, DNS and process records come from your monitoring tools as JSONL."),
    el("h2", {}, "Automatically"), el("p", {}, "Create a key with only the ingest permission under Keys and have your platform send events as they happen. The README shows the format."));
}

// --- keys ---
async function keys(box) {
  const table = el("tbody"), shown = el("div"), name = el("input", { id: "kname", required: true, maxLength: 100 });
  const kind = el("select", { id: "kkind" }, [["ingest", "Send data only (your platform)"], ["read", "View results only (a colleague)"], ["read,admin,ingest", "Everything (an administrator)"]].map(([v, t]) => el("option", { value: v }, t)));
  const go = el("button", { className: "primary" }, "Create key");
  const load = async () => {
    const page = await api("GET", "/keys");
    table.replaceChildren(...page.items.map((k) => {
      const live = !k.revoked_at && new Date(k.expires_at) > new Date(), own = k.key_id === me.key_id, stop = el("button", {}, "Revoke");
      stop.onclick = busy(stop, async () => { if (confirm(`Revoke "${k.name}"? Anything using it stops working at once.`)) { await api("DELETE", `/keys/${k.key_id}`); await load(); } });
      return el("tr", {}, el("td", {}, k.name, own ? " (you)" : "", el("div", { className: "muted code" }, `${k.prefix}...`)), el("td", {}, k.scopes.join(", ")), el("td", {}, when(k.last_used_at)),
        el("td", {}, k.revoked_at ? "Revoked" : `${live ? "Expires" : "Expired"} ${when(k.expires_at)}`), el("td", {}, live && !own ? stop : null));
    }));
  };
  const create = busy(go, async () => {
    const made = await api("POST", "/keys", { name: name.value, scopes: kind.value.split(","), expires_in_days: 365 });
    shown.replaceChildren(el("p", {}, "Copy this key now. It cannot be shown again."), el("code", { className: "key" }, made.key)); name.value = ""; await load();
  });
  await load();
  box.append(el("h1", {}, "Keys"), el("p", { className: "muted" }, "Give each person and system its own key, so you can stop one without affecting the others."),
    el("form", { className: "box", onsubmit: create }, el("label", { htmlFor: "kname" }, "Name"), name, el("label", { htmlFor: "kkind" }, "Can do"), kind, go, shown),
    el("div", { className: "scroll" }, el("table", {}, el("thead", {}, el("tr", {}, ["Name", "Permissions", "Last used", "Status", ""].map((t) => el("th", {}, t)))), table)));
}

// --- activity ---
async function activity(box) {
  const check = await api("GET", "/audit/verify"), page = await api("GET", `/audit?limit=100&after_seq=${Math.max(0, check.entries - 99)}`);
  const save = el("button", {}, "Download signed report (last 30 days)");
  save.onclick = busy(save, async () => {
    const report = await api("POST", "/exports", { start: new Date(Date.now() - 30 * 864e5).toISOString(), end: new Date().toISOString() });
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
    el("a", { href: url, download: `layerwatch-report-${new Date().toISOString().slice(0, 10)}.json` }).click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  box.append(el("h1", {}, "Activity log"), el("p", { className: check.valid ? "" : "error" }, check.valid ? `All ${check.entries} entries are intact: nothing was changed or removed.` : `WARNING: the log was altered at entry ${check.first_bad_seq}.`),
    can("read") ? el("div", { className: "row" }, save) : "",
    el("div", { className: "scroll" }, el("table", {}, el("thead", {}, el("tr", {}, ["Time", "Who", "Action", "From", "Records"].map((t) => el("th", {}, t)))),
      el("tbody", {}, page.items.reverse().map((e) => el("tr", {}, el("td", {}, when(e.time)), el("td", { className: "code" }, e.actor === `key:${me.key_id}` ? "you" : e.actor.slice(0, 16)), el("td", {}, words(e.action.replace(".", ": ")) + (e.outcome === "ok" ? "" : ` (${e.outcome})`)), el("td", {}, e.ip), el("td", {}, String(e.record_count))))))));
}

addEventListener("DOMContentLoaded", () => {
  $("signin-form").onsubmit = (e) => { e.preventDefault(); sessionStorage.setItem("key", $("key").value.trim()); $("key").value = ""; signIn(); };
  $("signout").onclick = () => signOut();
  addEventListener("hashchange", () => { draw(); $("view").focus(); });
  sessionStorage.getItem("key") ? signIn() : signOut();
});
