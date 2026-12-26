"use strict";
// Collects what any website can already see about this browser. Results are shown as text only.
const LEVELS = { stop: ["critical", "Stop"], high: ["high", "High risk"], some: ["medium", "Be careful"], none: ["low", "No risk found"], unknown: ["medium", "Could not check everything"] };

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, props);
  node.append(...children.flat());
  return node;
}
function renderer() {
  try {
    const gl = document.createElement("canvas").getContext("webgl"), info = gl.getExtension("WEBGL_debug_renderer_info");
    return String(gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER));
  } catch { return ""; }
}
const device = () => ({
  timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "",
  automated: navigator.webdriver === true,
  renderer: renderer().slice(0, 512),
  platform: String(navigator.userAgentData?.platform || "").slice(0, 512),
  user_agent: navigator.userAgent.slice(0, 1024),
});
async function ask(path, body) {
  let reply;
  try { reply = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); } catch { throw new Error("Layerwatch cannot be reached."); }
  const data = await reply.json().catch(() => ({}));
  if (reply.status === 429) throw new Error(`Too many scans. Try again in ${reply.headers.get("Retry-After") || 60} seconds.`);
  if (!reply.ok) throw new Error(data.detail || `Error ${reply.status}`);
  return data;
}
function row(c) {
  const [style, name] = c.status === "ok" ? ["low", "OK"] : c.status === "unknown" ? ["low", "Not checked"] : LEVELS[c.level];
  return el("li", {}, el("strong", {}, c.name), " ", el("span", { className: `sev sev-${style}` }, name), el("div", {}, c.seen),
    c.risk ? [el("div", {}, c.risk), el("div", {}, el("strong", {}, "Do this: "), c.action)] : []);
}
function report(title, work) {
  const box = el("section", { className: "box" }, el("h2", {}, title), el("p", {}, "Scanning..."));
  work.then((r) => {
    const [style, name] = LEVELS[r.level];
    box.replaceChildren(el("h2", {}, `${title}: `, el("span", { className: `sev sev-${style}` }, name)), el("ul", { className: "findings" }, r.checks.map(row)));
  }, (e) => box.replaceChildren(el("h2", {}, title), el("p", { className: "error" }, e.message)));
  return box;
}
addEventListener("DOMContentLoaded", () => {
  const button = document.querySelector("#scan button");
  document.getElementById("scan").onsubmit = async (event) => {
    event.preventDefault();
    const address = document.getElementById("address").value.trim();
    const jobs = [["Your connection and device", ask("/check/connection", device())]];
    if (address) jobs.unshift([address.slice(0, 80), ask("/check/site", { address })]);
    button.disabled = true;
    document.getElementById("results").replaceChildren(...jobs.map(([title, work]) => report(title, work)));
    await Promise.allSettled(jobs.map((j) => j[1]));
    button.disabled = false;
  };
});
