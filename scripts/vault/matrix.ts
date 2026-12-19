export const tiers = {
  blocked: "Blocked",
  names: "See key names only",
  ask: "Ask first",
  auto: "Use automatically",
} as const;

export type Tier = keyof typeof tiers;

const html = (value: string) =>
  value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

export function renderMatrix(
  machines: ReadonlyArray<{ id: string; label: string; tier: Tier }>,
  requests: ReadonlyArray<{
    nonce: string;
    label: string;
    thread: string;
    tool: string;
    keys: string[];
  }>,
) {
  const columns = Object.entries(tiers);
  return `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Vault Settings</title>
<style>
:root{color-scheme:light dark}
body{max-width:52rem;margin:2rem auto;padding:0 1rem;font:1rem/1.5 system-ui,sans-serif}
h1,h2,p{margin:0 0 1rem}
.matrix{overflow-x:auto}
table{border-collapse:collapse;width:100%;margin:0 0 1rem}
th,td{padding:.625rem;text-align:center;border-bottom:1px solid GrayText}
th:first-child{text-align:left}
label{display:grid;min-height:2.75rem;min-width:2rem;place-items:center;cursor:pointer}
td:has(input:checked){background:color-mix(in srgb,Highlight 16%,Canvas)}
button{cursor:pointer;padding:.375rem .75rem;font:inherit}
li{margin-bottom:1rem}
code{overflow-wrap:anywhere}
.notice{margin-top:1rem}
</style>
<main>
<h1>Vault Settings</h1>
<p>One access tier per machine across all projects.</p>
<div class="matrix" role="region" aria-label="Machine access matrix" tabindex="0">
<table><thead><tr><th scope="col">Machine</th>${columns.map(([, label]) => `<th scope="col">${label}</th>`).join("")}<th scope="col">Apply</th></tr></thead>
<tbody>${machines
    .map(
      (machine, index) => `<tr>
<th scope="row">${html(machine.label)}</th>
${columns
  .map(
    ([value, label]) => `<td><label><input type="radio" name="tier" value="${value}"
  form="machine-${index}" aria-label="${html(machine.label)} · ${label}"${machine.tier === value ? " checked" : ""}></label></td>`,
  )
  .join("")}
<td><form id="machine-${index}" method="post" action="/tier"><input type="hidden" name="machine" value="${html(machine.id)}">
<button aria-label="Save access for ${html(machine.label)}">Save</button></form></td></tr>`,
    )
    .join("")}</tbody></table></div>
<p class="notice">New machines start on <strong>Ask first</strong>. Automatic access includes production keys.</p>
<h2>Requests</h2>
${
  requests.length === 0
    ? "<p>No pending requests.</p>"
    : `<ul>${requests
        .map(
          (entry) => `<li>
<p><strong>${html(entry.label)}</strong> requests ${html(entry.tool)} · all commands<br>
Thread <code>${html(entry.thread)}</code><br>Keys ${entry.keys.map(html).join(", ")}</p>
<form method="post" action="/approval"><input type="hidden" name="nonce" value="${html(entry.nonce)}">
<button name="answer" value="allow">Allow for thread</button>
<button name="answer" value="deny">Deny</button></form></li>`,
        )
        .join("")}</ul>`
}
</main></html>`;
}
