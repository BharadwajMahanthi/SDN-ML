"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) =>
  String(s).replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const words = (s) =>
  esc(
    s
      .replaceAll("_", " ")
      .toLowerCase()
      .replace(/^./, (c) => c.toUpperCase()),
  );
const paths = {
  overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  runs: "M6 3h12v18H6z M9 8h6 M9 12h6 M9 16h4",
  capabilities: "M12 2l8 3v6c0 5-4 9-8 11-4-2-8-6-8-11V5z M8 11l3 3 5-5",
  agent: "M2 12h5l3-8 4 16 3-8h5",
  lab: "M9 3h6v5H9z M12 8v5 M5 16v-3h14v3 M2 16h6v5H2z M16 16h6v5h-6z",
  refresh: "M21 10a9 9 0 1 0-1 7 M21 4v6h-6",
  arrow: "m9 5 7 7-7 7",
  play: "M6 4l13 8-13 8Z",
  server: "M3 4h18v6H3z M3 14h18v6H3z M6 7h1 M6 17h1",
  alert: "M12 3 2 21h20z M12 9v5 M12 17v.5",
  check: "M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0 M7 12l3 3 7-7",
  lock: "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3",
  terminal: "M3 4h18v16H3z M7 9l3 3-3 3 M13 15h4",
};
const ico = (key, size = 17) =>
  `<svg aria-hidden="true" width="${size}" height="${size}" viewBox="0 0 24 24" stroke="currentColor" fill="none" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[key]}"/></svg>`;
const badge = (s) => `<span class="pill ${esc(s)}">${words(s)}</span>`;
const link = (href, txt) =>
  `<a class="textlink" href="#${href}">${txt} ${ico("arrow", 13)}</a>`;
const heading = (title, note, control = "") =>
  `<div class="heading"><div><h1>${esc(title)}</h1><p>${esc(note)}</p></div>${control}</div>`;
const metrics = (rows) =>
  `<div class="metrics">${rows.map(([icon, label, value]) => `<div class="metric"><div class="row"><span class="icon">${ico(icon)}</span>${label}</div><div class="value">${esc(value ?? "—")}</div></div>`).join("")}</div>`;
const table = (heads, body, cls = "") =>
  `<div class="scroll"><table class="${cls}"><thead><tr>${heads.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${body || `<tr><td colspan="${heads.length}">No matching records</td></tr>`}</tbody></table></div>`;
const pages = {
  overview: "Overview",
  runs: "Evidence runs",
  capabilities: "Capabilities",
  agent: "Agent reports",
  lab: "Netlab",
};
const formats = {
  SUPPORTED: "#0e9b82",
  REPORTED: "#758be0",
  NOT_RUN: "#e3ab4b",
  NOT_IMPLEMENTED: "#dce3ed",
};
const view = $("#view");
let data,
  busy = false,
  lastLab = null,
  selected = "linear,4",
  loading = false;
const date = (s) => new Date(s).toISOString().slice(0, 19).replace("T", " ");
$("nav").innerHTML = Object.entries(pages)
  .map(
    ([id, title]) =>
      `<a class="navitem" href="#${id}">${ico(id, 18)}${title}</a>`,
  )
  .join("");
$("[data-refresh]").innerHTML = ico("refresh", 15) + " Refresh";

function ring() {
  const total = data.capabilities.length;
  let offset = 0,
    arcs = "",
    legend = "";
  for (const [state, color] of Object.entries(formats)) {
    const count = data.capabilities.filter((r) => r.status === state).length;
    const part = total ? (count * 100) / total : 0;
    if (part)
      arcs += `<circle cx="55" cy="55" r="45" stroke="${color}" pathLength="100" stroke-dasharray="${part} ${100 - part}" stroke-dashoffset="-${offset}"/>`;
    offset += part;
    legend += `<div><svg width="9" height="9"><circle fill="${color}" cx="4.5" cy="4.5" r="4.5"/></svg>${words(state)}<b>${count}</b></div>`;
  }
  return `<div class="card"><div class="cardhead"><h2>Capability status</h2>${link("capabilities", "View all")}</div>
    ${
      total
        ? `<div class="ring"><svg viewBox="0 0 110 110" class="donut" aria-label="${total} capabilities"><g fill="none" stroke-width="11" transform="rotate(-90 55 55)">${arcs}</g><text x="55" y="57" text-anchor="middle">${total}</text><text class="tiny" x="55" y="70" text-anchor="middle">Capabilities</text></svg><div class="legend">${legend}</div></div>
    <div class="caption"><p>Support applies to listed profiles only.</p></div>`
        : "<p>Registry unavailable.</p>"
    }</div>`;
}
function traffic(run) {
  const steps = [
    ["baseline", "Baseline", "agent"],
    ["contained", "Containment", "lock"],
    ["recovered", "Recovery", "refresh"],
  ];
  return `<div class="card"><div class="cardhead"><h2>Workload connectivity</h2>${badge(run.verdict)}</div>
    <p>Recorded on ${esc(run.profile)} · ${esc(run.kernel)} · ${esc(run.machine)}</p>
    <div class="flow">${steps
      .map(([id, label, icon]) => {
        const state = run.traffic[id + "_workload"] || "NOT_RUN";
        const bystander = run.traffic[id + "_bystander"];
        return `<div class="step"><span class="icon ${esc(state)}">${ico(icon, 22)}</span><b>${label}</b>
       ${badge(state)}<small>Bystander ${bystander ? words(bystander).toLowerCase() : "unmeasured"}</small></div>`;
      })
      .join("")}</div>
    <div class="caption"><p>${date(run.started)} UTC</p>${link("runs/" + run.key, "Inspect run")}</div></div>`;
}
function runTable(rows) {
  return table(
    ["Experiment", "Profile", "Verdict", "Verified", "Started · UTC", ""],
    rows
      .map(
        (r) => `<tr data-href="runs/${r.key}">
    <td><a href="#runs/${r.key}"><span class="icon">${ico("server")}</span>${esc(r.title)}</a></td>
    <td class="mono">${esc(r.profile)}</td><td>${badge(r.verdict)}</td>
    <td class="money">${r.verified} / ${Object.keys(r.answers).length}</td>
    <td class="muted mono">${date(r.started)}</td><td>${ico("arrow", 15)}</td></tr>`,
      )
      .join(""),
    "compact",
  );
}
function overview() {
  const r = data.runs.find((r) => r.key === "kf-132-refvm-separated-chain");
  const m = r?.metrics || {};
  view.innerHTML =
    heading(
      "Security overview",
      "Recorded experiments · Linux privilege separation (KF-132)",
      `<a class="button" href="#lab">${ico("lab")} Open Netlab</a>`,
    ) +
    metrics([
      ["agent", "Agent turns", m.turns],
      ["alert", "Supported findings", m.supported_findings],
      ["capabilities", "Broker actions", m.broker_applied],
      [
        "check",
        "Verified checks",
        r ? `${r.verified} / ${Object.keys(r.answers).length}` : null,
      ],
    ]) +
    `<div class="split">${r ? traffic(r) : '<div class="card">KF-132 evidence unavailable</div>'}${ring()}</div>
       <section class="card tablecard"><div class="cardhead"><h2>Recent evidence</h2>${link("runs", "All runs")}</div>${runTable(data.runs.slice(0, 5))}</section>`;
}
function directory(caps) {
  const rows = caps ? data.capabilities : data.runs;
  const state = (row) => (caps ? row.status : row.verdict);
  view.innerHTML =
    heading(
      caps ? "Capabilities" : "Evidence runs",
      caps
        ? "Declared status and the profiles covered by each claim."
        : "Selected device experiments and their negative controls. All times are UTC.",
    ) +
    `<div class="filter"><input aria-label="Search records" placeholder="Search ${caps ? "capabilities" : "runs"}…"><select aria-label="Status"><option value="">All statuses</option>${[...new Set(rows.map(state))].map((s) => `<option value="${s}">${words(s)}</option>`).join("")}</select></div><div id="results" class="card tablecard"></div>`;
  function filter() {
    const q = $("input").value.toLowerCase().trim().replaceAll("_", " "),
      s = $("select").value;
    const subset = rows.filter(
      (r) =>
        (!s || s === state(r)) &&
        [r.key, r.title, r.profile, r.id, r.pack, ...(r.profiles || [])]
          .join(" ")
          .toLowerCase()
          .replaceAll("_", " ")
          .includes(q),
    );
    $("#results").innerHTML = caps
      ? table(
          ["Capability", "Pack", "Status", "Declared profiles"],
          subset
            .map(
              (r) =>
                `<tr><td>${words(r.id)}</td><td>${words(r.pack)}</td><td>${badge(r.status)}</td><td class="mono">${r.profiles.map(esc).join(", ") || "—"}</td></tr>`,
            )
            .join(""),
        )
      : runTable(subset);
  }
  $("input").oninput = filter;
  $("select").onchange = filter;
  filter();
}
function detail(key) {
  const r = data.runs.find((x) => x.key === key);
  if (!r) {
    view.innerHTML = heading(
      "Run unavailable",
      "Refresh or choose another run.",
      link("runs", "All runs"),
    );
    return;
  }
  const checks = Object.entries(r.answers).sort(
    (a, b) => (a[1] === "VERIFIED") - (b[1] === "VERIFIED"),
  );
  const list = Object.entries(r.metrics)
    .map(
      ([k, v]) =>
        `<div class="item"><span>${words(k)}</span><strong>${esc(v)}</strong></div>`,
    )
    .join("");
  view.innerHTML =
    heading(
      r.title,
      r.profile + " · " + date(r.started) + " UTC",
      link("runs", "All runs"),
    ) +
    (r.note ? `<div class="notice">${esc(r.note)}</div>` : "") +
    `<div class="split"><section class="card"><div class="cardhead"><h2>Checks · ${r.verified} of ${checks.length} verified</h2>${badge(r.verdict)}</div>
       <div class="space">${checks.map(([name, s]) => `<div class="item"><span>${words(name)}</span>${badge(s)}</div>`).join("")}</div></section>
       <div><section class="card"><h2>Source artifact</h2><p class="space">${esc(r.machine)} · ${esc(r.kernel)}</p><div class="mono">docs/evidence/${esc(r.file)}</div>
       <div class="kicker space">SHA-256</div><div class="mono">${r.sha256}</div>
       ${list ? `<h2 class="space">Measurements</h2>${list}` : ""}
       <button class="space" data-export>Export summary JSON</button></section></div></div>`;
  $("[data-export]").onclick = () => {
    const a = document.createElement("a");
    a.download = r.key + "-summary.json";
    a.href = URL.createObjectURL(
      new Blob([JSON.stringify(r, null, 2)], { type: "application/json" }),
    );
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
}

function agent() {
  const rows = data.turns;
  view.innerHTML = heading(
    "Agent reports",
    "Last complete turns from the selected local JSONL file. Counts are per turn unless marked cumulative.",
  );
  if (!rows?.length) {
    view.innerHTML += `<div class="card"><h2>${rows ? "No complete reports" : "No report connected"}</h2>
      <p class="space">Point the console at an existing agent stdout file. The console reads up to 60 complete records and refreshes this page every five seconds.</p>
      <pre>python3 development/infra/local/console serve --report agent.jsonl</pre>
      <p class="space">Recorded experiments are available separately. ${link("runs", "View evidence")}</p></div>`;
    return;
  }
  const r = rows.at(-1);
  view.innerHTML +=
    metrics([
      ["agent", "Observations", r.observations],
      ["alert", "Findings", r.findings],
      ["runs", "Drops · cumulative", r.dropped],
      ["check", "Trust silence", r.trustworthy_absence ? "Yes" : "No"],
    ]) +
    `<section class="card tablecard"><div class="cardhead"><h2>Latest reported turns</h2>${badge(r.liveness)}</div>
    ${table(
      [
        "Turn",
        "Liveness",
        "Observations",
        "Findings",
        "Actions",
        "Trust silence",
      ],
      [...rows]
        .reverse()
        .map(
          (t, i) =>
            `<tr><td>${i ? "−" + i : "Latest"}</td><td>${badge(t.liveness)}</td><td>${t.observations}</td><td>${t.findings}</td><td>${
              Object.entries(t.actions)
                .map(([k, v]) => words(k) + " × " + v)
                .join(", ") || "—"
            }</td><td>${t.trustworthy_absence ? "Yes" : "No"}</td></tr>`,
        )
        .join(""),
    )}</section>
    <p>Degraded can mean unknown loss. Report age and current process health cannot be inferred from the last line.</p>`;
}
function diagram(spec) {
  const xs = [80, 240, 400, 560];
  const switches = {
    "linear,4": xs.map((x) => [x, 85]),
    "tree,2,2": [
      [320, 33],
      [160, 105],
      [480, 105],
    ],
    "single,4": [[320, 76]],
  }[spec];
  const edge = (a, b) =>
    `<path d="M${a.join(" ")} L${b.join(" ")}" fill="none" stroke="#7da7b6" stroke-width="2.2"/>`;
  const node = ([x, y], name, color) =>
    `<rect x="${x - 29}" y="${y - 18}" width="58" height="36" rx="9" fill="${color}"/><text x="${x}" y="${y + 5}" fill="white" font-size="15" font-weight="600" text-anchor="middle">${name}</text>`;
  return `<svg viewBox="0 0 640 245" role="img" aria-label="${esc(spec)} topology preview">
    ${switches
      .slice(1)
      .map((s, i) => edge(s, switches[spec === "tree,2,2" ? 0 : i]))
      .join("")}
    ${xs.map((x, i) => edge([x, 209], switches[spec === "tree,2,2" ? 1 + Math.floor(i / 2) : i % switches.length]) + node([x, 209], "h" + (i + 1), "#0b806f")).join("")}
    ${switches.map((s, i) => node(s, "s" + (i + 1), "#233651")).join("")}</svg>`;
}
function lab() {
  const { enabled, installed, presets } = data.lab,
    ready = enabled && installed;
  const labels = {
    "linear,4": "Linear · 4 hosts",
    "single,4": "Single switch · 4 hosts",
    "tree,2,2": "Tree · 4 hosts",
  };
  view.innerHTML =
    heading(
      "Netlab",
      "Isolated userspace experiment · virtual time · no host interfaces",
    ) +
    `<div class="card"><div class="cardhead"><h2>Network topology</h2><div class="toolbar">
    <select aria-label="Topology" ${busy ? "disabled" : ""}>${presets.map((p) => `<option ${p === selected ? "selected" : ""} value="${esc(p)}">${esc(labels[p])}</option>`).join("")}</select>
    <button class="primary" id="run" ${busy || !ready ? "disabled" : ""}>${ico("play", 14)} ${busy ? "Running…" : "Run demo"}</button></div></div>
    <div class="net">${diagram(selected)}</div><p class="space">Send ICMP, UDP and TCP traffic from h1 to h4, disconnect h4, verify the drop and reconnect.</p>
    ${ready ? "" : `<div class="notice space">${installed ? "Start the console with --enable-lab to allow demos." : "Build Netlab in release mode and start the console as a regular user."}</div>`}</div>
    <div id="labresult" class="space">${lastLab ? `<div class="card"><div class="cardhead"><h2>Netlab output</h2>${badge(lastLab.ok ? "VERIFIED" : "FAILED")}</div><pre>${esc(lastLab.output)}</pre></div>` : ""}</div>`;
  $("select").onchange = (e) => {
    selected = e.target.value;
    lastLab = null;
    lab();
  };
  $("#run").onclick = async () => {
    if (busy || !ready) return;
    busy = true;
    lastLab = null;
    lab();
    try {
      lastLab = await request("/api/demo/" + selected, "POST");
    } catch {
      lastLab = {
        ok: false,
        output: "The console could not complete the demo.",
      };
    } finally {
      busy = false;
      if (page() === "lab") lab();
    }
  };
}
const page = () => location.hash.slice(1).split("/")[0] || "overview";
function render() {
  if (!data) return;
  const p = page(),
    run = location.hash.split("/")[1];
  if (!Object.hasOwn(pages, p)) {
    location.hash = "overview";
    return;
  }
  $("#section").textContent = pages[p];
  document.title = pages[p] + " · Annulon";
  document.querySelectorAll(".navitem").forEach((a) => {
    const active = a.hash === "#" + p;
    a.classList.toggle("active", active);
    if (active) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  if (p === "overview") overview();
  if (p === "runs") run ? detail(run) : directory(false);
  if (p === "capabilities") directory(true);
  if (p === "agent") agent();
  if (p === "lab") lab();
}
async function request(url, method = "GET") {
  const res = await fetch(url, {
    method,
    headers: { "X-Annulon": "console" },
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) throw Error("Request failed");
  return res.json();
}
async function refresh() {
  if (loading) return;
  loading = true;
  $("[data-refresh]").disabled = true;
  try {
    data = await request("/api/overview");
    $("#connection").innerHTML = '<i class="dot"></i>Local console';
    $("#updated").textContent = "Read at " + new Date().toLocaleTimeString();
    $("#alerts").innerHTML = data.issues
      .map((i) => `<div class="notice">${esc(i)}</div>`)
      .join("");
    render();
  } catch {
    $("#connection").textContent = "Disconnected";
    $("#alerts").innerHTML =
      '<div class="notice">Refresh failed. Any visible results are from the previous read.</div>';
    if (!data) view.textContent = "Local console unavailable";
  } finally {
    loading = false;
    $("[data-refresh]").disabled = false;
  }
}
document.addEventListener("click", (e) => {
  const tr = e.target.closest("[data-href]");
  if (tr && !e.target.closest("a")) location.hash = tr.dataset.href;
});
window.addEventListener("hashchange", () => {
  render();
  window.scrollTo(0, 0);
});
$("[data-refresh]").onclick = refresh;
setInterval(() => {
  if (!document.hidden && page() === "agent" && data?.turns != null) refresh();
}, 5000);
refresh();
