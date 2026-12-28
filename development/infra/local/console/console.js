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
      .replace(/^./, (c) => c.toUpperCase())
      .replace(/\b(ipv[46]|sdn|tcp|udp|dns|api|ssh)\b/gi, (v) =>
        v.toUpperCase().replace("IPV", "IPv"),
      )
      .replace(/\binkernel\b/gi, "in-kernel"),
  );
const paths = {
  close: "M5 5l14 14M5 19L19 5",
  review: "M4 3h16v18H4z M8 8l2 2 5-4 M8 15h8",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6",

  upload: "M3 15v4q0 2 2 2h14q2 0 2-2v-4 M12 16V3 M6 9l6-6 6 6",
  target:
    "M3 3h6 M3 3v6 M21 3v6 M21 3h-6 M3 21h6 M3 21v-6 M21 21h-6 M21 21v-6 M8 12h8 M12 8v8",
  packets: "M2 7l10-5 10 5-10 5Z M2 12l10 5 10-5 M2 17l10 5 10-5",
  network:
    "M12 7a5 5 0 1 1-5 5 5 5 0 0 1 5-5 M3 3l5 5 M16 8l5-5 M16 16l5 5 M8 16l-5 5",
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
  lab: "Netlab",
  network: "Live network",
  packets: "Packets",
  review: "Web security",
  overview: "Evidence overview",
  runs: "Evidence runs",
  capabilities: "Capabilities",
  agent: "Agent reports",
};
const formats = {
  SUPPORTED: "#56dac2",
  REPORTED: "#84a4ff",
  NOT_RUN: "#e3ab4b",
  NOT_IMPLEMENTED: "#3c4d67",
};
const view = $("#view");
let data,
  loading = false;
const date = (s) => new Date(s).toISOString().slice(0, 19).replace("T", " ");
const groups = {
  Network: ["lab", "network", "packets"],
  Security: ["review", "overview", "runs", "capabilities", "agent"],
};
const groupOf = (id) =>
  Object.keys(groups).find((group) => groups[group].includes(id));
const navLink = (id) =>
  `<a class="navitem" href="#${id}" aria-label="${pages[id]}">${ico(id, 18)}<span>${pages[id]}</span></a>`;
$("nav").innerHTML = Object.entries(groups)
  .map(
    ([name, ids]) =>
      `<div class="navgroup"><div class="eyebrow">${name}</div>${ids.map(navLink).join("")}</div>`,
  )
  .join("");
$("[data-refresh]").innerHTML = ico("refresh", 16);
$("#jump").innerHTML =
  ico("search", 16) + "<span>Jump to…</span><kbd>⌘ K</kbd>";
if (!/Mac|iPhone|iPad/.test(navigator.platform))
  $("#jump kbd").textContent = "Ctrl K";
const mobileBrand = $(".brand svg").cloneNode(true);
mobileBrand.querySelector("linearGradient").id = "mobile-brand";
mobileBrand.querySelector("path").setAttribute("fill", "url(#mobile-brand)");
$(".crumb").prepend(mobileBrand);
$("#labmode").innerHTML = ico("lock", 14) + "Isolated";
$("#labnav").innerHTML = groups.Network.filter((id) => id !== "lab")
  .map(navLink)
  .join("");
$("#skip").onclick = (e) => {
  e.preventDefault();
  view.focus();
};
function setupNavigation() {
  const dialog = $("dialog"),
    input = $(".finder input"),
    choices = $("#choices");
  const options = () => [...choices.querySelectorAll("a")];
  const fill = () => {
    const items = Object.keys(pages).filter((id) =>
      (pages[id] + " " + groupOf(id))
        .toLowerCase()
        .includes(input.value.trim().toLowerCase()),
    );
    choices.innerHTML =
      items.map(navLink).join("") || "<p>No matching workspaces</p>";
    options().forEach((a) =>
      a.classList.toggle("active", a.hash === "#" + page()),
    );
  };
  function open() {
    if (dialog.open) return;
    input.value = "";
    fill();
    dialog.showModal();
    input.focus();
  }
  input.oninput = fill;
  $("#jump").onclick = open;
  $("#dismiss").onclick = () => dialog.close();
  choices.onclick = (e) => {
    if (e.target.closest("a")) dialog.close();
  };
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      open();
      return;
    }
    if (!dialog.open) return;
    const links = options();
    if (e.key === "Enter" && e.target === input) {
      e.preventDefault();
      links[0]?.click();
    }
    if (["ArrowDown", "ArrowUp"].includes(e.key) && links.length) {
      e.preventDefault();
      const idx = links.indexOf(document.activeElement);
      const next =
        e.key === "ArrowDown" ? idx + 1 : idx < 0 ? links.length - 1 : idx - 1;
      (links[next] || input).focus();
    }
  });
}
setupNavigation();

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
      "Recorded evidence",
      "Archive · Linux privilege separation (KF-132) · no live readings",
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
  const totals = new Map();
  for (const row of rows)
    totals.set(state(row), (totals.get(state(row)) || 0) + 1);
  view.innerHTML =
    heading(
      caps ? "Capabilities" : "Evidence runs",
      caps
        ? "Declared status and the profiles covered by each claim."
        : "Selected device experiments and their negative controls. All times are UTC.",
    ) +
    `<div class="summary" aria-label="Filter by status">${[...totals].map(([status, n]) => `<button class="count ${esc(status)}" aria-pressed="false" data-status="${esc(status)}"><i></i>${words(status)} <strong>${n}</strong></button>`).join("")}</div>
    <div class="filter"><label>${ico("search")}<input type="search" aria-label="Search records" placeholder="Search ${caps ? "capabilities" : "runs"}…"></label><select aria-label="Status"><option value="">All statuses</option>${[...new Set(rows.map(state))].map((s) => `<option value="${s}">${words(s)}</option>`).join("")}</select></div><div id="results" class="card tablecard"></div>`;
  function filter() {
    const q = $(".filter input")
        .value.toLowerCase()
        .trim()
        .replaceAll("_", " "),
      s = $(".filter select").value;
    const subset = rows.filter(
      (r) =>
        (!s || s === state(r)) &&
        [r.key, r.title, r.profile, r.id, r.pack, ...(r.profiles || [])]
          .join(" ")
          .toLowerCase()
          .replaceAll("_", " ")
          .includes(q),
    );
    document
      .querySelectorAll(".count")
      .forEach((b) =>
        b.setAttribute("aria-pressed", String(b.dataset.status === s)),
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
  $(".summary").onclick = (e) => {
    const button = e.target.closest("[data-status]");
    if (!button) return;
    const select = $(".filter select");
    select.value =
      select.value === button.dataset.status ? "" : button.dataset.status;
    filter();
  };
  $(".filter input").oninput = filter;
  $(".filter select").onchange = filter;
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
  $("[data-export]").onclick = () =>
    download(
      r.key + "-summary.json",
      new Blob([JSON.stringify(r, null, 2)], { type: "application/json" }),
    );
}
function download(name, blob) {
  const a = document.createElement("a");
  a.download = name;
  a.href = URL.createObjectURL(blob);
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function agent() {
  const rows = data.turns;
  view.innerHTML = heading(
    "Agent reports",
    "Last complete turns from the selected local JSONL file. Counts are per turn unless marked cumulative.",
  );
  if (!rows?.length) {
    view.innerHTML += `<div class="card empty"><span class="emptyicon">${ico("agent", 30)}</span><h2>${rows ? "No complete reports" : "No report connected"}</h2>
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
const page = () => location.hash.slice(1).split("/")[0] || "lab";
function render() {
  if (!data) return;
  const p = page(),
    run = location.hash.split("/")[1];
  if (!Object.hasOwn(pages, p)) {
    location.hash = "overview";
    return;
  }
  $("#category").textContent = p === "lab" ? "Annulon" : groupOf(p);
  $("#section").innerHTML = ico("arrow", 13) + pages[p];
  document.title = pages[p] + " · Annulon";
  document.querySelectorAll("nav .navitem").forEach((a) => {
    const active = a.hash === "#" + p;
    a.classList.toggle("active", active);
    if (active) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  networkView.stop();
  reviewView.stop();
  studioView.stop();
  document.body.dataset.page = p;
  if (p === "overview") overview();
  if (p === "runs") run ? detail(run) : directory(false);
  if (p === "capabilities") directory(true);
  if (p === "agent") agent();
  if (p === "lab") studioView.show();
  if (p === "network") networkView.show();
  if (p === "review") reviewView.show();
  if (p === "packets") captureView();
}
async function request(url, method = "GET", payload) {
  const binary = payload instanceof ArrayBuffer;
  const res = await fetch(url, {
    method,
    headers: {
      "X-Annulon": "console",
      ...(payload
        ? {
            "Content-Type": binary
              ? "application/octet-stream"
              : "application/json",
          }
        : {}),
    },
    body: binary ? payload : payload ? JSON.stringify(payload) : undefined,
    signal: AbortSignal.timeout(24000),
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
    $("#updated").textContent = "Updated " + new Date().toLocaleTimeString();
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
  view.focus({ preventScroll: true });
  view.classList.remove("entered");
  requestAnimationFrame(() =>
    requestAnimationFrame(() => view.classList.add("entered")),
  );
  window.scrollTo(0, 0);
});
$("[data-refresh]").onclick = refresh;
setInterval(() => {
  if (!document.hidden && page() === "agent" && data?.turns != null) refresh();
}, 5000);
refresh();

// Files are decoded by this workstation's loopback service and never saved.
function captureView() {
  const ready = data.lab.enabled && data.lab.installed;
  view.innerHTML =
    heading(
      "Packet inspector",
      "Local PCAP and PCAPNG · Built-in decoder",
      `<a class="swap" href="#lab">${ico("lab")} Topology studio</a>`,
    ) +
    `<div class="card empty filepanel">
 <label class="filetarget">
 <span class="emptyicon">${ico("packets", 32)}</span>
 <strong>Open a saved capture</strong>
 <span>${ready ? "PCAP or PCAPNG · Up to 2 MiB and 4,096 frames" : "Build Netlab and start the console with --enable-lab."}</span>
 <span class="button">${ico("upload")} Choose file</span>
 <input id="openpcap" aria-label="Open capture" type="file" accept=".pcap,.pcapng" ${ready ? "" : "disabled"}>
 </label>
 <p>${ico("lock", 14)} Decoded locally in memory. Only open authorized captures. Raw bytes may contain private data.</p>
 <button id="forget" hidden>Clear capture</button>
 </div><div id="inspection" class="below"></div>`;
  const input = $("#openpcap"),
    panel = $("#inspection");
  $("#forget").onclick = captureView;
  input.onchange = async () => {
    const file = input.files[0];
    if (!file) return;
    panel.classList.remove("packets");
    if (file.size < 24 || file.size > 2 * 1024 * 1024) {
      panel.textContent = "Choose a complete capture within the size limit.";
      input.value = "";
      return;
    }
    input.disabled = true;
    panel.textContent = "Reading capture…";
    try {
      const bytes = await file.arrayBuffer();
      if (!input.isConnected) return;
      const decoded = await request("/api/inspect", "POST", bytes);
      if (!input.isConnected) return;
      $(".filepanel").classList.add("opened");
      $("#forget").hidden = false;
      panel.classList.add("packets");
      packetPanel(panel, decoded);
    } catch {
      panel.textContent = "Local packet inspection failed.";
    } finally {
      input.disabled = false;
      input.value = "";
    }
  };
}
