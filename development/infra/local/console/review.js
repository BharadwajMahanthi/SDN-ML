"use strict";
const reviewView = (() => {
  let version = 0,
    timer;
  function stop() {
    version++;
    clearTimeout(timer);
  }
  function controls(rows, findings) {
    return rows
      .map((row) => {
        const finding = findings.find((f) => f.control === row.id);
        const summary = !row.applicable
          ? "Not observed"
          : row.gaps
            ? `${row.gaps} of ${row.applicable} missing`
            : `${row.applicable} observed`;
        return `<div class="review-control"><code>${esc(row.id)}</code>
        <div><strong>${esc(row.name)}</strong>${finding ? `<p>${esc(row.remedy)}</p><small>Severity ${esc(finding.severity)} · Confidence ${esc(finding.confidence)} · Last seen #${finding.evidence.id}</small>` : ""}</div>
        <span class="${row.gaps ? "warn" : row.applicable ? "met" : ""}">${summary}</span></div>`;
      })
      .join("");
  }
  function paint(report) {
    const gaps = report.controls.filter((c) => c.gaps).length;
    $("#web-summary").textContent =
      `${report.total} responses · ${gaps} ${gaps === 1 ? "control" : "controls"} with gaps`;
    $("#web-policy").innerHTML = controls(report.controls, report.findings);
    $("#web-mapping").innerHTML = report.categories
      .map(
        (c) =>
          `<div class="review-control"><code>${esc(c.id)}</code>
        <div><strong>${esc(c.name)}</strong><p>${esc(c.source)}<br>${esc(c.test || "No test mapped")}</p></div>
        <span>${esc(c.status)}</span></div>`,
      )
      .join("");
    $("#web-events").innerHTML = report.recent.length
      ? table(
          ["#", "Time", "Method", "Status", "Type", "Bytes", "Gap"],
          report.recent
            .map(
              (ev) =>
                `<tr><td>${ev.id}</td><td>${new Date(ev.at).toLocaleTimeString()}</td><td>${esc(ev.method)}</td><td>${ev.status}</td>
         <td>${esc(ev.mime)}</td><td>${ev.bytes}</td><td class="warn">${esc(ev.gaps.join(", ") || "—")}</td></tr>`,
            )
            .join(""),
        )
      : "<p>No application responses yet.</p>";
  }
  function show() {
    const active = version;
    view.innerHTML = heading(
      "Web security",
      "Passive review · This loopback console only",
      `<a class="swap" href="#lab">${ico("lab")} Topology studio</a>`,
    );
    if (!data.lab.enabled) {
      view.insertAdjacentHTML(
        "beforeend",
        "<p>Start the console with --enable-lab to measure its HTTP responses.</p>",
      );
      return;
    }
    view.insertAdjacentHTML(
      "beforeend",
      `<div class="review">
      <div class="spread"><strong id="web-summary" role="status">Reading observations…</strong>
      <button id="export-review" disabled>Save evidence</button></div>
      <section class="card"><div class="cardhead"><h2>ASVS 5.0.0 · Browser headers</h2></div>
      <p>Counts since server start. One missing response keeps a gap open. Document isolation applies to HTML only.</p>
      <div id="web-policy"></div></section>
      <section class="card"><div class="cardhead"><h2>Recent responses</h2></div>
      <p>Last 32 application replies. No paths, cookies or bodies. This page’s own polls are excluded.</p>
      <div id="web-events"></div></section>
      <section class="card"><div class="cardhead"><h2>OWASP Top 10 · 2025</h2></div>
      <p>Code and regression test references. Only a subset of A02 is measured here. A reference alone gives no assurance.</p>
      <div id="web-mapping"></div></section></div>`,
    );
    let latest;
    const save = $("#export-review");
    save.onclick = () => {
      if (!latest) return;
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(latest, null, 2)], {
          type: "application/json",
        }),
      );
      const a = document.createElement("a");
      a.href = url;
      a.download = "annulon-web-review.json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    };
    async function update() {
      if (!document.hidden) {
        try {
          const result = await request("/api/review");
          if (version !== active) return;
          paint(result);
          latest = result;
          save.disabled = false;
        } catch {
          if (version !== active) return;
          save.disabled = true;
          $("#web-summary").textContent =
            "Review unavailable. Previous observations are stale.";
        }
      }
      if (version === active) timer = setTimeout(update, 3000);
    }
    update();
  }
  return { show, stop };
})();
