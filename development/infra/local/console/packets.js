"use strict";
// Shared by the Netlab results pane and the self-contained offline report.
function packetHex(p, width) {
  const hex = p.hex.match(/../g) || [],
    lines = [];
  // Keep offset, hexadecimal bytes and printable data on the same line.
  const groupSize = width < 378 ? 4 : width < 605 ? 8 : 16;
  for (let k = 0; k < hex.length; k += groupSize) {
    const group = hex.slice(k, k + groupSize);
    const ascii = group
      .map((b) => {
        const n = parseInt(b, 16);
        return n >= 32 && n < 127 ? String.fromCharCode(n) : ".";
      })
      .join("");
    lines.push(
      k.toString(16).padStart(5, "0") +
        "   " +
        group.join(" ").padEnd(groupSize * 3) +
        "  " +
        ascii,
    );
  }
  return lines.join("\n");
}

function packetPanel(root, decode) {
  const escape = (s) =>
    String(s).replace(
      /[&<>"']/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[c],
    );
  if (!decode.packets) {
    root.textContent = decode.error;
    return;
  }
  const rows = decode.packets;
  root.innerHTML = `<div class="packethead"><h3>Packet inspector</h3><span></span><input type="search" placeholder="Find IP, port or protocol" aria-label="Find packets"></div>
 <div class="packetlist"><table><thead><tr>${["No.", "Time · s", "Source", "Destination", "Protocol", "Bytes"].map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody></tbody></table></div><div class="frame"></div>`;
  const find = (s) => root.querySelector(s);
  const endpoint = (addr, port) =>
    escape(
      (addr.includes(":") && port ? "[" + addr + "]" : addr) +
        (port ? ":" + port : ""),
    );
  let filtered = rows;
  const choose = (p) => {
    const previous = find(".packetlist .picked");
    if (previous) {
      previous.classList.remove("picked");
      previous.tabIndex = -1;
      previous.removeAttribute("aria-current");
    }
    if (!p) {
      find(".frame").textContent = "No matching frames";
      return;
    }
    const row = find(`[data-frame="${p.no}"]`);
    row.classList.add("picked");
    row.tabIndex = 0;
    row.setAttribute("aria-current", "true");
    find(".frame").innerHTML =
      `<div class="packethead"><b>Frame ${p.no}</b><span>${p.size} captured / ${p.wire} on wire · bytes</span></div><div class="layers">${escape(p.layers.split(":").join("  ›  ") + (p.ttl != null ? "  ·  TTL " + p.ttl : ""))}</div><pre>${escape(packetHex(p, root.clientWidth))}</pre>`;
  };
  const filter = () => {
    const q = find("input").value.toLowerCase().trim();
    filtered = rows.filter((p) =>
      [p.src, p.dst, p.sport, p.dport, p.protocol, p.layers]
        .join(" ")
        .toLowerCase()
        .includes(q),
    );
    find("span").textContent =
      filtered.length + " / " + rows.length + " frames · Netlab";
    find("tbody").innerHTML = filtered
      .map(
        (p) =>
          `<tr data-frame="${p.no}" tabindex="-1"><td>${p.no}</td><td>${Number(p.time).toFixed(9)}</td><td>${endpoint(p.src, p.sport)}</td><td>${endpoint(p.dst, p.dport)}</td><td>${escape(p.protocol)}</td><td>${p.size}</td></tr>`,
      )
      .join("");
    find(".packetlist").scrollTop = 0;
    choose(filtered[0]);
  };
  find("input").oninput = filter;
  find("tbody").onclick = (e) => {
    const tr = e.target.closest("tr");
    if (tr) {
      choose(rows[Number(tr.dataset.frame) - 1]);
      tr.focus({ preventScroll: true });
    }
  };
  find("tbody").onkeydown = (e) => {
    if (e.key === "Enter") e.target.click();
    if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
    e.preventDefault();
    const row =
      e.key === "ArrowDown"
        ? e.target.nextElementSibling
        : e.target.previousElementSibling;
    if (row) {
      row.click();
      row.scrollIntoView({ block: "nearest" });
    }
  };
  filter();
}
