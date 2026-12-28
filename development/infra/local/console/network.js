"use strict";
const networkView = (() => {
  const ids = new Map();
  let version = 0,
    timer = null,
    stopSampling = null,
    paused = false,
    showAddresses = false,
    watch = [],
    latest = null;
  const period = 3000;
  let selectedSiteDevice, siteSource;
  function stop() {
    stopSampling?.();
    stopSampling = null;
    version++;
    clearTimeout(timer);
    latest = null;
    selectedSiteDevice = siteSource = undefined;
    ids.clear();
  }
  function matching(...values) {
    return values.some((value) => watch.includes(String(value).toLowerCase()));
  }
  function paintSite(site) {
    const root = $("#site-map");
    $("#reveal").textContent =
      (showAddresses ? "Mask" : "Show") +
      (site?.devices ? " addresses and site labels" : " addresses");
    if (!site?.devices) {
      root.onclick = null;
      selectedSiteDevice = siteSource = undefined;
      root.textContent = site
        ? "Site report " + site.status + "."
        : "Connect a local inventory feed with --site-report FILE.";
      return;
    }
    const { devices, links } = site;
    if (siteSource !== site.source) selectedSiteDevice = undefined;
    siteSource = site.source;
    const labels = new Map(devices.map((d, i) => [d.id, "Device " + (i + 1)]));
    const name = (id) =>
      showAddresses ? esc(id) : labels.get(id) || "Unlisted peer";
    const current =
      devices.find((d) => d.id === selectedSiteDevice) ||
      devices.find((d) => d.service?.shortfall) ||
      devices[0];
    selectedSiteDevice = current.id;
    const floors = new Map();
    for (const [index, d] of devices.entries()) {
      const floor = d.floor ?? "";
      if (!floors.has(floor)) floors.set(floor, []);
      floors
        .get(floor)
        .push(
          `<button data-site="${index}" aria-pressed="${current === d}"><b>${name(d.id)}</b><small>${esc(d.role)}${d.service?.shortfall ? " · below target" : ""}</small></button>`,
        );
    }
    const neighbors = links.filter(
      (l) => l.a === current.id || l.b === current.id,
    );
    const s = current.service;
    const expired =
      site.status === "stale" || Date.now() >= site.expires_at * 1000;
    const old = root.querySelector(".site-floors");
    const top = old?.scrollTop ?? 0,
      focused = root.contains(document.activeElement);
    root.innerHTML = `<div class="spread"><h3>Site map · ${devices.length} devices</h3>
    <span class="${expired ? "warn" : ""}">${paused ? "Paused · " : ""}${expired ? "Stale" : "Reported"} · ${new Date(site.observed_at * 1000).toLocaleString()}</span></div>
    <p>${showAddresses ? esc(site.source) + " · " : ""}${links.filter((l) => l.state === "reciprocal").length} reciprocal links · ${links.filter((l) => l.state === "conflict").length} conflicts · ${site.without_reciprocal.length} devices without reciprocal links</p>
    <div class="site-grid"><div class="site-floors">${[...floors].map(([f, buttons], i) => `<section><b>${f ? (showAddresses ? "Floor " + esc(f) : "Group " + (i + 1)) : "Floor unknown"}</b><div>${buttons.join("")}</div></section>`).join("")}</div>
    <div class="site-detail"><h3>${name(current.id)}${showAddresses && current.rack ? " · Rack " + esc(current.rack) : ""}</h3>
    <p>Capabilities · ${esc(current.capabilities.join(" / ") || "unknown")}</p>
    ${s ? `<p class="${s.shortfall ? "warn" : ""}">${showAddresses ? esc(s.model) : "Model"} · ${s.ready} ready / ${s.desired} requested</p>` : ""}
    ${neighbors.map((l) => `<div><b>${name(l.a)} ${showAddresses ? esc(l.port_a) : ""} ${l.state === "reciprocal" ? "↔" : "→"} ${name(l.b)} ${showAddresses ? esc(l.port_b) : ""}</b><small>${esc(l.state)}</small></div>`).join("") || "No port reports"}</div></div>
    <small>Source-reported inventory only. A reciprocal link has matching reports from both ports. Unreported devices and connections remain unknown.</small>`;
    root.querySelector(".site-floors").scrollTop = top;
    if (focused)
      root
        .querySelector('[aria-pressed="true"]')
        ?.focus({ preventScroll: true });
    root.onclick = (e) => {
      const b = e.target.closest("[data-site]");
      if (!b) return;
      selectedSiteDevice = devices[+b.dataset.site].id;
      paintSite(site);
    };
  }
  function paint() {
    paintSite(latest.site);
    const {
      interfaces,
      neighbors,
      connections,
      observed_at,
      vpn,
      issues,
      platform,
    } = latest;
    if (ids.size > 4096) ids.clear();
    const label = (ip) => {
      if (!ip) return "—";
      if (showAddresses) return esc(ip);
      if (!ids.has(ip)) ids.set(ip, "Address " + (ids.size + 1));
      return ids.get(ip);
    };
    const groups = new Map();
    function group(name) {
      if (!groups.has(name))
        groups.set(name, { addresses: [], peers: new Map() });
      return groups.get(name);
    }
    function peer(name, ip) {
      const { peers } = group(name);
      if (!peers.has(ip)) peers.set(ip, { ip, cached: false, flows: [] });
      return peers.get(ip);
    }
    for (const i of interfaces) group(i.name).addresses.push(i.address);
    for (const n of neighbors) peer(n.interface, n.address).cached = true;
    for (const c of connections) peer(c.interface, c.peer).flows.push(c);
    const watched = (c) =>
      matching(c.peer, c.local, c.peer_port, c.local_port, c.protocol);
    const hits = connections.filter(watched).length;
    const unique = new Set(connections.map((c) => c.peer)).size;
    const groupsSorted = [...groups].sort(
      (a, b) => b[1].peers.size - a[1].peers.size,
    );
    $("#nettime").textContent =
      `${paused ? "Paused" : "Observed"} · ${new Date(observed_at).toLocaleTimeString()} · ${platform}`;
    $("#vpn-state").textContent = vpn?.available
      ? `System VPN · ${vpn.connected} of ${vpn.profiles} profiles connected${vpn.unknown ? " · " + vpn.unknown + " unknown" : ""}`
      : "System VPN · manager unavailable";
    $("#netissue").innerHTML = issues
      .map((s) => `<p class="warn">${esc(s)}</p>`)
      .join("");
    $("#counts").innerHTML = [
      [groups.size - Number(groups.has(null)), "Interfaces in view"],
      [neighbors.length, "Cached neighbors"],
      [unique, "Remote addresses"],
      [connections.length, "Connected sockets"],
      [hits, "Watched sockets"],
    ]
      .map(([n, k]) => `<div><strong>${n}</strong>${k}</div>`)
      .join("");
    const rows = groupsSorted
      .map(([name, group]) => {
        const peers = [...group.peers.values()];
        return `<div class="branch"><div class="adapter ${group.addresses.some((a) => matching(a)) ? "watch" : ""}"><b>${ico("server")} ${esc(name ?? "Unresolved")}</b><small>${group.addresses.map(label).join(" · ") || "No bound address"}</small></div>
 <div class="peers">${
   peers
     .map((p) => {
       const active = p.flows.length > 0;
       return `<div class="peer ${active ? "active" : ""} ${matching(p.ip) || p.flows.some(watched) ? "watch" : ""}"><b>${label(p.ip)}</b>
 <small>${p.cached ? "Neighbor cache" : ""}${p.cached && active ? " · " : ""}${active ? [...new Set(p.flows.map((c) => c.protocol))].join(" + ") + " × " + p.flows.length : ""}</small></div>`;
     })
     .join("") || "<small>No peers observed</small>"
 }</div></div>`;
      })
      .join("");
    $("#netgraph").innerHTML =
      `<div class="machine">${ico("network", 23)} This host</div>${rows || "<p>No network records available</p>"}`;
    $("#sockets").innerHTML = table(
      [
        "Protocol",
        "Local address",
        "Port",
        "Remote address",
        "Port",
        "Interface",
      ],
      connections
        .map(
          (c) =>
            `<tr class="${watched(c) ? "watch" : ""}"><td>${esc(c.protocol)}</td><td>${label(c.local)}</td><td>${c.local_port}</td><td>${label(c.peer)}</td><td>${c.peer_port}</td><td>${esc(c.interface ?? "Unresolved")}</td></tr>`,
        )
        .join(""),
    );
    $("#cacheinfo").textContent = neighbors.length
      ? "Cached addresses can be stale or refer to the same device."
      : "No usable neighbor bindings returned. Other devices may still be connected.";
  }
  function observationPanel(active) {
    if (!data.observation_point) return;
    view.insertAdjacentHTML(
      "beforeend",
      `<section id="live-sample" class="resultbox">
    <div class="spread"><h3>${ico("packets")} Ethernet observation · ${esc(data.observation_point)}</h3>
    <div class="row"><button id="observe">Sample once</button><button id="repeat-samples">Start sampling</button></div></div>
    <p>Up to 2 s or 512 frames per sample, with gaps. Length, EtherType and VLAN${data.transport ? ", IP protocol and ports from a 128-byte prefix" : ""}. Raw bytes are discarded.</p>
    <div id="sample-results" role="status"></div></section>`,
    );
    const button = $("#observe"),
      repeat = $("#repeat-samples"),
      panel = $("#sample-results");
    let running = false,
      busy = false,
      next;
    function halt() {
      running = false;
      clearTimeout(next);
      repeat.textContent = "Start sampling";
      repeat.disabled = button.disabled = busy;
    }
    const hidden = () => {
      if (document.hidden) halt();
    };
    document.addEventListener("visibilitychange", hidden);
    stopSampling = () => {
      halt();
      document.removeEventListener("visibilitychange", hidden);
    };
    button.onclick = () => sample();
    repeat.onclick = () => {
      if (running) return halt();
      running = true;
      repeat.textContent = "Stop sampling";
      sample();
    };
    async function sample() {
      if (busy || version !== active || document.hidden) return halt();
      busy = true;
      button.disabled = true;
      repeat.disabled = !running;
      if (!running || !panel.childElementCount)
        panel.textContent = "Reading local Ethernet headers…";
      try {
        const result = await request("/api/observe", "POST");
        if (version !== active || !panel.isConnected) return;
        if (result.error) {
          panel.textContent = result.error;
          halt();
          return;
        }
        const { stats, frames, elapsed_ms, limited } = result;
        const summary = stats
          ? `Provider drops ${stats.dropped} · Interface drop counter ${stats.interface_dropped}`
          : "Drop counters unavailable";
        panel.innerHTML = `<p>${new Date().toLocaleTimeString()} · ${frames.length} frames · ${elapsed_ms} ms · ${summary}${limited ? " · Frame limit reached" : ""}</p>`;
        if (frames.length)
          panel.insertAdjacentHTML(
            "beforeend",
            table(
              [
                "Read offset · µs",
                "Wire bytes",
                "EtherType",
                "VLAN",
                ...(data.transport ? ["Protocol", "Ports"] : []),
              ],
              frames
                .map((f) => {
                  const proto =
                    { 1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6" }[
                      f.ip_protocol
                    ] ??
                    f.ip_protocol ??
                    "—";
                  const highlight = matching(proto, ...(f.ports || []));
                  return `<tr class="${highlight ? "watch" : ""}"><td>${f.us}</td><td>${f.wire}</td><td>${f.ether_type == null ? "Unknown" : "0x" + f.ether_type.toString(16).padStart(4, "0")}</td><td>${f.vlan ?? "—"}</td>${data.transport ? `<td>${esc(proto)}</td><td>${esc(f.ports?.join(" → ") ?? "—")}</td>` : ""}</tr>`;
                })
                .join(""),
            ),
          );
      } catch {
        halt();
        panel.textContent = "Observation unavailable. Check the console.";
      } finally {
        busy = false;
        if (running && version === active && !document.hidden)
          next = setTimeout(sample, 500);
        else halt();
      }
    }
  }
  function show() {
    const active = version;
    view.innerHTML = heading(
      "Live network",
      "Passive OS snapshots  ·  Established TCP and connected UDP  ·  Neighbor cache",
      `<a class="swap" href="#lab">${ico("lab")} Topology studio ${ico("arrow", 13)}</a>`,
    );
    if (!data.network_enabled) {
      view.insertAdjacentHTML(
        "beforeend",
        `<section class="controls"><div><h3>Network visibility is off</h3><p>Enable this view only on a trusted single-user computer. It reads local socket and neighbor tables.</p><pre>python3 development/infra/local/console serve --enable-lab --enable-network</pre></div></section>`,
      );
      return;
    }
    paused = false;
    observationPanel(active);
    view.insertAdjacentHTML(
      "beforeend",
      `<div class="workbench"><div class="toolrow">
 <span id="nettime">Reading local tables…</span><button id="pause">Pause</button><button id="reveal">${showAddresses ? "Mask" : "Show"} addresses</button>
 <div class="righttools"><label for="watch">Watchlist</label><input id="watch" type="text" maxlength="512" placeholder="IPs, ports, TCP or UDP" value="${esc(watch.join(", "))}"><button id="applywatch">Apply</button></div></div>
   <details class="vpn"><summary id="vpn-state">Reading system VPN…</summary>
   <p>Manager state cannot confirm which traffic uses a tunnel. Use existing profiles from your own terminal. Profile names stay out of this view.</p>
   <pre>python3 development/infra/local/console vpn list
python3 development/infra/local/console vpn connect PROFILE
python3 development/infra/local/console vpn disconnect PROFILE</pre></details>
   <div id="netissue" role="status"></div><div id="site-map"></div><div id="counts"></div>
 <div class="netlegend"><span>Logical associations</span><span>Connected peer</span><span>Cached only</span><span>Watchlist</span></div>
 <div id="netgraph" class="board"></div>
 <div class="netnotes"><p id="cacheinfo"></p><p>Refreshes 3 seconds after each read. Cached entries do not establish presence. A single host cannot see all switches, other clients’ traffic, short flows or unconnected datagrams.</p></div></div>
 <div class="resultbox below"><h3>Socket table</h3><div id="sockets"></div></div>`,
    );
    async function update() {
      if (version !== active || paused) return;
      if (!document.hidden) {
        try {
          const r = await request("/api/network");
          if (version !== active || paused) return;
          latest = r;
          paint();
        } catch {
          if (version !== active || paused) return;
          $("#netissue").textContent =
            "Snapshot failed. Previous observations are stale.";
          $("#nettime").textContent = "Stale";
          if (latest?.site?.devices) {
            latest.site.status = "stale";
            paintSite(latest.site);
          }
        }
      }
      if (active === version && !paused) timer = setTimeout(update, period);
    }
    $("#pause").onclick = () => {
      if (paused) {
        stop();
        show();
        return;
      }
      paused = true;
      stopSampling?.();
      clearTimeout(timer);
      $("#pause").textContent = "Resume";
      $("#nettime").textContent = "Paused · last snapshot";
      if (latest) paint();
    };
    $("#reveal").onclick = () => {
      showAddresses = !showAddresses;
      if (latest) paint();
    };
    $("#applywatch").onclick = () => {
      const input = $("#watch");
      const next = [
        ...new Set(
          input.value
            .toLowerCase()
            .split(/[,\s]+/)
            .filter(Boolean),
        ),
      ];
      const valid = (v) => {
        if (["tcp", "udp"].includes(v)) return true;
        if (/^\d+$/.test(v)) return +v <= 65535;
        if (!/^[\da-f:.]+$/.test(v) || !/[.:]/.test(v)) return false;
        try {
          return (
            new URL(
              "http://" + (v.includes(":") ? "[" + v + "]" : v),
            ).hostname.replace(/[\[\]]/g, "") === v
          );
        } catch {
          return false;
        }
      };
      if (!next.every(valid)) {
        input.setCustomValidity(
          "Use canonical IP addresses, numeric ports (0–65535), TCP or UDP.",
        );
        input.reportValidity();
        return;
      }
      input.setCustomValidity("");
      watch = next;
      if (latest) paint();
    };
    $("#watch").oninput = (e) => e.target.setCustomValidity("");
    $("#watch").onkeydown = (e) => {
      if (e.key === "Enter") $("#applywatch").click();
    };
    update();
  }
  return { show, stop };
})();
