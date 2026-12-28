"use strict";
// Compare evidence within one open view. A missing row is never a disconnect.
function networkHistory() {
  let host, site, watermark;
  let lastScope,
    until = 0,
    previous = 0,
    sequence = 0;
  const ids = new Map(),
    recent = new Map();
  const retainSeconds = 5 * 60,
    maxRemembered = 64;
  function mask(ip) {
    if (!ids.has(ip)) ids.set(ip, "Address " + ++sequence);
    return ids.get(ip);
  }
  function resetLocal() {
    lastScope = undefined;
    recent.clear();
    ids.clear();
  }
  function localHistory(view) {
    const scope = view?.scope;
    const time = view?.observed_at;
    if (time < previous) {
      resetLocal();
      return [];
    }
    if (ids.size > 4096 || (lastScope && (!scope || time >= until))) {
      resetLocal();
      host = undefined;
    }
    if (!scope || view.status !== "observed" || view.binding_conflict) {
      if (lastScope) resetLocal();
      return [];
    }
    if (
      lastScope &&
      (lastScope.interface !== scope.interface ||
        lastScope.address !== scope.address ||
        lastScope.binding !== scope.binding)
    ) {
      const sameRoute =
        lastScope.interface === scope.interface &&
        lastScope.address === scope.address;
      remember(time * 1000, "Gateway", [
        sameRoute
          ? "Hardware binding changed at the same address. Review the network change."
          : "Gateway or interface changed. Local history cleared.",
      ]);
      resetLocal();
      host = undefined;
    }
    lastScope = scope;
    previous = time;
    until = view.expires_at;
    const visible = new Set();
    for (const p of view.peers) {
      if (p.interface !== scope.interface) continue;
      const label = mask(p.address);
      recent.delete(label);
      visible.add(label);
      if (p.role !== "router")
        recent.set(label, { seen: time, source: p.source });
    }
    const missing = [];
    for (const [label, { seen, source }] of recent) {
      if (seen + retainSeconds <= time || recent.size > maxRemembered)
        recent.delete(label);
      else if (!visible.has(label)) missing.push({ label, seen, source });
    }
    return missing.reverse();
  }
  let numbers = new Map(),
    nextNumber = 1;
  const changes = [];
  const key = (...parts) => JSON.stringify(parts);
  const index = (rows, identity, content = () => "") =>
    new Map(rows.map((r) => [identity(r), content(r)]));
  function delta(before, after, noun) {
    let added = 0,
      missing = 0,
      changed = 0;
    for (const [id, v] of after) {
      if (!before.has(id)) added++;
      else if (before.get(id) !== v) changed++;
    }
    for (const id of before.keys()) if (!after.has(id)) missing++;
    return added || missing || changed
      ? `${noun} +${added} / −${missing}${changed ? " / " + changed + " changed" : ""}`
      : "";
  }
  function remember(time, source, summary) {
    const events = summary.filter(Boolean);
    if (!events.length) return;
    changes.unshift({ time, source, summary: events.join(" · ") });
    // Aggregate counts only. Never retain a log of remote addresses.
    changes.length = Math.min(changes.length, 20);
  }
  function noteSite(s) {
    if (!s?.devices) {
      numbers.clear();
      site = undefined;
      return s;
    }
    if (watermark && watermark.source !== s.source) {
      numbers.clear();
      site = watermark = undefined;
      changes.length = 0;
    }
    if (
      watermark &&
      (s.observed_at < watermark.time ||
        (s.observed_at === watermark.time && s.sha256 !== watermark.digest))
    ) {
      site = undefined;
      return { status: "out of sequence" };
    }
    watermark = { source: s.source, time: s.observed_at, digest: s.sha256 };
    // Inserting a row must not silently give its old neighbor's masked
    // number to a different device. Retain identities for one report only.
    numbers = index(
      s.devices,
      (d) => d.id,
      (d) => numbers.get(d.id) ?? nextNumber++,
    );
    s = { ...s, numbers };
    // A watcher that remembers has already said what changed. Differences
    // between two maps would contradict it whenever a computer is only quiet.
    if (s.status !== "reported" || s.changes) {
      site = undefined;
      return s;
    }
    if (site?.time === s.observed_at) return s;
    const next = {
      time: s.observed_at,
      expires: s.expires_at,
      devices: index(
        s.devices,
        (d) => d.id,
        (d) => key(d.capabilities, d.floor, d.rack, d.service),
      ),
      links: index(
        s.links,
        (l) => key(l.a, l.port_a, l.b, l.port_b),
        (l) => l.state,
      ),
      paired: s.links.filter((l) => l.state === "reciprocal").length,
    };
    if (site && site.expires > next.time)
      remember(next.time * 1000, "Site", [
        delta(site.devices, next.devices, "Inventory"),
        delta(site.links, next.links, "Links"),
        site.paired !== next.paired
          ? `Reciprocal ${site.paired} → ${next.paired}`
          : "",
      ]);
    site = next;
    return s;
  }
  function observe(record) {
    const recentPeers = localHistory(record.workstation);
    const addressKey = (r) => key(r.interface, r.address);
    const sample = {
      gateways: index(record.gateways || [], addressKey),
      cache: index(record.neighbors, addressKey),
      sockets: index(record.connections, (c) =>
        key(
          c.protocol,
          c.local,
          c.local_port,
          c.peer,
          c.peer_port,
          c.interface,
        ),
      ),
    };
    // A failed source or truncated table can look like mass removal.
    const partial = record.issues.some((x) => !x.startsWith("Site report "));
    if (host && !partial)
      remember(Date.parse(record.observed_at), "Host", [
        delta(host.gateways, sample.gateways, "Gateways"),
        delta(host.cache, sample.cache, "Cache"),
        delta(host.sockets, sample.sockets, "Sockets"),
      ]);
    host = partial ? undefined : sample;
    return { ...record, recentPeers, site: noteSite(record.site) };
  }
  function gap() {
    resetLocal();
    previous = 0;
    host = site = undefined;
  }
  return { observe, changes, gap, mask };
}
// Lay out reciprocal components by hop distance. Port reports remain in
// the inspector, including parallel cables, conflicts and one-sided claims.
function siteLayout({ devices, links }) {
  const edges = links.filter((l) => l.state === "reciprocal");
  const adjacent = new Map();
  function add(a, b) {
    if (!adjacent.has(a)) adjacent.set(a, new Set());
    adjacent.get(a).add(b);
  }
  for (const l of edges) {
    add(l.a, l.b);
    add(l.b, l.a);
  }
  const roots = devices
    .filter((d) => adjacent.has(d.id))
    .sort(
      (a, b) =>
        Number(b.capabilities.includes("router")) -
          Number(a.capabilities.includes("router")) ||
        adjacent.get(b.id).size - adjacent.get(a.id).size ||
        (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    );
  const points = new Map();
  let rows = 0,
    columns = 0;
  for (const root of roots) {
    if (points.has(root.id)) continue;
    const levels = [],
      queue = [root.id];
    points.set(root.id, { col: 0 });
    for (const id of queue) {
      const { col } = points.get(id);
      (levels[col] ??= []).push(id);
      for (const peer of adjacent.get(id)) {
        if (points.has(peer)) continue;
        points.set(peer, { col: col + 1 });
        queue.push(peer);
      }
    }
    const height = Math.max(...levels.map((v) => v.length));
    for (const level of levels)
      level.forEach(
        (id, i) =>
          (points.get(id).row = rows + (height - level.length) / 2 + i),
      );
    columns = Math.max(columns, levels.length);
    rows += height;
  }
  return { points, edges, rows, columns };
}
const siteKinds = {
  baseline_recorded: "Watching started",
  scan_failed: "! Scan failed",
  device_appeared: "New switch or router",
  device_unreachable: "! Switch or router stopped answering",
  device_returned: "Switch or router answers again",
  cable_appeared: "New cable",
  cable_lost: "! Cable lost",
  cable_returned: "Cable restored",
  host_appeared: "New computer",
  host_moved: "Computer moved",
  host_disconnected: "Computer unplugged",
  host_returned: "Computer back",
  many_hosts_appeared: "! Many new addresses on one port",
  many_hosts_moved: "! Many addresses moved to one port",
  many_hosts_disconnected: "! Many computers lost on one port",
  many_hosts_returned: "Many computers back on one port",
  address_taken_over: "! IP address changed owner",
  inventory_full: "! Too many addresses to track",
  finding_started: "! New warning",
  finding_cleared: "Warning cleared",
  unverified_infrastructure_claim: "! Unproven switch or router",
  neighbour_claim_contradicted: "! Device posing as a known one",
  infrastructure_mac_on_unconfirmed_port: "! Switch or router address on another port",
  announced_address_learned_elsewhere: "! Announced address seen on another port",
  several_stations_on_one_port: "! Several devices share a port",
  station_seen_on_several_ports: "! One device seen on several ports",
  address_held_by_several_macs: "! IP address used by several devices",
  address_answers_as_another_device: "! Address answers as another device",
  duplicate_chassis_id: "! Two devices share one identity",
};
// Labels stay out unless shown: subject and detail name devices and addresses.
function siteEntry(entry, showLabels) {
  const plain = (kind) =>
    Object.hasOwn(siteKinds, kind)
      ? siteKinds[kind]
      : "! " + kind.replaceAll("_", " ");
  const text = plain(entry.kind);
  const attention = text.startsWith("! ");
  let title = text.replace("! ", ""),
    detail = entry.detail;
  // These two carry the kind of warning in front of its explanation.
  const about =
    /^finding_(started|cleared)$/.test(entry.kind) &&
    /^([a-z][a-z_]*)(?:: |$)/.exec(detail);
  if (about) {
    title += ": " + plain(about[1]).replace("! ", "");
    detail = detail.slice(about[0].length);
  }
  return {
    title,
    attention,
    device: entry.device,
    text: showLabels
      ? [entry.subject, detail].filter(Boolean).join(" · ")
      : "",
  };
}
if (typeof module !== "undefined")
  module.exports = { networkHistory, siteLayout, siteEntry, siteKinds };

const networkView = (() => {
  let version = 0,
    timer = null,
    stopSampling = null,
    paused = false,
    showAddresses = false,
    watch = [],
    latest = null;
  const period = 3000;
  let selectedSiteDevice,
    siteSource,
    history,
    selectedPeer,
    failed,
    onVisibility,
    expiry,
    localExpiry;
  function stop() {
    stopSampling?.();
    stopSampling = null;
    version++;
    clearTimeout(timer);
    clearTimeout(expiry);
    clearTimeout(localExpiry);
    if (onVisibility)
      document.removeEventListener("visibilitychange", onVisibility);
    history = selectedPeer = onVisibility = undefined;
    showAddresses = failed = false;
    latest = null;
    selectedSiteDevice = siteSource = undefined;
  }
  function matching(...values) {
    return values.some((value) => watch.includes(String(value).toLowerCase()));
  }
  function backbone(site, positions, name, current) {
    const { points, edges, columns, rows } = siteLayout(site);
    if (!edges.length) return "";
    const width = 158,
      height = 54,
      dx = width + 62,
      dy = height + 22;
    const x = (p) => p.col * dx + dx / 2,
      y = (p) => p.row * dy + dy / 2;
    const edgesSvg = edges
      .map((l) => {
        const a = points.get(l.a),
          b = points.get(l.b);
        const bend =
          a.col === b.col ? `Q ${x(a) + dx} ${(y(a) + y(b)) / 2}` : "L";
        return `<path class="${l.a === current.id || l.b === current.id ? "incident" : ""}" d="M ${x(a)} ${y(a)} ${bend} ${x(b)} ${y(b)}"/>`;
      })
      .join("");
    const boxes = [...points]
      .map(([id, p]) => {
        const i = positions.get(id),
          label = name(id),
          role = esc(site.devices[i].role);
        const short = (s) => (s.length > 19 ? s.slice(0, 18) + "…" : s);
        return `<g data-site="${i}" role="button" aria-label="Inspect ${label}" tabindex="0" aria-pressed="${id === current.id}" transform="translate(${x(p)} ${y(p)})">
        <title>${label} · ${role}</title><rect x="${-width / 2}" y="${-height / 2}" width="${width}" height="${height}" rx="8"/>
        <text y="-3">${short(label)}</text><text y="15">${short(role)}</text></g>`;
      })
      .join("");
    return `<div class="site-fabric board"><svg width="${columns * dx + 36}" height="${rows * dy}" aria-label="Reciprocal links only">${edgesSvg}${boxes}</svg></div>`;
  }
  function paintSite(site) {
    const root = $("#site-map");
    $("#reveal").textContent =
      (showAddresses ? "Mask" : "Show") +
      (site?.devices ? " addresses and site labels" : " addresses");
    if (!site?.devices) {
      root.onclick = null;
      root.onkeydown = null;
      selectedSiteDevice = siteSource = undefined;
      root.textContent = site
        ? site.status === "unavailable"
          ? "Managed network · No switch report available. The workstation view cannot list every client on the router."
          : "Managed devices · Report " +
            site.status +
            ". No site topology displayed."
        : "Managed devices · No collector linked. Use --site-report FILE to attach one.";
      return;
    }
    const { devices, links } = site;
    if (siteSource !== site.source) selectedSiteDevice = undefined;
    siteSource = site.source;
    const positions = new Map(devices.map((d, i) => [d.id, i]));
    const name = (id) =>
      showAddresses
        ? esc(id)
        : positions.has(id)
          ? "Device " + site.numbers.get(id)
          : "Unlisted peer";
    const current =
      devices.find((d) => d.id === selectedSiteDevice) ||
      devices.find((d) => d.service?.shortfall) ||
      devices.find((d) => d.capabilities.includes("bridge")) ||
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
    const remaining = site.expires_at * 1000 - Date.now();
    const expired = failed || site.status === "stale" || remaining <= 0;
    clearTimeout(expiry);
    if (!expired)
      expiry = setTimeout(() => {
        if (latest?.site === site) paintSite(site);
      }, remaining);
    function adjacency(l) {
      const outgoing = l.a === current.id;
      const peer = outgoing ? l.b : l.a;
      const localPort = outgoing ? l.port_a : l.port_b;
      const peerPort = outgoing ? l.port_b : l.port_a;
      const index = positions.get(peer);
      const symbol =
        l.state === "reciprocal"
          ? "↔"
          : l.state === "conflict"
            ? "!"
            : outgoing
              ? "→"
              : "←";
      return `<button class="site-hop" ${index === undefined ? "disabled" : 'data-site="' + index + '"'}><span>${showAddresses ? esc(localPort) : "Port"} ${symbol}</span><b>${name(peer)} ${showAddresses ? esc(peerPort) : ""}</b><small class="${l.state === "conflict" ? "warn" : ""}">${esc(l.state)}</small></button>`;
    }
    function entries(rows) {
      return rows
        .map((row) => {
          const e = siteEntry(row, showAddresses);
          const index = positions.get(e.device);
          return `<li class="${e.attention ? "warn" : ""}">${row.at === undefined ? "" : `<time>${new Date(row.at * 1000).toLocaleString()}</time>`}<span><b>${esc(e.title)}</b>${e.text ? " " + esc(e.text) : ""}</span>${index === undefined ? "" : `<button data-site="${index}">${name(e.device)}</button>`}</li>`;
        })
        .join("");
    }
    const watched = site.changes
      ? `<div class="site-watch"><section><h3>Open warnings · ${site.findings_total}</h3><ul class="site-findings">${entries(site.findings) || "<li>None reported</li>"}</ul>${site.findings_total > site.findings.length ? `<small>First ${site.findings.length} shown.</small>` : ""}</section>
      <section><h3>What changed</h3><ul class="site-changes">${entries(site.changes) || "<li>Nothing yet</li>"}</ul></section></div>
      ${site.hosts_omitted ? `<p class="warn">${site.hosts_omitted} more hosts are not on this map.</p>` : ""}`
      : "";
    const scroll = [".site-findings", ".site-changes", ".site-floors", ".site-fabric", ".site-detail"].map(
      (selector) => {
        const el = root.querySelector(selector);
        return [selector, el?.scrollLeft ?? 0, el?.scrollTop ?? 0];
      },
    );
    const focused = root.contains(document.activeElement);
    const diagramFocus = document.activeElement.closest(".site-fabric");
    root.innerHTML = `<div class="spread"><h3>Site map · ${devices.length} devices</h3>
    <span class="${expired ? "warn" : ""}">${paused ? "Paused · " : ""}${expired ? "Stale" : "Reported"} · ${new Date(site.observed_at * 1000).toLocaleString()}</span></div>
    <p>${showAddresses ? esc(site.source) + " · " : ""}${links.filter((l) => l.state === "reciprocal").length} reciprocal links · ${links.filter((l) => l.state === "conflict").length} conflicts · ${site.without_reciprocal.length} devices without reciprocal links</p>
    ${watched}
    ${backbone(site, positions, name, current)}
    <div class="site-grid"><div class="site-floors">${[...floors].map(([f, buttons], i) => `<section><b>${f ? (showAddresses ? "Floor " + esc(f) : "Group " + (i + 1)) : "Floor unknown"}</b><div>${buttons.join("")}</div></section>`).join("")}</div>
    <div class="site-detail"><h3>${name(current.id)}${showAddresses && current.rack ? " · Rack " + esc(current.rack) : ""}</h3>
    <p>Capabilities · ${esc(current.capabilities.join(" / ") || "unknown")}</p>
    ${s ? `<p class="${s.shortfall ? "warn" : ""}">${showAddresses ? esc(s.model) : "Model"} · ${s.ready} ready / ${s.desired} requested</p>` : ""}
    ${neighbors.map(adjacency).join("") || "No port reports"}</div></div>
    <small>Source-reported inventory only. A reciprocal link has matching reports from both ports. Unreported devices and connections remain unknown.${site.changes ? " A quiet computer can leave the map without having been unplugged. The first scan was accepted as normal." : ""}</small>`;
    for (const [selector, left, top] of scroll)
      root.querySelector(selector)?.scrollTo(left, top);
    if (focused)
      (
        (diagramFocus &&
          root.querySelector('.site-fabric [aria-pressed="true"]')) ||
        root.querySelector('.site-floors [aria-pressed="true"]')
      )?.focus({ preventScroll: true });
    root.onkeydown = (e) => {
      if (e.target.matches("g[data-site]") && ["Enter", " "].includes(e.key)) {
        e.preventDefault();
        root.onclick(e);
      }
    };
    root.onclick = (e) => {
      const b = e.target.closest("[data-site]");
      if (!b) return;
      selectedSiteDevice = devices[+b.dataset.site].id;
      root.querySelector(".site-detail").scrollTop = 0;
      paintSite(site);
    };
  }
  function paintLocal(label) {
    const root = $("#local-map"),
      report = latest.workstation || latest.local_site;
    clearTimeout(localExpiry);
    if (!report?.peers && !report?.devices) {
      root.textContent = report
        ? "Workstation report " + report.status + "."
        : "";
      return;
    }
    const publisher = latest.local_site;
    const now = Date.now();
    const remaining = report.expires_at * 1000 - now;
    const publicationLeft = publisher?.expires_at * 1000 - now;
    const published = publisher?.status === "reported" && publicationLeft > 0;
    const expired = failed || report.status === "stale" || remaining <= 0;
    if (!expired)
      localExpiry = setTimeout(() => {
        if ((latest?.workstation || latest?.local_site) === report)
          paintLocal(label);
      }, published ? Math.min(publicationLeft, remaining) : remaining);
    const peers = report.peers || report.devices.slice(1);
    const gatewayCount = peers.filter((p) => p.role === "router").length;
    const identity =
      !expired && published && !report.binding_conflict && latest.router_identity;
    const state = expired
      ? "Stale"
      : paused
        ? "Paused"
        : report.status === "partial"
          ? "Partial"
          : report.peers
            ? "Observed"
            : "Published";
    const sources = {
      lease: "DHCP lease",
      cache: "Neighbor cache",
      prefix: "Socket in interface prefix",
    };
    const recent = expired ? [] : latest.recentPeers;
    const gatewayChange = history.changes.find((e) => e.source === "Gateway");
    function registration(p) {
      if (
        p.role !== "router" ||
        identity?.status !== "observed" ||
        identity.address !== p.address ||
        identity.interface !== p.interface
      )
        return "";
      if (identity.registry === "matched")
        return `<small>IEEE registrant · ${esc(identity.organization)}</small><small>Registry downloaded ${esc(identity.downloaded)} · Model unknown</small>`;
      return `<small>macOS router binding · IEEE match ${identity.registry === "unknown" ? "unknown" : "unavailable"}</small>`;
    }
    root.innerHTML = `<div class="spread"><h3>Local network</h3>
      <span class="${expired || report.status === "partial" ? "warn" : "good"}">${state} · ${new Date(report.observed_at * 1000).toLocaleTimeString()}</span></div>
      ${report.binding_conflict ? '<p class="warn">Gateway bindings disagree. Local history cleared.</p>' : ""}
      ${gatewayChange ? `<p class="warn">${new Date(gatewayChange.time).toLocaleTimeString()} · ${esc(gatewayChange.summary)}</p>` : ""}
      <div class="local-route">
        <div class="adapter"><b>${ico("server")} This workstation</b><small>${esc(latest.platform)}</small></div>
        <div class="local-peers">${
          peers
            .map(
              (
                p,
              ) => `<div class="peer ${p.role === "router" ? "gateway" : ""} ${matching(p.address) ? "watch" : ""}">
          <b>${p.role === "router" ? "Default router" : p.source === "prefix" ? "Socket peer" : "Cached address"}</b><small>${esc(p.interface)} · ${label(p.address)}</small>
          ${p.source ? `<small>${esc(sources[p.source])}${p.sockets ? ` · ${p.sockets} socket${p.sockets === 1 ? "" : "s"}` : ""}</small>` : ""}${registration(p)}</div>`,
            )
            .join("") || "No gateway or peer confirmed by this sample."
        }</div>
      </div>
      <div class="local-summary"><span>Gateway addresses <b>${gatewayCount}</b></span><span>Other peer addresses <b>${peers.length - gatewayCount}</b></span><span>Router client total <b>Unknown</b></span></div>
      ${publisher?.devices && report.peers ? `<small class="publisher-state">Workstation report · ${published ? "Published" : "Stale"} · ${new Date(publisher.observed_at * 1000).toLocaleTimeString()} · ${publisher.devices.length} rows including this computer</small>` : ""}
      ${recent.length ? `<div class="local-recent"><b>Seen earlier · last 5 minutes</b><ul>${recent.map((p) => `<li>${esc(p.label)} · ${esc(sources[p.source])} · ${new Date(p.seen * 1000).toLocaleTimeString()}</li>`).join("")}</ul><small>Absent from this sample. Connection status unknown.</small></div>` : ""}
      ${identity && identity.status !== "observed" ? `<small>Gateway identity · ${esc(identity.status)}</small>` : ""}
      <small>Only addresses observed by this computer. One device may use several addresses. A matching prefix can include a tunnel.</small>`;
  }
  function paint() {
    paintSite(latest.site);
    const {
      interfaces,
      gateways = [],
      neighbors,
      connections,
      observed_at,
      vpn,
      issues,
      platform,
    } = latest;
    const label = (ip) => {
      if (!ip) return "—";
      if (showAddresses) return esc(ip);
      return history.mask(ip);
    };
    paintLocal(label);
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
    for (const g of gateways) peer(g.interface, g.address).gateway = true;
    for (const n of neighbors) peer(n.interface, n.address).cached = true;
    for (const c of connections) peer(c.interface, c.peer).flows.push(c);
    const watched = (c) =>
      matching(c.peer, c.local, c.peer_port, c.local_port, c.protocol);
    const hits = connections.filter(watched).length;
    const unique = new Set(connections.map((c) => c.peer)).size;
    const groupsSorted = [...groups].sort(
      (a, b) => b[1].peers.size - a[1].peers.size,
    );
    const state = failed ? "Stale" : paused ? "Paused" : "Observed";
    $("#nettime").textContent =
      `${state} · ${new Date(observed_at).toLocaleTimeString()} · ${platform}`;
    $("#vpn-state").textContent = vpn?.available
      ? `System VPN · ${vpn.connected} of ${vpn.profiles} profiles connected${vpn.unknown ? " · " + vpn.unknown + " unknown" : ""}`
      : "System VPN · manager unavailable";
    $("#netissue").innerHTML =
      (failed
        ? "<p>Snapshot failed. Previous observations are stale.</p>"
        : "") +
      issues
        .filter((s) => !s.startsWith("Site report "))
        .map((s) => `<p class="warn">${esc(s)}</p>`)
        .join("");
    $("#counts").innerHTML = [
      [groups.size - Number(groups.has(null)), "Interfaces in view"],
      [gateways.length, "Default gateways"],
      [neighbors.length, "Cached neighbors"],
      [unique, "Remote addresses"],
      [connections.length, "Connected sockets"],
      [hits, "Watched sockets"],
    ]
      .map(([n, k]) => `<div><strong>${n}</strong>${k}</div>`)
      .join("");
    $("#netlog").innerHTML =
      history.changes
        .map(
          (e) =>
            `<div><time>${new Date(e.time).toLocaleTimeString()}</time> <b>${e.source}</b> ${esc(e.summary)}</div>`,
        )
        .join("") || "No changes between comparable samples.";
    $("#logtitle").textContent = "Recent changes · " + history.changes.length;
    const options = [];
    let selected;
    function peerButton(name, p) {
      const index = options.push({ name, ip: p.ip }) - 1;
      const active = p.flows.length > 0;
      const picked = selectedPeer?.ip === p.ip && selectedPeer.name === name;
      if (picked) selected = p;
      const details = [
        p.gateway && "Default gateway",
        p.cached && "Neighbor cache",
        active &&
          [...new Set(p.flows.map((c) => c.protocol))].join(" + ") +
            " × " +
            p.flows.length,
      ]
        .filter(Boolean)
        .join(" · ");
      return `<button data-peer="${index}" aria-pressed="${picked}" class="peer ${active ? "active" : ""} ${p.gateway ? "gateway" : ""} ${matching(p.ip) || p.flows.some(watched) ? "watch" : ""}"><b>${label(p.ip)}</b><small>${details}</small></button>`;
    }
    const rows = groupsSorted
      .map(([name, group]) => {
        const peers = [...group.peers.values()];
        return `<div class="branch"><div class="adapter ${group.addresses.some((a) => matching(a)) ? "watch" : ""}"><b>${ico("server")} ${esc(name ?? "Unresolved")}</b><small>${group.addresses.map(label).join(" · ") || "No bound address"}</small></div>
      <div class="peers">${peers.map((p) => peerButton(name, p)).join("") || "<small>No peers observed</small>"}</div></div>`;
      })
      .join("");
    const graph = $("#netgraph");
    const focused = document.activeElement?.dataset.peer;
    graph.innerHTML = `<div class="machine">${ico("network", 23)} This host</div>${rows || "<p>No network records available</p>"}`;
    graph.onclick = (e) => {
      const target = e.target.closest("[data-peer]");
      if (!target) return;
      selectedPeer =
        target.getAttribute("aria-pressed") === "true"
          ? undefined
          : options[+target.dataset.peer];
      paint();
    };
    if (focused !== undefined)
      graph
        .querySelector('[aria-pressed="true"]')
        ?.focus({ preventScroll: true });
    const detail = $("#peer-detail");
    detail.hidden = !selectedPeer;
    if (selectedPeer) {
      const suffix = selected
        ? [
            selected.gateway && "Configured next hop",
            selected.cached && "Cached binding",
            selected.flows.length + " connected sockets",
          ]
            .filter(Boolean)
            .join(" · ")
        : "No longer in this snapshot";
      $("#peer-title").innerHTML =
        `<b>${label(selectedPeer.ip)} · ${esc(selectedPeer.name ?? "Unresolved")}</b> ${suffix}`;
    }
    const visible = selectedPeer ? selected?.flows || [] : connections;
    $("#socket-title").textContent = selectedPeer
      ? "Selected sockets · " + visible.length
      : "Socket table";
    $("#sockets").innerHTML = table(
      [
        "Protocol",
        "Local address",
        "Port",
        "Remote address",
        "Port",
        "Interface",
      ],
      visible
        .map(
          (c) =>
            `<tr class="${watched(c) ? "watch" : ""}"><td>${esc(c.protocol)}</td><td>${label(c.local)}</td><td>${c.local_port}</td><td>${label(c.peer)}</td><td>${c.peer_port}</td><td>${esc(c.interface ?? "Unresolved")}</td></tr>`,
        )
        .join(""),
    );
    $("#cacheinfo").textContent = neighbors.length
      ? "Cached addresses can be stale or refer to the same device."
      : "No usable neighbor bindings returned. Other devices may still be connected.";
    const counts = latest.cache_stats;
    $("#cache-counts").textContent = counts
      ? `Neighbor cache · ${counts.rows} rows · ${counts.local} local · ${counts.unresolved} without a usable hardware binding · ${counts.excluded} excluded · ${counts.duplicate} duplicate`
      : "";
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
      "Local routes, neighbors and sockets · Read-only site inventory",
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
    history = networkHistory();
    observationPanel(active);
    view.insertAdjacentHTML(
      "beforeend",
      `<div class="workbench"><div class="toolrow">
 <span id="nettime">Reading local tables…</span><button id="refreshnet">Refresh</button><button id="pause">Pause</button><button id="reveal">${showAddresses ? "Mask" : "Show"} addresses</button>
 <div class="righttools"><label for="watch">Watchlist</label><input id="watch" type="text" maxlength="512" placeholder="IPs, ports, TCP or UDP" value="${esc(watch.join(", "))}"><button id="applywatch">Apply</button></div></div>
   <details class="vpn"><summary id="vpn-state">Reading system VPN…</summary>
   <p>Manager state cannot confirm which traffic uses a tunnel. Use existing profiles from your own terminal. Profile names stay out of this view.</p>
   <pre>python3 development/infra/local/console vpn list
python3 development/infra/local/console vpn connect PROFILE
python3 development/infra/local/console vpn disconnect PROFILE</pre></details>
   <div id="netissue" role="status"></div><div id="local-map"></div><div id="site-map"></div><div id="counts"></div>
   <div id="cache-counts"></div>
 <details class="net-history"><summary id="logtitle">Recent changes</summary><p>Added (+) and missing (−) rows in consecutive snapshots. Missing rows do not establish a disconnect. Latest 20 changes in this view.</p><div id="netlog"></div></details>
 <div class="netlegend"><span>Select a peer to inspect sockets</span><span>Connected</span><span>Cache</span><span>Watchlist</span><span>Gateway</span></div>
 <div id="peer-detail" hidden><span id="peer-title"></span><button id="clear-peer">All sockets</button></div>
 <div id="netgraph" class="board"></div>
 <div class="netnotes"><p id="cacheinfo"></p><p>Logical view · Refreshes 3 seconds after each read. Gateways include virtual routes. Remote addresses can be internet services. One host cannot see every switch, client or short flow.</p></div></div>
 <div class="resultbox below"><h3 id="socket-title">Socket table</h3><div id="sockets"></div></div>`,
    );
    let pending = false,
      generation = 0;
    async function update() {
      if (version !== active || paused || pending || document.hidden) return;
      clearTimeout(timer);
      const started = generation;
      pending = $("#refreshnet").disabled = true;
      try {
        const r = await request("/api/network");
        if (version !== active || paused || generation !== started) return;
        failed = false;
        latest = history.observe(r);
        paint();
      } catch {
        if (version !== active || paused || generation !== started) return;
        failed = true;
        history.gap();
        $("#netissue").textContent =
          "Snapshot failed. Previous observations are stale.";
        $("#nettime").textContent = "Stale";
        if (latest) paint();
      } finally {
        pending = false;
        if (active === version && !paused) {
          $("#refreshnet").disabled = false;
          if (!document.hidden) timer = setTimeout(update, period);
        }
      }
    }
    $("#refreshnet").onclick = update;
    $("#clear-peer").onclick = () => {
      selectedPeer = undefined;
      paint();
    };
    onVisibility = () => {
      clearTimeout(timer);
      if (document.hidden) {
        generation++;
        history.gap();
        if (latest) {
          latest.recentPeers = [];
          $("#local-map .local-recent")?.remove();
        }
      } else if (!paused) update();
    };
    document.addEventListener("visibilitychange", onVisibility);
    $("#pause").onclick = () => {
      if (paused) {
        stop();
        show();
        return;
      }
      paused = true;
      $("#refreshnet").disabled = true;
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
