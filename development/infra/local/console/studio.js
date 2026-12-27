"use strict";
// Coordinates are presentation only. Only IDs, links and traffic choices reach Netlab.
const studioView = (() => {
  const size = { w: 800, h: 450 };
  const glyphs = {
    h: "M2 4h20v13H2z M8 21h8 M12 17v4",
    s: "M2 6h20v12H2z M5 14h1 M9 14h1 M13 14h1 M17 14h2 M5 10h14",
    link: "M8 12l-2 2a4 4 0 0 0 6 6l4-4a4 4 0 0 0 0-6 M16 12l2-2a4 4 0 0 0-6-6l-4 4a4 4 0 0 0 0 6",
    undo: "M3 10h12a6 6 0 0 1 0 12h-3 M9 4l-6 6 6 6",
    save: "M4 15v6h16v-6 M12 3v12 M7 10l5 5 5-5",
    open: "M4 15v6h16v-6 M12 15V3 M7 8l5-5 5 5",
    clear: "M4 6h16 M6 6l1 15h10l1-15 M9 6V3h6v3 M10 10v7 M14 10v7",
  };
  const labIcon = (key) =>
    `<svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true"><path d="${glyphs[key]}" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
  const modes = {
    ping: "Ping · ICMP",
    udp: "UDP datagram",
    tcp: "TCP · 64 KiB",
    pingall: "Ping every pair",
    demo: "Outage & recovery",
  };
  const presets = {
    "tree,2,2": "Tree",
    routed: "Routed VLANs",
    isolated: "VLAN isolation",
    "single,4": "Star",
    "linear,4": "Linear",
    empty: "Blank",
  };
  const wire = (a, b) => ({ a, b, up: true, delay: 1, rate: 0 });
  function preset(id) {
    const nodes = [],
      links = [];
    const add = (id, x, y, to) => {
      nodes.push({ id, x, y });
      if (to) links.push(wire(id, to));
    };
    if (id === "empty") return { nodes, links };
    if (id === "routed" || id === "isolated") {
      const routing = id === "routed";
      add("s1", 210, 108);
      add("s2", 590, 108, "s1");
      nodes[0].routing = routing;
      nodes[0].svis = { 10: "10.0.10.1/24", 20: "10.0.20.1/24" };
      links[0].trunks = { s1: [10, 20], s2: [10, 20] };
      for (let i = 0; i < 4; i++) {
        const v = i % 2 ? 20 : 10;
        add("h" + (i + 1), 115 + 190 * i, 330, i < 2 ? "s1" : "s2");
        const host = nodes.at(-1);
        host.cidr = `10.0.${v}.${i + 2}/24`;
        host.gateway = `10.0.${v}.1`;
        links.at(-1).vlan = v;
      }
      return { nodes, links };
    }
    const tree = id === "tree,2,2",
      line = id === "linear,4";
    if (!line) add("s1", 400, tree ? 65 : 100);
    if (tree) {
      add("s2", 210, 210, "s1");
      add("s3", 590, 210, "s1");
    }
    for (let i = 0; i < 4; i++) {
      const x = 115 + i * 190;
      if (line) add("s" + (i + 1), x, 118, i ? "s" + i : null);
      add(
        "h" + (i + 1),
        x,
        tree ? 362 : 322,
        "s" + (tree ? 2 + Math.floor(i / 2) : line ? i + 1 : 1),
      );
    }
    return { nodes, links };
  }
  function readDesign(text) {
    const { nodes, links } = JSON.parse(text);
    if (
      !Array.isArray(nodes) ||
      nodes.length > 64 ||
      !Array.isArray(links) ||
      links.length > 63
    )
      throw Error();
    const ids = new Set(),
      edges = new Set();
    return {
      nodes: nodes.map((item) => {
        const { id, x, y, name, cidr } = item;
        if (
          !nodeConsole.validId(id) ||
          ids.has(id) ||
          !Number.isFinite(x) ||
          !Number.isFinite(y) ||
          x < 32 ||
          y < 32 ||
          x > size.w - 32 ||
          y > size.h - 60
        )
          throw Error();
        nodeConsole.validateIdentity({ id, name, cidr }, nodes);
        if (
          cidr !== undefined &&
          (id[0] !== "h" ||
            typeof cidr !== "string" ||
            nodeConsole.parseAddress([cidr]) !== cidr)
        )
          throw Error();
        ids.add(id);
        return { id, x, y, name, cidr, ...nodeConsole.deviceSettings(item) };
      }),
      links: links.map((item) => {
        const { a, b, delay, rate, up, disabled = [] } = item;
        const key = [a, b].sort().join("-");
        if (
          !ids.has(a) ||
          !ids.has(b) ||
          a === b ||
          edges.has(key) ||
          typeof up !== "boolean" ||
          !Number.isInteger(delay) ||
          delay < 1 ||
          delay > 10 ||
          !Number.isInteger(rate) ||
          rate < 0 ||
          rate > 1000
        )
          throw Error();
        if (
          !Array.isArray(disabled) ||
          disabled.length > 2 ||
          disabled.some((id) => id !== a && id !== b)
        )
          throw Error();
        edges.add(key);
        return {
          a,
          b,
          delay,
          rate,
          up,
          disabled,
          ...nodeConsole.linkSettings(item),
        };
      }),
    };
  }
  let graph = preset("tree,2,2"),
    choice = "tree,2,2",
    focus = "",
    joining = false,
    first = "",
    mode = "ping",
    src = "h1",
    dst = "h4",
    port = 8080,
    capture = true,
    tap = "",
    history = [],
    zoom = 1,
    result = null,
    busy = false,
    feedback = "";
  const hosts = () =>
    graph.nodes
      .filter((n) => n.id.startsWith("h"))
      .map((n) => n.id)
      .sort((a, b) => +a.slice(1) - +b.slice(1));
  const node = (id) => graph.nodes.find((n) => n.id === id);
  const key = (e) => e.a + "-" + e.b;
  const selected = () => graph.links.find((e) => key(e) === focus);
  const touches = (e, id) => e.a === id || e.b === id;
  const option = (v, t, k) =>
    `<option value="${esc(v)}" ${k === v ? "selected" : ""}>${esc(t)}</option>`;
  function remember() {
    history.push({ graph: structuredClone(graph), choice });
    if (history.length > 40) history.shift();
  }
  function redraw() {
    nodeConsole.reset();
    tap = "";
    focus = first = "";
    joining = false;
    feedback = "";
    result = null;
    show();
  }
  function change(what, next = "") {
    if (busy) return;
    remember();
    what();
    choice = "custom";
    focus = next;
    joining = false;
    first = feedback = "";
    result = null;
    show();
  }
  function add(kind) {
    const fresh = nodeConsole.nextDevice(kind, graph.nodes);
    if (!fresh)
      return message("This design already has 32 nodes of that type.");
    for (let y of [68, 170, 272, 374, 118, 220, 322])
      for (let x = 65; x <= 745; x += 85) {
        if (graph.nodes.every((n) => Math.hypot(n.x - x, n.y - y) > 58))
          return change(() => graph.nodes.push({ ...fresh, x, y }), fresh.id);
      }
    message("Move a node to make room.");
  }
  function message(text) {
    feedback = text;
    if ($("#hint")) $("#hint").textContent = text;
  }
  function pick(id, keyboard = false) {
    if (!joining) {
      focus = id;
      feedback = "";
      show();
      if (keyboard) focusControl(id);
      return;
    }
    if (!node(id)) return;
    if (!first) {
      first = id;
      focus = id;
      return show();
    }
    if (id === first) {
      first = focus = "";
      return show();
    }
    if (graph.links.some((e) => touches(e, id) && touches(e, first)))
      return message("That link already exists.");
    if ([id, first].every((n) => n.startsWith("h")))
      return message("Attach hosts to a switch.");
    if (
      [id, first].some(
        (n) => n.startsWith("h") && graph.links.some((e) => touches(e, n)),
      )
    )
      return message("Remove the host’s existing link before reconnecting.");
    if (graph.links.length >= 63) return message("Link limit reached.");
    const e = wire(first, id);
    change(() => graph.links.push(e), key(e));
  }
  function counters(e) {
    return result?.metrics?.links.find(
      (r) => touches(r, e.a) && touches(r, e.b),
    );
  }
  // Every device graphic is local SVG. Only the wire states and counts describe traffic.
  const hardware = `<defs>
    <linearGradient id="switch-top" x2="0.9" y2="1"><stop stop-color="#859aff"/><stop offset="1" stop-color="#4557b4"/></linearGradient>
    <linearGradient id="switch-front" x2="0" y2="1"><stop stop-color="#394eac"/><stop offset="1" stop-color="#1c2856"/></linearGradient>
    <linearGradient id="screen" x2=".85" y2="1"><stop stop-color="#1e7485"/><stop offset="1" stop-color="#103248"/></linearGradient>
    <g id="switch-glyph" stroke-linejoin="round">
      <path d="M-34 -3v14q0 4 5 4h58q5 0 5-4V-3" fill="url(#switch-front)" stroke="#98aaff" stroke-width="1.3"/>
      <path d="M-34 -3l8-15q1-2 5-2h42q4 0 5 2l8 15q1 3-3 3h-62q-4 0-3-3Z" fill="url(#switch-top)" stroke="#b0baff" stroke-width="1.4"/>
      <path d="M-13-8H5L1-5M13-13H-5l4-3" stroke="#eff3ff" stroke-width="2.2" stroke-linecap="round" fill="none"/>
      <path d="M-28 7h40" stroke="#101834" stroke-width="6" stroke-dasharray="6 2"/>
      <path d="M19 7h9" stroke="#a7bcff" stroke-width="3" stroke-dasharray="3 3"/>
    </g>
    <g id="host-glyph" stroke-linejoin="round">
      <path d="M-5 11v7l-9 4v2h28v-2l-9-4v-7" fill="#367785" stroke="#9bdeea" stroke-width="1.3"/>
      <rect x="-26" y="-23" width="52" height="36" rx="4" fill="#142637" stroke="#90e6eb" stroke-width="1.7"/>
      <rect x="-22" y="-19" width="44" height="27" fill="url(#screen)" rx="1.5"/>
      <path d="m-10-12 7 6-7 6m11 0h10" stroke="#98faf5" fill="none" stroke-width="2.4" stroke-linecap="round"/>
    </g>
  </defs>`;
  function device(n) {
    const { id, x, y, name } = n;
    const host = id[0] === "h";
    const hasAddress = host && y <= 380;
    const label = name ? esc(name.slice(0, 11)) + " · " + id : id;
    const width = Math.min(155, label.length * 9 + 12);
    const offset = Math.min(size.w - x - width / 2, Math.max(width / 2 - x, 0));
    return `<g transform="translate(${x} ${y})" class="unit ${id[0]} ${id === focus || first === id ? "picked" : ""}" data-pick="${id}" role="button" aria-label="${host ? "Host" : "Switch"} ${id}" tabindex="0">
      <title>${esc(name || id)} · ${host ? nodeConsole.address(n) : "Learning switch"}</title>
      <rect class="halo" x="-42" y="-30" width="84" height="60" rx="12"/>
      <use href="#${host ? "host" : "switch"}-glyph"/>
      <g transform="translate(${offset} ${host ? 45 : 35})"><rect class="nameplate" x="${-width / 2}" y="-14" width="${width}" height="19" rx="4"/><text>${label}</text></g>
      ${hasAddress ? `<text x="${Math.min(size.w - x - 67, Math.max(67 - x, 0))}" y="63" class="addr">${nodeConsole.address(n)}</text>` : ""}
    </g>`;
  }
  function draw() {
    const edges = graph.links
      .map((e) => {
        const up = nodeConsole.enabled(e),
          a = node(e.a),
          b = node(e.b),
          count = counters(e),
          config =
            e.vlan > 1
              ? "VLAN " + e.vlan
              : Object.keys(e.trunks || {}).length
                ? "802.1Q"
                : "",
          value = count
            ? `${count.admitted} tx${count.dropped ? " / " + count.dropped + " drop" : ""}`
            : !up
              ? "Down"
              : config ||
                e.delay + " ms" + (e.rate ? " · " + e.rate + " Mbps" : "");
        const x = (a.x + b.x) / 2,
          y = (a.y + b.y) / 2,
          w = 16 + value.length * 8;
        const bend = Math.abs(a.y - b.y) * 0.42 * Math.sign(b.y - a.y);
        const d = `M${a.x} ${a.y} C${a.x} ${a.y + bend} ${b.x} ${b.y - bend} ${b.x} ${b.y}`;
        return `<g class="wire ${key(e) === focus ? "picked" : ""} ${up ? (count?.admitted ? "sent" : "") : "cut"}" data-pick="${key(e)}" role="button" aria-label="Link ${key(e)}" tabindex="0">
 <path class="hit" d="${d}"/><path class="strand" d="${d}"/>
 <rect x="${x - w / 2}" y="${y - 11}" width="${w}" height="22" rx="5"/><text x="${x}" y="${y + 4}">${value}</text></g>`;
      })
      .join("");
    return hardware + edges + graph.nodes.map(device).join("");
  }
  function inspector() {
    const n = node(focus),
      e = selected();
    if (!n && !e)
      return `<h3>${ico("target")} Inspector</h3><p>Select a device to open its terminal or a link to adjust speed and delay.</p><div class="keys"><span>${labIcon("h")} Host</span><span>${labIcon("s")} Switch</span></div>`;
    const c = e && counters(e);
    const membership = !e
      ? ""
      : [e.a, e.b].some((id) => id[0] === "h")
        ? `<label>Access VLAN<input type="number" id="access" min="1" max="4094" value="${e.vlan || 1}"></label>`
        : [e.a, e.b]
            .map(
              (sw) =>
                `<label>${sw} · Allowed trunk VLANs<input data-trunk="${sw}" placeholder="Untagged VLAN 1" value="${e.trunks?.[sw]?.join(",") || ""}" maxlength="320"></label>`,
            )
            .join("");

    return (
      `<div class="row spread"><h3>${n ? (n.id[0] === "s" ? "Switch " : "Host ") + focus : focus.replace("-", " ↔ ")}</h3><button data-do="delete" aria-label="Remove ${focus}">${labIcon("clear")}</button></div>` +
      (n
        ? `<p>${
            graph.links
              .filter((l) => touches(l, focus))
              .map(
                (l) =>
                  `<button class="pin" data-edge="${key(l)}">${key(l)} · ${nodeConsole.enabled(l) ? "up" : "down"}</button>`,
              )
              .join("") || "No links"
          }</p><button data-do="terminal">${ico("terminal")} Open terminal</button><button data-do="from">${labIcon("link")} Connect from ${focus}</button>`
        : `<div class="pair"><label>Delay (ms)<input type="number" min="1" max="10" id="delay" value="${e.delay}"></label><label>Rate (Mbps)<input type="number" min="0" max="1000" id="rate" value="${e.rate}"></label></div>
 ${membership}<small>0 Mbps removes the rate limit.</small><button data-do="toggle">${e.up ? "Disconnect" : "Restore"} link</button>${e.disabled?.length ? "<p>Administratively down at " + e.disabled.join(", ") + ". Use no shutdown there.</p>" : ""}${c ? `<p>${c.admitted} admitted · ${c.dropped} dropped</p>` : ""}`)
    );
  }
  function trafficForm() {
    if (!graph.links.some((e) => key(e) === tap)) tap = "";
    const hs = hosts(),
      fixed = mode === "demo" || mode === "pingall";
    if (fixed || !hs.includes(src)) src = hs[0];
    if (fixed || !hs.includes(dst) || src === dst)
      dst = hs.filter((h) => h !== src).at(-1);
    const select = (title, id, items, k, disabled = false) =>
      `<label>${title}<select id="${id}" ${disabled ? "disabled" : ""}>${Object.entries(
        items,
      )
        .map(([v, t]) => option(v, t, k))
        .join("")}</select></label>`;
    const options = Object.fromEntries(hs.map((h) => [h, h]));
    const ready = data.lab.enabled && data.lab.installed;
    return `<h3>${ico("agent", 19)} Traffic generator</h3>${select("Experiment", "mode", modes, mode)}${mode === "pingall" ? "" : `<div class="pair route">${select("From", "src", options, src, fixed)}${ico("arrow", 14)}${select("To", "dst", options, dst, fixed)}</div>`}
 ${["tcp", "udp", "demo"].includes(mode) ? `<label>Destination port<input id="service" type="number" min="1" max="65535" value="${port}"></label>` : ""}
 <label class="checkline"><input type="checkbox" id="capture" ${capture ? "checked" : ""}> Capture frames</label>
 ${capture ? select("Capture point", "tap", { "": "Host transmissions", ...Object.fromEntries(graph.links.map((e) => [key(e), "Link " + key(e)])) }, tap) : ""}
 <button class="primary launch" id="run" data-do="run" ${!ready || hs.length < 2 ? "disabled" : ""}>${ico("play")} ${busy ? "Running…" : "Run experiment"}</button>
 ${ready ? "" : `<p>${data.lab.installed ? "Start with --enable-lab to run traffic." : "Build the Netlab release and use a regular account."}</p>`}`;
  }
  function output() {
    const m = result?.metrics,
      done = m?.elapsed_ms != null;
    return `<div role="status" class="resultbox ${result ? "" : "idle"}"><div class="row spread"><h3>${ico("terminal")} Run output</h3><div class="row">
 ${result ? `<b class="${result.ok ? "good" : "warn"}">${result.ok ? "Completed" : done ? "Traffic failed" : "Run failed"}</b>` : ""}
 ${result?.capture ? `<button data-do="pcap">${labIcon("save")} PCAP</button>` : ""}</div></div>
 ${done ? `<div class="rundata"><span>${m.elapsed_ms} virtual ms</span><span>${m.frames} host frames</span><span>Link drops · ${m.links.reduce((sum, l) => sum + l.dropped, 0)}</span></div>` : ""}
 ${result ? `<pre>${esc(result.output)}</pre>${result.capture_error ? `<p>${esc(result.capture_error)}</p>` : ""}` : `<p>${busy ? "Waiting for the native process…" : "Run an experiment to see frame counts and delivery results."}</p>`}</div>`;
  }

  async function run(terminalId) {
    if (busy) return;
    const error = graph.nodes.some(
      (n) => !graph.links.some((e) => touches(e, n.id)),
    )
      ? "Connect every node before running."
      : graph.links.length !== graph.nodes.length - 1
        ? "Use a connected tree with no loops."
        : "";
    if (error) {
      if (terminalId) {
        nodeConsole.log(terminalId, "% " + error);
        show();
        $("#line")?.focus();
      }
      return message(error);
    }
    busy = true;
    result = null;
    feedback = "";
    show();
    try {
      result = await request("/api/experiment", "POST", {
        nodes: graph.nodes.map((n) => n.id),
        links: graph.links.map((e) => ({
          a: e.a,
          b: e.b,
          rate: e.rate,
          delay: e.delay,
          up: nodeConsole.enabled(e),
        })),
        mode,
        source: src,
        destination: dst,
        capture,
        network: nodeConsole.network(graph, capture && tap ? tap : null),
        port,
        addresses: Object.fromEntries(
          hosts().map((id) => [id, nodeConsole.address(node(id))]),
        ),
      });
    } catch {
      result = {
        ok: false,
        output:
          "Experiment unavailable. Check the topology and console connection.",
      };
    } finally {
      busy = false;
      if (terminalId)
        nodeConsole.log(
          terminalId,
          result.output
            .split("\n")
            .filter((x) => x.includes(" -> "))
            .join("\n") || result.output.slice(0, 200),
        );
      if (page() === "lab") {
        show();
        if (terminalId) $("#line")?.focus();
      }
    }
  }
  function actions(action) {
    if (busy) return;
    switch (action) {
      case "h":
      case "s":
        return add(action);
      case "terminal":
        $("#line").focus();
        return;
      case "link":
      case "from":
        joining = action === "from" || !joining;
        first = action === "from" ? focus : "";
        focus = first;
        feedback = "";
        break;
      case "undo":
        if (history.length) {
          ({ graph, choice } = history.pop());
          return redraw();
        }
        break;
      case "delete":
        nodeConsole.reset();
        return change(() => {
          graph.nodes = graph.nodes.filter((n) => n.id !== focus);
          graph.links = graph.links.filter(
            (e) => key(e) !== focus && !touches(e, focus),
          );
        });
      case "toggle":
        return change(() => {
          selected().up = !selected().up;
        }, focus);
      case "run":
        return run();
      case "out":
        zoom = Math.max(0.75, zoom - 0.25);
        break;
      case "in":
        zoom = Math.min(2.5, zoom + 0.25);
        break;
      case "fit":
        zoom = 1;
        break;
      case "save":
        return download(
          "annulon-topology.json",
          new Blob([JSON.stringify(graph, null, 2)], {
            type: "application/json",
          }),
        );
      case "open":
        return $("#loadfile").click();
      case "pcap":
        if (result?.capture)
          download(
            "annulon-lab.pcap",
            new Blob(
              [Uint8Array.from(atob(result.capture), (c) => c.charCodeAt(0))],
              { type: "application/vnd.tcpdump.pcap" },
            ),
          );
        return;
    }
    show();
  }
  function focusControl(id) {
    const target = node(id) ? $("#line") : $("#delay");
    target?.focus();
  }
  function gestures(svg) {
    let drag;
    svg.onpointerdown = (event) => {
      if (busy || event.button !== 0) return;
      const id = event.target.closest("[data-pick]")?.dataset.pick || "";
      drag = { id, x: event.clientX, y: event.clientY };
      svg.setPointerCapture(event.pointerId);
    };
    svg.onpointermove = (event) => {
      if (!drag || busy || joining || !node(drag.id)) return;
      if (
        !drag.before &&
        Math.hypot(event.clientX - drag.x, event.clientY - drag.y) < 4
      )
        return;
      if (!drag.before) drag.before = structuredClone(graph);
      const pt = new DOMPoint(event.clientX, event.clientY).matrixTransform(
        svg.getScreenCTM().inverse(),
      );
      const n = node(drag.id);
      n.x = Math.round(Math.max(32, Math.min(size.w - 32, pt.x)));
      n.y = Math.round(Math.max(32, Math.min(size.h - 60, pt.y)));
      svg.innerHTML = draw();
    };
    svg.onpointercancel = () => {
      if (drag?.before) {
        graph = drag.before;
        svg.innerHTML = draw();
      }
      drag = null;
    };
    svg.onpointerup = () => {
      if (!drag || busy) return;
      const { before, id } = drag;
      drag = null;
      if (before) {
        const changed = graph;
        graph = before;
        remember();
        graph = changed;
        choice = "custom";
        focus = id;
        show();
      } else pick(id);
    };
    svg.onkeydown = (e) => {
      if (!busy && ["Enter", " "].includes(e.key)) {
        e.preventDefault();
        pick(e.target.closest("[data-pick]")?.dataset.pick || "", true);
      }
    };
  }
  function terminal() {
    const n = node(focus);
    if (!n) return "";
    return `<section class="term">
 <div class="spread"><h3>${ico("terminal")} ${esc(n.name || focus)} · ${focus[0] === "h" ? "Host" : "Switch"} console</h3><button data-do="help">Commands</button></div>
 <p>${n.id[0] === "h" ? "eth0 · " + esc(nodeConsole.address(n)) : "Learning switch"} · Configuration applies at the next run. Each run starts fresh.</p>
 <pre id="history">${esc(nodeConsole.session(n.id).log.join("\n") || "Enter help to see supported commands.")}</pre>
 <div class="entry"><label for="line">${esc(nodeConsole.prompt(n))}</label><input autocomplete="off" spellcheck="false" id="line" maxlength="100" placeholder="show interfaces"><button data-do="submit">Send</button></div></section>`;
  }
  function submit(text) {
    const n = node(focus);
    if (!n || !text.trim() || busy) return;
    nodeConsole.log(n.id, nodeConsole.prompt(n) + " " + text);
    let queued = false;
    try {
      const response = nodeConsole.execute(n, text, {
        graph,
        metrics: result?.metrics,
        edit: (fn) => change(fn, n.id),
        traffic: (kind, a, b, p) => {
          mode = kind;
          src = a;
          dst = b;
          if (p) port = p;
          queued = true;
          return "";
        },
      });
      if (response) nodeConsole.log(n.id, response);
    } catch (error) {
      nodeConsole.log(n.id, "% " + error.message);
    }
    if (queued) return run(n.id);
    show();
    $("#line")?.focus();
  }
  function replay(metrics) {
    const panel = $("#replay"),
      events = metrics.events;
    panel.innerHTML = `<div class="spread"><h3>${ico("agent")} Forwarding replay</h3><small>${metrics.truncated ? "First " + events.length + " decisions · truncated" : "Recorded lab decisions"}</small></div>
    <div class="steps"><button data-step="-1" aria-label="Previous decision">‹</button>
    <input aria-label="Forwarding decision" type="range" min="1" max="${events.length}" value="1">
    <button data-step="1" aria-label="Next decision">›</button></div>
    <output aria-live="polite"></output>`;
    const range = panel.querySelector("input");
    // VLAN exclusions during a normal flood are expected. They are not by
    // themselves proof of the cause of a timeout.
    const reasons = {
      "no-route":
        "The source has no route. Check its subnet and default gateway.",
      "no-connected-route":
        "No connected destination network. Check the switch VLAN interfaces.",
      "ingress-denied":
        "The receiving port rejected a frame. Compare the two trunk allow-lists and port modes.",
      "link-down":
        "The link was down. Check both port states and the link setting.",
      "ttl-expired": "The IP hop limit was exhausted.",
      "bad-checksum": "The IPv4 header checksum was invalid.",
    };
    const failure = events.findIndex((event) =>
      Object.hasOwn(reasons, event.reason),
    );
    if (failure >= 0 && !result.ok) range.valueAsNumber = failure + 1;
    const detail = document.createElement("p");
    panel.append(detail);
    const paint = () => {
      const index = range.valueAsNumber - 1;
      const { node, peer, reason, vlan, time } = events[index];
      const label = [
        `${index + 1}/${events.length}`,
        time + " ms",
        node + " · " + peer,
        vlan ? "VLAN " + vlan : "",
        reason.replaceAll("-", " "),
      ].filter(Boolean);
      panel.querySelector("output").textContent = label.join("   /   ");
      detail.textContent = reasons[reason] || "";
      detail.hidden = !detail.textContent;
      for (const button of panel.querySelectorAll("button"))
        button.disabled =
          button.dataset.step === "1"
            ? index === events.length - 1
            : index === 0;
      for (const el of document.querySelectorAll("#design [data-pick]")) {
        const id = el.dataset.pick;
        el.classList.toggle(
          "replayed",
          id === node || id === node + "-" + peer || id === peer + "-" + node,
        );
      }
    };
    range.oninput = paint;
    for (const button of panel.querySelectorAll("button")) {
      button.onclick = (e) => {
        e.stopPropagation();
        range.valueAsNumber += Number(button.dataset.step);
        paint();
      };
    }
    paint();
  }
  function show() {
    const hs = hosts(),
      count = graph.nodes.length - hs.length;
    const tool = (k, title, label = "") =>
      `<button data-do="${k}" title="${title}" aria-label="${title}" ${k === "undo" && !history.length ? "disabled" : ""} class="${k === "link" && joining ? "active" : ""}">${labIcon(k)}${label}</button>`;
    const note = joining
      ? first
        ? `Select a second node to connect to ${first}.`
        : "Choose the first node."
      : graph.nodes.length
        ? "Drag devices to move them. Select a device or link to inspect it."
        : "Add a switch and two hosts, then connect them.";
    view.innerHTML =
      heading(
        "Topology studio",
        "Isolated Ethernet  ·  Native Netlab  ·  Virtual clock",
        `<a class="swap" href="#network">${ico("network")} Live network ${ico("arrow", 13)}</a>`,
      ) +
      `<fieldset class="desk" ${busy ? "disabled" : ""}>
 <div class="workbench">
 <div class="toolrow">
 <select id="layout" aria-label="Load topology"><option value="" selected disabled>${presets[choice] || "Custom"}</option>${Object.entries(
   presets,
 )
   .map(([k, v]) => option(k, v))
   .join("")}</select>
 ${tool("h", "Add host", "Host")}${tool("s", "Add switch", "Switch")}${tool("link", "Connect nodes", "Link")}
 <div class="righttools">${tool("undo", "Undo edit")}${tool("open", "Open topology")}${tool("save", "Save topology")}</div>
 <input type="file" hidden id="loadfile" accept=".json">
 </div>
 <div class="board"><div class="mapscroll"><svg id="design" width="${zoom * 100}%" height="${zoom * 100}%" viewBox="0 0 800 450" aria-label="Editable lab topology">${draw()}</svg></div>
 <div class="boardinfo"><span class="totals"><span>${labIcon("h")} ${hs.length} ${hs.length === 1 ? "host" : "hosts"}</span><span>${labIcon("s")} ${count} ${count === 1 ? "switch" : "switches"}</span><span>${labIcon("link")} ${graph.links.length} ${graph.links.length === 1 ? "link" : "links"}</span></span><div><button data-do="out" aria-label="Zoom out">−</button><button data-do="fit" aria-label="Reset zoom">${Math.round(zoom * 100)}%</button><button data-do="in" aria-label="Zoom in">+</button></div></div></div>
 <div id="hint" role="status" class="${feedback ? "warn" : ""}">${esc(feedback || note)}</div>
 </div>
 <div class="controls"><div>${trafficForm()}</div><div>${inspector()}</div></div>
 ${terminal()}${result?.metrics?.events?.length ? '<section id="replay" class="resultbox"></section>' : ""}${result?.decode ? '<section class="packets"></section>' : ""}${output()}</fieldset>`;
    $(".desk").onclick = (e) => {
      const button = e.target.closest("button");
      if (!button) return;
      e.preventDefault();
      if (button.dataset.do === "submit") return submit($("#line").value);
      if (button.dataset.do === "help") return submit("help");
      if (button.dataset.edge) return pick(button.dataset.edge);
      actions(button.dataset.do);
    };
    $("#layout").onchange = (e) => {
      remember();
      choice = e.target.value;
      graph = preset(choice);
      if (["isolated", "routed"].includes(choice)) {
        src = "h1";
        dst = "h4";
        mode = "ping";
      }
      zoom = 1;
      redraw();
    };
    $("#loadfile").onchange = async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      try {
        if (file.size > 32768) throw Error();
        const imported = readDesign(await file.text());
        if (page() !== "lab" || busy) return;
        nodeConsole.reset();
        change(() => {
          graph = imported;
        });
      } catch {
        message("Invalid topology file. Use a saved Netlab JSON up to 32 KiB.");
      }
    };
    $("#mode").onchange = (e) => {
      mode = e.target.value;
      result = null;
      show();
    };
    if ($("#src")) {
      $("#src").onchange = (e) => {
        if (dst === e.target.value) dst = src;
        src = e.target.value;
        result = null;
        show();
      };
      $("#dst").onchange = (e) => {
        if (src === e.target.value) src = dst;
        dst = e.target.value;
        result = null;
        show();
      };
    }
    if ($("#line")) {
      $("#history").scrollTop = $("#history").scrollHeight;
      $("#line").onkeydown = (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          submit(e.target.value);
        }
      };
    }
    if ($("#service"))
      $("#service").onchange = (e) => {
        const input = e.target;
        if (input.validity.valid && input.value) {
          port = +input.value;
          result = null;
          show();
        } else {
          input.value = port;
          message("Choose a port from 1 to 65535.");
        }
      };
    $("#capture").onchange = (e) => {
      capture = e.target.checked;
      result = null;
      show();
    };
    if ($("#tap"))
      $("#tap").onchange = (e) => {
        tap = e.target.value;
        result = null;
        show();
      };
    if ($("#access"))
      $("#access").onchange = (e) => {
        const input = e.target,
          link = selected();
        try {
          const vlan = nodeConsole.vlanId(input.value);
          change(() => (link.vlan = vlan), focus);
        } catch (err) {
          input.value = link.vlan || 1;
          message(err.message);
        }
      };
    for (const input of document.querySelectorAll("[data-trunk]")) {
      input.onchange = () => {
        const link = selected(),
          sw = input.dataset.trunk;
        try {
          const list = input.value ? nodeConsole.vlanList(input.value) : null;
          change(() => {
            link.trunks ??= {};
            if (list) link.trunks[sw] = list;
            else delete link.trunks[sw];
          }, focus);
        } catch (err) {
          input.value = link.trunks?.[sw]?.join(",") || "";
          message(err.message);
        }
      };
    }
    for (const id of ["rate", "delay"]) {
      const input = $("#" + id);
      if (!input) continue;
      input.onchange = () => {
        const v = input.valueAsNumber;
        if (!Number.isInteger(v) || !input.validity.valid) {
          input.value = selected()[id];
          return message("Delay is 1–10 ms. Rate is 0–1000 Mbps.");
        }
        change(() => (selected()[id] = v), focus);
      };
    }
    if (result?.metrics?.events?.length) replay(result.metrics);
    if (result?.decode) packetPanel($(".packets"), result.decode);
    gestures($("#design"));
  }
  return { show };
})();
