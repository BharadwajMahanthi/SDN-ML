"use strict";
// Coordinates are presentation only. Only IDs, links and traffic choices reach Netlab.
const studioView = ((nodeConsole) => {
  const { types, profile } = nodeConsole.hardware;
  const endName = (e, id) => id + " " + nodeConsole.portName(e.ports[id]);
  const endpoints = (e) => endName(e, e.a) + " ↔ " + endName(e, e.b);
  const descriptionFor = (n) =>
    n.id[0] === "h"
      ? nodeConsole.address(n)
      : n.id[0] === "r"
        ? "IPv4 router"
        : n.routing
          ? "Routing switch"
          : "Learning switch";
  const size = { w: 800, h: 450 };
  const projectLimit = 512 * 1024;
  const glyphs = {
    library: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
    code: "m7 6-6 6 6 6m10-12 6 6-6 6M14 3l-4 18",
    ping: "M2 5h20v14H2zM2 5l10 8L22 5",
    redo: "M21 10H9a6 6 0 0 0 0 12h3 M15 4l6 6-6 6",
    labels: "M3 3h9l9 9-9 9-9-9z M7 7h1v1H7z",
    pause: "M7 5v14M17 5v14",
    h: "M2 4h20v13H2z M8 21h8 M12 17v4",
    laptop: "M4 4h16v13H4z M4 17l-3 3h22l-3-3M10 18h4",
    server: "M2 3h20v7H2zM2 14h20v7H2zM6 6h1M6 17h1M12 6h6M12 17h6",
    gpu: "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3m-6 14v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
    r: "M2 12a10 10 0 1 0 20 0a10 10 0 1 0-20 0 M7 7l10 10m0-4v4h-4M7 11V7h4M7 17l10-10m-4 0h4v4M11 17H7v-4",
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
    http: "HTTP · GET /",
    dns: "DNS · A record",
    web: "Web · DNS then HTTP",
    pingall: "Ping every pair",
    demo: "Outage & recovery",
  };
  const usesDns = (mode) => mode === "dns" || mode === "web";
  function records(graph, mode, source, destination, current) {
    const entries = { "": destination + ".test (DNS server)" };
    for (const { id, name } of graph.nodes) {
      if (
        !id.startsWith("h") ||
        (mode === "web" && id === source) ||
        (id === destination && current !== id + ".test")
      )
        continue;
      const record = id + ".test";
      entries[record] = name ? record + " · " + name : record;
    }
    if (current && !(current in entries)) entries[current] = current;
    return entries;
  }
  const presets = {
    routers: "Two routers",
    backbone: "Three routers",
    "tree,2,2": "Tree",
    routed: "Routed VLANs",
    isolated: "VLAN isolation",
    "single,4": "Star",
    "linear,4": "Linear",
    empty: "Blank",
  };
  const wire = (a, b) => ({ a, b, up: true, delay: 1, rate: 0 });
  function preset(id) {
    const design = example(id);
    nodeConsole.assignPorts(design.links);
    return design;
  }
  function example(id) {
    const nodes = [],
      links = [];
    const add = (id, x, y, to) => {
      nodes.push({ id, x, y });
      if (to) links.push(wire(id, to));
    };
    if (id === "routers" || id === "backbone") {
      const backbone = id === "backbone";
      for (const i of [1, 2]) {
        const left = i === 1,
          x = backbone ? (left ? 150 : 650) : left ? 235 : 565,
          side = left ? 126 : 674;
        const sw = "s" + i,
          host = "h" + i,
          router = backbone && !left ? "r3" : "r" + i;
        const transit = backbone && !left ? "10.0.23." : "10.0.12.";
        const gateway = `10.0.${i}.1`;
        nodes.push(
          {
            id: router,
            x,
            y: 84,
            interfaces: {
              1: gateway + "/24",
              [left ? 7 : 4]: transit + i + "/30",
            },
            routes: {
              [backbone ? "0.0.0.0/0" : `10.0.${3 - i}.0/24`]:
                transit + (3 - i),
            },
          },
          { id: sw, x: side, y: 218 },
          { id: host, x, y: 349, cidr: `10.0.${i}.2/24`, gateway },
        );
        links.push(
          { ...wire(host, sw), vlan: 10 * i, ports: { [host]: 0, [sw]: 1 } },
          {
            ...wire(sw, router),
            vlan: 10 * i,
            ports: { [sw]: 2, [router]: 1 },
          },
        );
      }
      links.push({ ...wire("r1", "r2"), ports: { r1: 7, r2: 4 } });
      if (backbone) {
        nodes.push({
          id: "r2",
          x: 400,
          y: 84,
          interfaces: { 4: "10.0.12.2/30", 8: "10.0.23.1/30" },
          routes: { "10.0.1.0/24": "10.0.12.1", "10.0.2.0/24": "10.0.23.2" },
        });
        links.push({ ...wire("r2", "r3"), ports: { r2: 8, r3: 4 } });
      }
      return { nodes, links };
    }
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
    const graph = {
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
        const startup =
          item.startup === undefined
            ? undefined
            : nodeConsole.savedSettings(id, item.startup);
        const detached = nodeConsole.savedSettings(id, {
          ports: item.detached,
        }).ports;
        return {
          id,
          x,
          y,
          name,
          cidr,
          startup,
          detached,
          ...nodeConsole.hardware.settings(id, item.hardware),
          ...nodeConsole.deviceSettings(item),
        };
      }),
      links: nodeConsole.assignPorts(
        links.map((item) => {
          const { a, b, delay, rate, up, disabled = [], tunnel = false } = item;
          const key = [a, b].sort().join("-");
          if (
            !ids.has(a) ||
            !ids.has(b) ||
            a === b ||
            typeof tunnel !== "boolean" ||
            (tunnel && !nodeConsole.routerLink(item)) ||
            (a[0] === "h" && b[0] === "h") ||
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
            tunnel,
            ports: item.ports,
            ...nodeConsole.linkSettings(item),
          };
        }),
      ),
    };
    for (const n of graph.nodes) {
      nodeConsole.validateChassis(n, graph.links);
      if (graph.links.some((e) => n.detached[e.ports[n.id]]))
        throw Error("Conflicting port configuration.");
    }
    return graph;
  }
  let simulation;
  const attempts = [];
  const attemptLimit = 20;
  let choice = "empty",
    graph = preset(choice),
    pane = "traffic",
    expanded = false,
    pinging = false,
    labels = true,
    decision = 0,
    replayTimer,
    resize,
    compact = false,
    moreCompact = false,
    focus = "",
    joining = false,
    first = "",
    second = "",
    mode = "ping",
    src = "h1",
    dst = "h2",
    port = 8080,
    query = "",
    capture = true,
    tap = "",
    history = { past: [], future: [] },
    zoom = 1,
    result = null,
    busy = false,
    feedback = "";
  const hosts = (design = graph) =>
    design.nodes
      .filter((n) => n.id.startsWith("h"))
      .map((n) => n.id)
      .sort((a, b) => +a.slice(1) - +b.slice(1));
  const node = (id) => graph.nodes.find((n) => n.id === id);
  function endpointsFor(design, kind, from) {
    const hs = hosts(design),
      interfaces = kind === "ping" ? nodeConsole.routerPorts(design) : [],
      sources = [...new Set([...hs, ...interfaces.map((p) => p.id)])],
      source = sources.includes(from) ? from : sources[0],
      destinations = hs.filter((id) => id !== source).map((id) => [id, id]);
    for (const p of interfaces)
      if (p.id !== source)
        destinations.push([
          p.ip,
          p.id + " " + nodeConsole.portName(p.port) + " · " + p.ip,
        ]);
    return { source, sources, destinations };
  }
  const canPing = (id) => {
    const { sources } = endpointsFor(graph, "ping");
    return (
      data.lab.enabled &&
      data.lab.installed &&
      sources.length >= 2 &&
      (!id || sources.includes(id))
    );
  };
  const key = (e) => e.a + "-" + e.b;
  const selected = () => graph.links.find((e) => key(e) === focus);
  const touches = (e, id) => e.a === id || e.b === id;
  const option = (v, t, k) =>
    `<option value="${esc(v)}" ${k === v ? "selected" : ""}>${esc(t)}</option>`;
  function historyStep(stack, current, action) {
    const source = action === "redo" ? stack.future : stack.past;
    if (action && !source.length) return;
    const target = action === "undo" ? stack.future : stack.past;
    target.push(structuredClone(current));
    if (target.length > 40) target.shift();
    if (action) return source.pop();
    stack.future.length = 0;
  }
  const remember = () => historyStep(history, { graph, choice });
  function cancelTool() {
    joining = pinging = false;
    first = second = feedback = "";
  }
  function resetRun() {
    result = null;
    decision = 0;
    if (pane !== "inspect") pane = "traffic";
  }
  function redraw() {
    attempts.length = 0;
    nodeConsole.reset();
    focus = "";
    pane = "traffic";
    cancelTool();
    resetRun();
    show();
  }
  function change(what, next = "") {
    if (busy) return;
    remember();
    what();
    choice = "custom";
    focus = next;
    cancelTool();
    pane = next ? "inspect" : "traffic";
    resetRun();
    show();
  }
  // Logical units include the hit area. Optional labels get separate space.
  // The 76 × 56 selection outline needs a three-unit gap on either axis.
  const bounds = { x: 44, y: 32, stepX: 79, stepY: 59 };
  function placement(nodes, x, y, except) {
    x = Math.round(Math.max(bounds.x, Math.min(size.w - bounds.x, x)));
    y = Math.round(Math.max(bounds.y, Math.min(size.h - 60, y)));
    if (
      nodes.some(
        (n) =>
          n.id !== except &&
          Math.abs(n.x - x) < bounds.stepX &&
          Math.abs(n.y - y) < bounds.stepY,
      )
    )
      return null;
    return { x, y };
  }
  function vacancy(nodes) {
    for (let y = bounds.y; y <= size.h - 60; y += bounds.stepY)
      for (let x = bounds.x; x <= size.w - bounds.x; x += bounds.stepX) {
        const spot = placement(nodes, x, y);
        if (spot) return spot;
      }
  }
  // If freely positioned nodes fragment the canvas, pack the full 64-node limit.
  function reflow(nodes) {
    const cols = 1 + Math.floor((size.w - 2 * bounds.x) / bounds.stepX);
    nodes.forEach((n, i) => {
      n.x = bounds.x + (i % cols) * bounds.stepX;
      n.y = bounds.y + Math.floor(i / cols) * bounds.stepY;
    });
  }
  function relocate(nodes) {
    const placed = [];
    for (const n of nodes) {
      const spot = placement(placed, n.x, n.y) || vacancy(placed);
      if (!spot) {
        return reflow(nodes);
      }
      Object.assign(n, spot);
      placed.push(n);
    }
  }
  function reserve(used, x, y, w, h) {
    if (
      x - w / 2 < 0 ||
      y - h / 2 < 0 ||
      x + w / 2 > size.w ||
      y + h / 2 > size.h ||
      used.some(
        (b) =>
          Math.abs(b.x - x) * 2 < b.w + w + 4 &&
          Math.abs(b.y - y) * 2 < b.h + h + 4,
      )
    )
      return false;
    used.push({ x, y, w, h });
    return true;
  }
  function suggestPosition(kind) {
    const columns = kind !== "h" ? [400, 210, 590] : [210, 590, 400];
    const rows = kind !== "h" ? [108, 220, 318] : [318, 220, 108];
    for (const y of rows) {
      for (const x of [...columns, 115, 685, 305, 495]) {
        const spot = placement(graph.nodes, x, y);
        if (spot) return spot;
      }
    }
    return vacancy(graph.nodes);
  }
  function add(model, point, chassis) {
    const kind = nodeConsole.hardware.hostProfiles.includes(model)
      ? "h"
      : model;
    if (graph.nodes.length >= 64)
      return message("This design already has 64 devices.");
    const fresh = nodeConsole.nextDevice(kind, graph.nodes);
    if (!fresh)
      return message("This design already has 32 nodes of that type.");
    if (chassis)
      Object.assign(fresh, nodeConsole.resizeChassis(fresh, [], chassis));
    if (model !== kind)
      Object.assign(
        fresh,
        nodeConsole.hardware.settings(fresh.id, {
          profile: model,
        }),
      );
    const spot = point
      ? placement(graph.nodes, point.x, point.y)
      : suggestPosition(kind);
    if (point && !spot)
      return message("Move farther from the existing device.");
    change(() => {
      graph.nodes.push({ ...fresh, ...spot });
      if (!spot) reflow(graph.nodes);
    }, fresh.id);
  }
  function message(text) {
    feedback = text;
    const hint = $("#hint");
    if (hint) {
      const cancel = hint.querySelector("button");
      hint.textContent = text;
      if (cancel) hint.append(cancel);
      hint.classList.add("warn");
    }
  }
  function pick(id, keyboard = false) {
    if (pinging) {
      if (!id || !canPing(id))
        return message("Choose a host or a router with an addressed port.");
      if (!first) {
        mode = "ping";
        src = first = focus = id;
        resetRun();
        feedback = "";
        return show();
      }
      if (id === first) return message("Choose a different device.");
      src = first;
      const ports = nodeConsole.routerPorts(graph).filter((p) => p.id === id);
      dst = ports[0]?.ip ?? id;
      mode = "ping";
      focus = "";
      cancelTool();
      if (ports.length > 1) {
        resetRun();
        show();
        $("#dst")?.focus();
        return message(
          "Choose the destination interface on " +
            id +
            " in To, then run the experiment.",
        );
      }
      return run();
    }
    if (!joining) {
      if (id !== focus) expanded = false;
      pane = id ? "inspect" : "traffic";
      focus = id;
      feedback = "";
      show();
      if (keyboard) focusControl(id);
      return;
    }
    if (!node(id)) return;
    feedback = "";
    if (!first) {
      first = id;
      focus = id;
      return show();
    }
    if (id === first) {
      first = second = focus = "";
      pane = "traffic";
      return show();
    }
    if (graph.links.some((e) => touches(e, id) && touches(e, first)))
      return message("That link already exists.");
    if ([id, first].every((n) => n.startsWith("h")))
      return message("Attach hosts to a switch or router.");
    if (
      [id, first].some(
        (n) => n.startsWith("h") && graph.links.some((e) => touches(e, n)),
      )
    )
      return message("Remove the host’s existing link before reconnecting.");
    if (graph.links.length >= 63) return message("Link limit reached.");
    for (const end of [first, id]) {
      if (
        !nodeConsole
          .portChoices(graph.links, end, node(end))
          .some((p) => !p.peer)
      )
        return message("No free ports on " + end + ".");
    }
    second = focus = id;
    pane = "inspect";
    feedback = "";
    show();
    $("#port-a")?.focus();
  }
  function portPicker() {
    function select(id, key) {
      return `<label>${types[profile(node(id))]} · ${id}<select id="port-${key}">${nodeConsole
        .portChoices(graph.links, id, node(id))
        .map(({ number, label, peer }) => {
          const ip = node(id).interfaces?.[number];
          return `<option value="${number}" ${peer ? "disabled" : nodeConsole.session(id).port === number ? "selected" : ""}>${label}${peer ? " · in use by " + peer : ip ? " · " + ip : ""}</option>`;
        })
        .join("")}</select></label>`;
    }
    return `<h3>Connect ${first} ↔ ${second}</h3>${select(first, "a")}${select(second, "b")}<button data-do="connect" class="primary">${labIcon("link")} Connect ports</button><button data-do="clear-tool">Cancel connection</button>`;
  }
  function connect() {
    if (!joining || !first || !second) return;
    const e = wire(first, second);
    e.ports = {
      [first]: Number($("#port-a").value),
      [second]: Number($("#port-b").value),
    };
    try {
      nodeConsole.attach(graph, e, (fn) => change(fn, key(e)));
    } catch (error) {
      return message(error.message);
    }
  }
  function counters(e) {
    return (simulation?.metrics ?? result?.metrics)?.links.find(
      (r) => touches(r, e.a) && touches(r, e.b),
    );
  }
  // Every device graphic is local SVG. Only the wire states and counts describe traffic.
  const hardware = `<defs>
    <linearGradient id="switch-top" x2="0.9" y2="1"><stop stop-color="#859aff"/><stop offset="1" stop-color="#4557b4"/></linearGradient>
    <linearGradient id="switch-front" x2="0" y2="1"><stop stop-color="#394eac"/><stop offset="1" stop-color="#1c2856"/></linearGradient>
    <linearGradient id="screen" x2=".85" y2="1"><stop stop-color="#1e7485"/><stop offset="1" stop-color="#103248"/></linearGradient>
    <linearGradient id="router-face" x2="0.8" y2="1"><stop stop-color="#3695f2"/><stop offset="1" stop-color="#154090"/></linearGradient>
    <g id="router-glyph" stroke-linejoin="round">
      <path d="M-31-7v15a31 14 0 0 0 62 0V-7" fill="#163367" stroke="#74baff" stroke-width="1.5"/>
      <ellipse rx="31" ry="15" cy="-7" fill="url(#router-face)" stroke="#91caff" stroke-width="1.6"/>
      <path d="M-16-14l32 14m0-5v5H7M-16-9v-5h9M-16 0l32-14m-8 0h8v5M-8 0h-8v-5" fill="none" stroke="#ecf7ff" stroke-width="2" stroke-linecap="round"/>
      <path d="M-12 13h24" stroke="#8ac1ff" stroke-width="3" stroke-dasharray="4 2"/>
    </g>
    <g id="switch-glyph" stroke-linejoin="round">
      <path d="M-34 -3v14q0 4 5 4h58q5 0 5-4V-3" fill="url(#switch-front)" stroke="#98aaff" stroke-width="1.3"/>
      <path d="M-34 -3l8-15q1-2 5-2h42q4 0 5 2l8 15q1 3-3 3h-62q-4 0-3-3Z" fill="url(#switch-top)" stroke="#b0baff" stroke-width="1.4"/>
      <path d="M-13-8H5L1-5M13-13H-5l4-3" stroke="#eff3ff" stroke-width="2.2" stroke-linecap="round" fill="none"/>
      <path d="M-28 7h40" stroke="#101834" stroke-width="6" stroke-dasharray="6 2"/>
      <path d="M19 7h9" stroke="#a7bcff" stroke-width="3" stroke-dasharray="3 3"/>
    </g>
    <g id="laptop-glyph" stroke="#a1ecfb" stroke-width="1.5" stroke-linejoin="round">
      <rect x="-24" y="-22" width="48" height="33" rx="3" fill="#172d47"/>
      <rect x="-20" y="-18" width="40" height="25" rx="1" fill="url(#screen)"/>
      <path d="M-24 11h48l8 9h-64z" fill="#447993"/><path d="M-7 17H7M-9-12l6 6-6 6M0 0h10" fill="none" stroke-width="2.2"/>
    </g>
    <g id="server-glyph" stroke="#a0d5ff" stroke-width="1.5">
      <rect x="-28" y="-20" width="56" height="40" fill="#213f63" rx="4"/>
      <path d="M-28 0h56M-17-10h24M-17 10h24" stroke-width="3"/>
      <path d="M16-10h5M16 10h5" stroke-width="5" stroke="#6dffd0"/>
    </g>
    <g id="gpu-glyph" stroke="#bb9dfd" stroke-width="1.5">
      <rect x="-30" y="-20" width="60" height="40" fill="#36245d" rx="5"/>
      <path d="M-22-12h44M-22 12h44" stroke-width="3" stroke-dasharray="3 2"/>
      <circle cx="-12" r="8" fill="#231736"/><circle cx="12" r="8" fill="#231736"/>
      <path d="M-17 0h10m14 0h10" stroke="#d0b7ff" stroke-width="4"/>
    </g>
    <g id="host-glyph" stroke-linejoin="round">
      <path d="M-5 11v7l-9 4v2h28v-2l-9-4v-7" fill="#367785" stroke="#9bdeea" stroke-width="1.3"/>
      <rect x="-26" y="-23" width="52" height="36" rx="4" fill="#142637" stroke="#90e6eb" stroke-width="1.7"/>
      <rect x="-22" y="-19" width="44" height="27" fill="url(#screen)" rx="1.5"/>
      <path d="m-10-12 7 6-7 6m11 0h10" stroke="#98faf5" fill="none" stroke-width="2.4" stroke-linecap="round"/>
    </g>
  </defs>`;
  function device(n, used) {
    const { id, x, y, name } = n,
      host = id[0] === "h";
    const description = descriptionFor(n);
    const title =
      esc(name || id) + " · " + types[profile(n)] + " · " + description;
    const glyph =
      profile(n).length === 1 ? types[profile(n)].toLowerCase() : profile(n);
    const font = moreCompact ? 25 : compact ? 20 : 16;
    const label = name && labels && name.length <= 11 ? name : id;
    const caption = (text, dy, px, cls = "") => {
      const w = Math.ceil(text.length * px * 0.64) + 10;
      const tx = Math.min(size.w - w / 2, Math.max(w / 2, x));
      if (!reserve(used, tx, y + dy, w, px + 4)) return "";
      return `<text x="${tx - x}" y="${dy}" font-size="${px}" class="${cls}">${esc(text)}</text>`;
    };
    const offset = 34 + font / 2;
    const nameplate =
      caption(label, host ? offset : -offset, font) ||
      (label !== id && caption(id, host ? offset : -offset, font)) ||
      caption(id, host ? -offset : offset, font);
    const addr =
      host && labels && !moreCompact
        ? caption(description, offset + font + 6, compact ? 16 : 13, "addr")
        : "";
    return `<g transform="translate(${x} ${y})" class="unit ${id[0]} ${id === focus || first === id ? "picked" : ""}" data-pick="${id}" role="button" aria-label="${types[profile(n)]} ${id}" tabindex="0">
      <title>${title}</title>
      <rect class="halo" x="-38" y="-28" width="76" height="56" rx="10"/>
      ${nameplate ? `<use href="#${glyph}-glyph"/>${nameplate}${addr}` : `<rect class="tagged-device" x="-31" y="-19" width="62" height="38" rx="6"/><text font-size="${font - 1}">${id}</text>`}
    </g>`;
  }
  function wireLabel(e, up, count) {
    if (!up) return "Down";
    if (e.tunnel) return count ? "WG · " + count.admitted + " tx" : "WireGuard";
    if (count)
      return `${count.admitted} tx${count.dropped ? " / " + count.dropped + " drop" : ""}`;
    if (e.vlan > 1) return "VLAN " + e.vlan;
    if (Object.keys(e.trunks || {}).length) return "802.1Q";
    return e.delay + " ms" + (e.rate ? " · " + e.rate + " Mbps" : "");
  }
  // Try the midpoint first, then stagger badges along a shared fan of links.
  function badgePosition(used, a, b, w, h) {
    for (const t of [0.5, 0.3, 0.7, 0.4, 0.6]) {
      const x = a.x + (b.x - a.x) * t,
        y = a.y + (b.y - a.y) * t;
      if (reserve(used, x, y, w, h)) return { x, y };
    }
    return null;
  }
  function portPosition(used, n, peer, text, font) {
    const dx = peer.x - n.x,
      dy = peer.y - n.y;
    const len = Math.hypot(dx, dy);
    if (len < 125) return null;
    const ux = dx / len,
      uy = dy / len;
    const w = text.length * font * 0.63 + 8;
    // Leave a channel for the cable, its status dot and the device name
    // on short vertical runs. Prefer the side nearer the canvas centre.
    const side = n.x < size.w / 2 ? 1 : -1;
    if (Math.abs(ux) < 0.35) {
      for (const direction of [side, -side]) {
        const x = n.x + ux * 40 + direction * (w / 2 + 35);
        const y = n.y + uy * 40;
        if (reserve(used, x, y, w, font + 5)) return { x, y };
      }
    }
    const dist = Math.min(72, len * 0.31);
    const spots = [-21, 21, -36, 36].map((offset) => [
      dist * ux - uy * offset,
      dist * uy + ux * offset,
    ]);
    if (Math.abs(uy) > 0.35)
      spots.push([0, Math.sign(uy) * 44], [ux * 16, Math.sign(uy) * 44]);
    if (Math.abs(ux) > 0.35)
      spots.push(
        [Math.sign(ux) * (44 + w / 2), (Math.sign(uy) * (font + 13)) / 2],
        [Math.sign(ux) * (44 + w / 2), 0],
      );
    for (const [sx, sy] of spots) {
      const x = n.x + sx,
        y = n.y + sy;
      if (reserve(used, x, y, w, font + 5)) return { x, y };
    }
    return null;
  }
  function cable(e, used, annotations) {
    const up = simulation ? counters(e)?.up : nodeConsole.enabled(e),
      a = node(e.a),
      b = node(e.b),
      count = counters(e);
    const value = wireLabel(e, up, count);
    const dx = b.x - a.x,
      dy = b.y - a.y;
    const d = `M${a.x} ${a.y} L${b.x} ${b.y}`;
    const font = moreCompact ? 22 : compact ? 15 : 13;
    const w = Math.ceil(value.length * font * 0.63) + 16,
      h = font + 11;
    let badge = "";
    if (labels || !up) {
      const spot = badgePosition(used, a, b, w, h);
      if (spot) {
        const { x, y } = spot;
        badge = `<rect x="${x - w / 2}" y="${y - h / 2}" width="${w}" height="${h}" rx="5"/><text x="${x}" y="${y}" font-size="${font}">${value}</text>`;
      }
    }
    const portBadge = (n, peer) => {
      if (!labels || moreCompact) return "";
      const text = nodeConsole.portName(e.ports[n.id]);
      const spot = portPosition(used, n, peer, text, font);
      return spot
        ? `<text class="port-label" x="${spot.x}" y="${spot.y}" font-size="${font}">${text}</text>`
        : "";
    };
    const led = (n, sign) => {
      const t = Math.min(
        (n.id[0] === "h" ? 33 : 41) / Math.abs(dx),
        30 / Math.abs(dy),
      );
      if (t >= 0.45) return "";
      return `<circle cx="${n.x + sign * dx * t}" cy="${n.y + sign * dy * t}" r="4.5"/>`;
    };
    const classes = `wire ${key(e) === focus ? "picked" : ""} ${up ? (count?.admitted ? "sent" : "") : "cut"}`;
    annotations.push(
      `<g class="${classes}" data-pick="${key(e)}" aria-hidden="true">${badge}${portBadge(a, b)}${portBadge(b, a)}</g>`,
    );
    return `<g class="${classes}" data-pick="${key(e)}" role="button" aria-label="Link ${endpoints(e)}" tabindex="0">
    <title>${endpoints(e)} · ${value}</title>
    <path class="hit" d="${d}"/><path class="strand" d="${d}"/>${led(a, 1)}${led(b, -1)}</g>`;
  }
  function draw() {
    const used = graph.nodes.map(({ x, y }) => ({ x, y, w: 76, h: 56 }));
    const units = graph.nodes.map((n) => device(n, used)).join("");
    // Draw labels after every cable so the next strand cannot cross a port name.
    const annotations = [];
    return (
      hardware +
      graph.links.map((e) => cable(e, used, annotations)).join("") +
      annotations.join("") +
      units
    );
  }
  function inspector() {
    if (joining && second) return portPicker();
    const n = node(focus),
      e = selected();
    if (!n && !e) return inventory();
    const c = e && counters(e);
    const membership =
      !e || (e.a[0] !== "s" && e.b[0] !== "s")
        ? ""
        : [e.a, e.b].some((id) => id[0] !== "s")
          ? `<label>Access VLAN<input type="number" id="access" min="1" max="4094" value="${e.vlan || 1}"></label>`
          : [e.a, e.b]
              .map(
                (sw) =>
                  `<label>${sw} · Allowed trunk VLANs<input data-trunk="${sw}" placeholder="Untagged VLAN 1" value="${e.trunks?.[sw]?.join(",") || ""}" maxlength="320"></label>`,
              )
              .join("");

    return (
      `<div class="row spread"><h3>${n ? types[profile(n)] + " " + focus + (n.name ? " · " + esc(n.name) : "") : endpoints(e)}</h3><button data-do="delete" aria-label="Remove ${focus}">${labIcon("clear")}</button></div>` +
      (n
        ? `${devicePanel.render(n, graph, terminal, expanded, result?.desktop?.id === n.id ? result.desktop.summary : "")}<div class="nodeactions"><button data-do="store" title="Copy running-config to startup-config">Save config</button><button data-do="from">${labIcon("link")} Connect</button>${n.id[0] !== "s" ? `<button data-do="ping-from" ${!canPing(focus) ? "disabled" : ""}>${labIcon("ping")} Ping from ${focus}</button>` : ""}</div>
           <div class="pins">${
             graph.links
               .filter((l) => touches(l, focus))
               .map(
                 (l) =>
                   `<button class="pin" data-edge="${key(l)}">${endpoints(l)} · ${nodeConsole.enabled(l) ? "up" : "down"}</button>`,
               )
               .join("") || "No links"
           }</div>`
        : `<div class="pair"><label>Delay (ms)<input type="number" min="1" max="10" id="delay" value="${e.delay}"></label><label>Rate (Mbps)<input type="number" min="0" max="1000" id="rate" value="${e.rate}"></label></div>
 ${e.a.startsWith("r") && e.b.startsWith("r") ? `<label class="checkline"><input type="checkbox" id="tunnel" ${e.tunnel ? "checked" : ""}>WireGuard tunnel</label><small>Encrypt IPv4 between these lab routers. ARP remains visible. Host routes stay unchanged.</small>` : ""}
 ${membership}<small>0 Mbps removes the rate limit.</small><button data-do="tap">${ico("packets")} Capture on this link</button><button data-do="toggle">${e.up ? "Disconnect" : "Restore"} link</button>${e.disabled?.length ? "<p>Administratively down at " + e.disabled.join(", ") + ". Use no shutdown there.</p>" : ""}${c ? `<p>${c.admitted} admitted · ${c.dropped} dropped</p>` : ""}`)
    );
  }
  function inventory() {
    if (!graph.nodes.length) return "<p>Add hosts or routers to start.</p>";
    const floors = new Map();
    for (const n of graph.nodes) {
      const floor = n.hardware?.floor || "";
      if (!floors.has(floor)) floors.set(floor, []);
      floors.get(floor).push(n);
    }
    return `<div class="inventory"><h3>Devices <small>${graph.nodes.length}</small></h3>
      ${[...floors].map(([floor, nodes]) => (floor || floors.size > 1 ? `<h3>${floor ? "Floor " + esc(floor) : "Unassigned"} <small>${nodes.length}</small></h3>` : "") + nodes.map((n) => `<button data-edge="${n.id}" title="${esc(nodeConsole.hardware.describe(n))}">${labIcon(profile(n))}<b>${esc(n.name || n.id)}</b><span>${descriptionFor(n)}</span>${ico("arrow", 13)}</button>`).join("")).join("")}
      <h3>Links <small>${graph.links.length}</small></h3>
      ${graph.links.map((e) => `<button data-edge="${key(e)}">${labIcon("link")}<b>${key(e)}</b><span title="${endpoints(e)}">${wireLabel(e, nodeConsole.enabled(e), counters(e))}</span>${ico("arrow", 13)}</button>`).join("")}</div>`;
  }
  function availableTap(links, current) {
    return links.some((e) => key(e) === current) ? current : "";
  }
  function trafficForm() {
    tap = availableTap(graph.links, tap);
    const fixed = mode === "demo" || mode === "pingall";
    const { source, sources, destinations } = endpointsFor(
      graph,
      mode,
      fixed ? undefined : src,
    );
    src = source;
    if (fixed || !destinations.some(([id]) => id === dst))
      dst =
        destinations.filter(([id]) => id.startsWith("h")).at(-1)?.[0] ??
        destinations[0]?.[0];
    const hostCapture = hosts().length > 0;
    if (!hostCapture && !tap && graph.links.length) tap = key(graph.links[0]);
    const select = (title, id, items, k, disabled = false) =>
      `<label>${title}<select id="${id}" ${disabled ? "disabled" : ""}>${Object.entries(
        items,
      )
        .map(([v, t]) => {
          const alias = (id === "src" || id === "dst") && node(v)?.name;
          return option(v, alias ? `${alias} · ${t}` : t, k);
        })
        .join("")}</select></label>`;
    const options = Object.fromEntries(sources.map((h) => [h, h]));
    const ready = data.lab.enabled && data.lab.installed;
    if (mode === "web" && query === src + ".test") query = "";
    return `<div class="test-fields">${select("Experiment", "mode", modes, mode)}${mode === "pingall" ? "" : `<div class="pair route${mode === "ping" && sources.some((id) => id.startsWith("r")) ? " routed" : ""}">${select("From", "src", options, src, fixed)}${ico("arrow", 14)}${select(usesDns(mode) ? "DNS server" : "To", "dst", Object.fromEntries(destinations), dst, fixed)}</div>`}
 ${usesDns(mode) ? select("Query name", "query", records(graph, mode, src, dst, query), query) : ""}
 ${["tcp", "udp", "http", "web", "demo"].includes(mode) ? `<label class="port">${mode === "web" ? "HTTP" : "Destination"} port<input id="service" type="number" min="1" max="65535" value="${port}"></label>` : ""}
 </div><div class="capture-options"><label class="checkline"><input type="checkbox" id="capture" ${capture ? "checked" : ""}> Capture frames</label>
 ${capture ? select("Capture point", "tap", { ...(hostCapture && { "": "Host transmissions" }), ...Object.fromEntries(graph.links.map((e) => [key(e), "Link " + key(e)])) }, tap) : ""}
 </div><div class="launch-pair"><button class="primary launch" id="run" data-do="run" ${!ready || sources.length < 2 ? "disabled" : ""}>${ico("play")} ${busy ? "Running…" : "Run once"}</button>
 <button data-do="simulate" ${!ready || sources.length < 2 || mode === "demo" ? "disabled" : ""}>Step through</button></div>
 ${ready ? "" : `<p>${data.lab.installed ? "Start with --enable-lab to run traffic." : "Build the Netlab release and use a regular account."}</p>`}`;
  }
  function output() {
    const m = result.metrics;
    return `<section class="runlog"><h3>Run output</h3>
      ${m?.elapsed_ms != null ? `<p>${m.links.reduce((sum, l) => sum + l.dropped, 0)} link drops</p>` : ""}
      <pre>${esc(result.output)}</pre>${result.capture_error ? `<p>${esc(result.capture_error)}</p>` : ""}</section>`;
  }
  function designSpec(withCapture) {
    return {
      nodes: graph.nodes.map((n) => n.id),
      links: graph.links.map((e) => ({
        a: e.a,
        b: e.b,
        ports: e.ports,
        rate: e.rate,
        delay: e.delay,
        up: nodeConsole.enabled(e),
        tunnel: e.tunnel,
      })),
      capture: withCapture,
      network: nodeConsole.network(graph, withCapture && tap ? tap : null),
      port,
      addresses: Object.fromEntries(
        hosts().map((id) => [id, nodeConsole.address(node(id))]),
      ),
    };
  }
  function trafficSpec() {
    return {
      mode,
      source: src,
      destination: dst,
      ...(usesDns(mode) && query ? { query } : {}),
    };
  }
  // Keep only run summaries and traffic choices. No packet buffers or past
  // node settings are carried forward to a repeat on the current topology.
  function recordAttempt(list, spec, response) {
    const m = response.metrics;
    const measured = m?.elapsed_ms != null && !!m.links?.length;
    list.unshift({
      spec,
      outcome: !measured
        ? "Run unavailable"
        : response.ok
          ? "Completed"
          : "Traffic failed",
      elapsed: measured ? m.elapsed_ms : null,
      drops: measured ? m.links.reduce((n, l) => n + l.dropped, 0) : null,
      replies: m?.pairs ? `${m.pairs.replies}/${m.pairs.sent} replies` : "",
    });
    if (list.length > attemptLimit) list.pop();
  }
  function testLog() {
    return `<section class="test-log"><div class="spread"><h3>Run history</h3><button data-do="clear-tests">Clear</button></div>
      <small>Latest ${attemptLimit} one-off tests. Repeat sends the same traffic on the current topology and capture settings.</small>
      ${attempts
        .map(({ spec: s, outcome, elapsed, drops, replies }, i) => {
          const path =
            s.mode === "pingall" || s.mode === "demo"
              ? ""
              : s.source + " → " + s.destination;
          const service = ["tcp", "udp", "web", "http", "demo"].includes(s.mode)
            ? "Port " + s.port
            : "";
          return `<article><div class="spread"><b>${esc(modes[s.mode])}</b><button data-do="repeat" data-index="${i}">Repeat</button></div>
          <div>${esc([path, s.query, service].filter(Boolean).join(" · "))}</div>
          <strong class="${outcome === "Completed" ? "good" : "warn"}">${outcome}</strong>
          ${elapsed === null ? "" : `<small>${esc([replies, elapsed + " virtual ms", drops + " link drops"].filter(Boolean).join(" · "))}</small>`}</article>`;
        })
        .join("")}</section>`;
  }
  function downloadPcap(encoded) {
    download(
      "annulon-lab.pcap",
      new Blob([Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0))], {
        type: "application/vnd.tcpdump.pcap",
      }),
    );
  }
  async function simulate() {
    cancelTool();
    resetRun();
    focus = "";
    expanded = false;
    busy = true;
    show();
    try {
      const design = designSpec(capture);
      const initial = await request("/api/session", "POST", {
        action: "open",
        design,
      });
      if (initial.error) throw Error(initial.error);
      simulation = createSimulation({
        initial,
        graph,
        port,
        diagram,
        draw,
        highlightDecision,
        reasons,
        actions,
        option,
        modes,
        endpointsFor,
        endpoints,
        labIcon,
        traffic: trafficSpec(),
        downloadPcap,
        usesDns,
        records,
        exit() {
          simulation = undefined;
          if (page() === "lab") show();
        },
      });
    } catch (error) {
      feedback =
        error.message === "Request failed"
          ? "Check the cabling, addresses and native build."
          : error.message;
    } finally {
      busy = false;
    }
    if (page() === "lab") {
      show();
      if (simulation) await simulation.start();
    }
  }

  async function run(terminalId, desktop = false) {
    if (busy) return;
    const error =
      !data.lab.enabled || !data.lab.installed
        ? "Enable Netlab and build the native release before sending traffic."
        : graph.nodes.some((n) => !graph.links.some((e) => touches(e, n.id)))
          ? "Connect every node before running."
          : "";
    if (error) {
      resetRun();
      if (terminalId) nodeConsole.log(terminalId, "% " + error);
      if (desktop) nodeConsole.session(terminalId).notice = error;
      show();
      if (terminalId) $("#line")?.focus();
      return message(error);
    }
    busy = true;
    resetRun();
    feedback = "";
    show();
    const attempt = { ...trafficSpec(), port };
    try {
      result = await request("/api/experiment", "POST", {
        ...designSpec(capture),
        ...attempt,
      });
    } catch {
      result = {
        ok: false,
        output:
          "Experiment unavailable. Check the topology and console connection.",
      };
    } finally {
      busy = false;
      recordAttempt(attempts, attempt, result);
      if (!terminalId)
        pane = result.metrics?.events?.length ? "events" : "output";
      decision = initialDecision(result.metrics?.events || [], result.ok);
      if (desktop) {
        const plan = nodeConsole.hardware.placement(node(terminalId));
        const measured = result.metrics?.elapsed_ms != null;
        const outcome = !measured
          ? "Run unavailable"
          : result.ok
            ? "Delivered"
            : "Traffic failed";
        const summary = [
          `${mode.toUpperCase()} ${src} → ${dst}${mode === "http" ? ":" + port : ""}`,
          measured
            ? outcome + " · " + result.metrics.elapsed_ms + " virtual ms"
            : outcome + " · " + result.output.slice(0, 200),
        ];
        if (plan && mode === "http" && measured)
          summary.push(
            plan.missing
              ? "Insufficient per-card capacity"
              : result.ok
                ? "Placement and HTTP path passed"
                : "HTTP path unavailable",
          );
        result.desktop = { id: terminalId, summary: summary.join("\n") };
      }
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
  function repeatable(design, spec) {
    if (["demo", "pingall"].includes(spec.mode)) return true;
    const { source, destinations } = endpointsFor(
      design,
      spec.mode,
      spec.source,
    );
    return (
      source === spec.source &&
      destinations.some(([id]) => id === spec.destination)
    );
  }
  function actions(action, index) {
    if (busy) return;
    switch (action) {
      case "repeat": {
        const previous = attempts[index]?.spec;
        if (!previous) return;
        if (!repeatable(graph, previous))
          return message(
            "Original endpoints unavailable. Choose endpoints in Traffic.",
          );
        ({ mode, source: src, destination: dst, port, query = "" } = previous);
        return run();
      }
      case "clear-tests":
        attempts.length = 0;
        pane = "traffic";
        break;
      case "clear-tool":
        cancelTool();
        focus = "";
        pane = "traffic";
        break;
      case "ping-from":
      case "ping":
        if (pinging) cancelTool();
        else {
          cancelTool();
          pinging = true;
          if (action === "ping-from" && canPing(focus)) {
            mode = "ping";
            src = first = focus;
            resetRun();
          }
        }
        focus = first;
        pane = "traffic";
        break;
      case "labels":
        labels = !labels;
        break;
      case "tap":
        if (!selected()) return;
        tap = focus;
        capture = true;
        pane = "traffic";
        resetRun();
        break;
      case "h":
      case "laptop":
      case "gpu":
      case "server":
      case "s":
      case "r":
        return add(action);
      case "connect":
        return connect();

      case "link":
      case "from":
        pane = "traffic";
        pinging = false;
        joining = action === "from" || !joining;
        second = "";
        first = action === "from" ? focus : "";
        focus = first;
        feedback = "";
        break;
      case "undo":
      case "redo": {
        const state = historyStep(history, { graph, choice }, action);
        if (!state) return;
        ({ graph, choice } = state);
        return redraw();
      }
      case "delete":
        if (node(focus)) attempts.length = 0;
        nodeConsole.reset();
        return change(() => {
          for (const e of graph.links)
            if (key(e) === focus || touches(e, focus))
              nodeConsole.detach(graph, e);
          graph.nodes = graph.nodes.filter((n) => n.id !== focus);
          graph.links = graph.links.filter(
            (e) => key(e) !== focus && !touches(e, focus),
          );
        });
      case "toggle":
        return change(() => {
          selected().up = !selected().up;
        }, focus);
      case "simulate":
        return simulate();
      case "run":
        cancelTool();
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
      case "save": {
        const file = new Blob([JSON.stringify(graph)], {
          type: "application/json",
        });
        if (file.size > projectLimit)
          return message("This design exceeds the 512 KiB project limit.");
        return download("annulon-topology.json", file);
      }
      case "code":
        return editSource();
      case "open":
        return $("#loadfile").click();
      case "pcap":
        if (result?.capture) downloadPcap(result.capture);
        return;
    }
    show();
  }
  function focusControl(id) {
    const target = node(id)
      ? $("#line") || $('.device-tabs [aria-pressed="true"]')
      : $("#delay");
    target?.focus();
  }
  // Pointer capture keeps local drags working in embedded browsers that
  // start HTML drag-and-drop but never dispatch a drop. No OS drag data.
  function bindPlacement(source, targetAt, drop) {
    let active, target, moved;
    function reset() {
      target?.classList.remove("drop-target");
      source.classList.remove("dragging");
      active = target = null;
    }
    source.onpointerdown = (e) => {
      if (!e.isPrimary || e.button !== 0 || active) return;
      moved = false;
      active = e;
      source.setPointerCapture(e.pointerId);
    };
    function update(e) {
      if (!active || e.pointerId !== active.pointerId) return;
      if (
        !moved &&
        Math.hypot(e.clientX - active.clientX, e.clientY - active.clientY) < 4
      )
        return;
      moved = true;
      source.classList.add("dragging");
      const next = targetAt(
        source.ownerDocument.elementFromPoint(e.clientX, e.clientY),
      );
      if (next !== target) {
        target?.classList.remove("drop-target");
        target = next;
        target?.classList.add("drop-target");
      }
    }
    source.onpointermove = update;
    source.onpointercancel = source.onlostpointercapture = (e) => {
      if (active?.pointerId === e.pointerId) reset();
    };
    source.onpointerup = (e) => {
      if (active?.pointerId !== e.pointerId) return;
      update(e);
      const dest = target;
      reset();
      if (dest) drop(dest, e);
    };
    source.addEventListener(
      "click",
      (e) => {
        if (moved && e.detail) e.stopImmediatePropagation();
      },
      true,
    );
  }
  function gestures(svg) {
    let drag;
    const point = (e) =>
      new DOMPoint(e.clientX, e.clientY).matrixTransform(
        svg.getScreenCTM().inverse(),
      );
    const map = svg.parentElement;
    const desk = $(".desk");
    desk.onkeydown = (event) => {
      if (busy) return;
      if (
        event.key === "Escape" &&
        (joining || pinging || focus || pane !== "traffic")
      ) {
        event.preventDefault();
        return actions("clear-tool");
      }
      if (event.target.matches("input,select,textarea")) return;
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "z") {
        event.preventDefault();
        actions(event.shiftKey ? "redo" : "undo");
      }
      if (
        event.key === "Delete" &&
        focus &&
        pane === "inspect" &&
        !joining &&
        !pinging
      ) {
        event.preventDefault();
        actions("delete");
      }
    };
    for (const tool of desk.querySelectorAll("[data-place]")) {
      bindPlacement(
        tool,
        (hit) => (!busy && hit && svg.contains(hit) ? svg : null),
        (_, e) => add(tool.dataset.do, point(e), tool.dataset.chassis),
      );
    }
    svg.onpointerdown = (event) => {
      if (busy || event.button !== 0) return;
      const id = event.target.closest("[data-pick]")?.dataset.pick || "";
      if (drag) return;
      drag = {
        id,
        x: event.clientX,
        y: event.clientY,
        pointer: event.pointerId,
        left: map.scrollLeft,
        top: map.scrollTop,
      };
      svg.setPointerCapture(event.pointerId);
    };
    svg.onpointermove = (event) => {
      if (
        !drag ||
        event.pointerId !== drag.pointer ||
        busy ||
        joining ||
        pinging
      )
        return;
      if (!drag.id && zoom > 1) {
        map.scrollLeft = drag.left + drag.x - event.clientX;
        map.scrollTop = drag.top + drag.y - event.clientY;
        drag.pan = true;
        return;
      }
      if (!node(drag.id)) return;
      if (
        !drag.before &&
        Math.hypot(event.clientX - drag.x, event.clientY - drag.y) < 4
      )
        return;
      if (!drag.before) drag.before = structuredClone(graph);
      const pt = point(event),
        n = node(drag.id);
      const spot = placement(graph.nodes, pt.x, pt.y, drag.id);
      if (!spot) return;
      Object.assign(n, spot);
      svg.innerHTML = draw();
    };
    svg.onpointercancel = () => {
      if (drag?.before) {
        graph = drag.before;
        svg.innerHTML = draw();
      }
      drag = null;
    };
    svg.onpointerup = (event) => {
      if (!drag || busy || event.pointerId !== drag.pointer) return;
      if (drag.pan) {
        drag = null;
        return;
      }
      const { before, id } = drag;
      drag = null;
      if (before) {
        const start = before.nodes.find((n) => n.id === id);
        if (start.x === node(id).x && start.y === node(id).y) return pick(id);
        const changed = graph;
        graph = before;
        remember();
        graph = changed;
        choice = "custom";
        focus = id;
        pane = "inspect";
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
    const description = (n.id[0] === "h" ? "eth0 · " : "") + descriptionFor(n);
    return `<section class="term">
      <div class="spread"><small>${description}</small><span class="termtools"><button data-do="help">Commands</button><button data-do="expand" aria-pressed="${expanded}">${expanded ? "Show canvas" : "Expand"}</button></span></div>
      <pre id="history">${esc(nodeConsole.session(n.id).log.join("\n") || "Enter help for commands.")}</pre>
      <div class="entry"><label for="line">${esc(nodeConsole.prompt(n))}</label><input aria-label="Device command" autocomplete="off" spellcheck="false" id="line" maxlength="100" placeholder="show interfaces"><button data-do="submit">Send</button></div>
      </section>`;
  }
  function submit(input) {
    const n = node(focus);
    if (!n || busy) return;
    const state = nodeConsole.session(n.id);
    state.notice = "";
    let queued = false,
      reply;
    try {
      for (const text of Array.isArray(input)
        ? nodeConsole.panelCommands(n, input)
        : [input]) {
        if (!text.trim()) continue;
        nodeConsole.log(n.id, nodeConsole.prompt(n) + " " + text);
        const response = nodeConsole.execute(n, text, {
          graph,
          metrics: result?.metrics,
          edit: (fn) => change(fn, n.id),
          traffic: (kind, a, b, p, name) => {
            query = name || "";
            mode = kind;
            src = a;
            dst = b;
            if (p) port = p;
            queued = true;
            return "";
          },
        });
        reply = response;
        if (response) nodeConsole.log(n.id, response);
        if (state.tab !== "cli")
          state.notice = text.startsWith("show ")
            ? "Configuration ready."
            : response || "Configuration updated.";
      }
    } catch (error) {
      reply = undefined;
      if (state.tab !== "cli") state.notice = error.message;
      nodeConsole.log(n.id, "% " + error.message);
    }
    if (queued) return run(n.id);
    show();
    $("#line")?.focus();
    return reply;
  }
  // Replay is local to one completed experiment. The timer never runs the network.
  function stop() {
    simulation?.pause();
    clearInterval(replayTimer);
    replayTimer = undefined;
    resize?.disconnect();
  }
  const reasons = {
    "no-route":
      "No route to the destination. Check both gateways and the forward and return routes.",
    "unconfigured-port": "Configure an IP address on this router interface.",
    "no-connected-route":
      "No connected destination network. Check the switch VLAN interfaces.",
    "ingress-denied":
      "The receiving port rejected a frame. Compare the two trunk allow-lists and port modes.",
    "link-down":
      "The link was down. Check both port states and the link setting.",
    "ttl-expired": "The IP hop limit was exhausted.",
    "bad-checksum": "The IPv4 header checksum was invalid.",
    "invalid-icmp": "The router rejected an invalid ICMP packet.",
  };
  function initialDecision(events, ok) {
    return ok
      ? 0
      : Math.max(
          0,
          events.findIndex((event) => Object.hasOwn(reasons, event.reason)),
        );
  }
  function highlightDecision({ node, peer }) {
    for (const el of document.querySelectorAll("#design [data-pick]")) {
      const id = el.dataset.pick;
      el.classList.toggle(
        "replayed",
        id === node || id === node + "-" + peer || id === peer + "-" + node,
      );
    }
  }
  function replay(metrics) {
    const panel = $("#replay"),
      events = metrics.events;
    panel.innerHTML = `<div class="spread"><h3>Forwarding replay</h3><small>${metrics.truncated ? "Truncated · first " + events.length : "Recorded"}</small></div>
      <div class="steps"><button id="playback" aria-label="Play replay">${ico("play")}</button>
      <button data-step="-1" aria-label="Previous decision">‹</button>
      <input aria-label="Forwarding decision" type="range" min="1" max="${events.length}" value="${decision + 1}">
      <button data-step="1" aria-label="Next decision">›</button></div>
      <output aria-live="polite"></output><p hidden></p>
      <div class="eventlist" aria-label="Recorded decisions">${events
        .map(
          ({ time, node, peer, reason, vlan }, i) =>
            `<button data-event="${i}" class="${Object.hasOwn(reasons, reason) ? "warn" : ""}"><small>${time} ms</small><span>${esc(node)}${peer && peer !== "-" ? " · " + esc(peer) : ""}</span><span>${esc(reason.replaceAll("-", " "))}${vlan ? " · " + esc(vlan) : ""}</span></button>`,
        )
        .join("")}</div>`;
    const range = panel.querySelector("input"),
      play = $("#playback"),
      detail = panel.querySelector("p"),
      list = panel.querySelector(".eventlist");
    function pause() {
      clearInterval(replayTimer);
      replayTimer = undefined;
      play.setAttribute("aria-label", "Play replay");
      play.innerHTML = ico("play");
    }
    function paint(index) {
      if (!panel.isConnected) return pause();
      decision = Math.max(0, Math.min(index, events.length - 1));
      range.valueAsNumber = decision + 1;
      const { node, peer, reason, vlan, time } = events[decision];
      panel.querySelector("output").textContent = [
        `${decision + 1}/${events.length}`,
        time + " ms",
        node + (peer && peer !== "-" ? " · " + peer : ""),
        vlan ? "VLAN " + vlan : "",
        reason.replaceAll("-", " "),
      ]
        .filter(Boolean)
        .join("  /  ");
      detail.textContent = Object.hasOwn(reasons, reason)
        ? reasons[reason]
        : "";
      detail.hidden = !detail.textContent;
      for (const button of panel.querySelectorAll("[data-step]"))
        button.disabled =
          button.dataset.step === "1"
            ? decision === events.length - 1
            : decision === 0;
      const current = list.children[decision];
      list.querySelector("[aria-current]")?.removeAttribute("aria-current");
      current.setAttribute("aria-current", "step");
      list.scrollTop =
        current.offsetTop - (list.clientHeight - current.clientHeight) / 2;
      highlightDecision(events[decision]);
      if (decision === events.length - 1) pause();
    }
    play.onclick = () => {
      if (replayTimer) return pause();
      if (decision === events.length - 1) paint(0);
      play.innerHTML = labIcon("pause");
      play.setAttribute("aria-label", "Pause replay");
      // Reading pace is independent of the timestamps on the virtual clock.
      replayTimer = setInterval(() => paint(decision + 1), 700);
    };
    range.oninput = () => {
      pause();
      paint(range.valueAsNumber - 1);
    };
    panel.onclick = (e) => {
      e.stopPropagation();
      const button = e.target.closest("button");
      if (!button || button === play) return;
      pause();
      paint(
        button.hasAttribute("data-step")
          ? decision + Number(button.dataset.step)
          : Number(button.dataset.event),
      );
    };
    paint(decision);
  }
  function statusBar() {
    if (!result || pane === "inspect") return "";
    const m = result.metrics;
    const done = m?.elapsed_ms != null;
    const monitored = capture && tap && graph.links.find((e) => key(e) === tap);
    const frames = monitored && counters(monitored);
    const summary = result.capture_empty
      ? "No frames at tap"
      : frames
        ? frames.admitted + " link frames"
        : m?.frames + " host frames";
    const outcome = m?.pairs
      ? `${m.pairs.replies}/${m.pairs.sent} replies`
      : result.ok
        ? "Completed"
        : done
          ? "Traffic failed"
          : "Run failed";
    return `<div class="runstatus" role="status"><b class="${result.ok ? "good" : "warn"}">${outcome}</b>
    ${done ? `<span>${m.elapsed_ms} virtual ms · ${summary}</span>` : ""}
    ${result.capture ? `<button data-do="pcap" title="Download PCAP" aria-label="Download PCAP">${labIcon("save")}</button>` : ""}</div>`;
  }
  const starter = `core = net.add_switch("core")
for floor in range(1, 3):
    sw = net.add_switch(f"floor-{floor}")
    net.add_link(core, sw, port2=8)
    for desk in range(1, 4):
        pc = net.add_host(f"pc-{floor}-{desk}")
        net.add_link(pc, sw, port2=desk)`;
  const floorsExample = `core = net.add_switch("core")
net.equip(core, floor="1", rack="A")
for floor in range(1, 6):
    sw = net.add_switch(f"edge-{floor}")
    net.equip(sw, floor=f"{floor}", rack="B")
    net.add_link(core, sw, port1=floor, port2=24)
    pc = net.add_host(f"desk-{floor}")
    net.equip(pc, profile="laptop", floor=f"{floor}")
    net.add_link(pc, sw, port2=1)
server = net.add_host("inference")
net.equip(server, profile="gpu", floor="5", rack="C", cards=2,
          gpu="l4", model="Lab model", memory=16, replicas=2)
net.add_link(server, "edge-5", port2=2)`;
  let draft = starter;
  function loadProject(project) {
    const imported = readDesign(JSON.stringify(project));
    attempts.length = 0;
    relocate(imported.nodes);
    tap = "";
    nodeConsole.reset();
    zoom = 1;
    mode = "ping";
    src = dst = "";
    change(() => {
      graph = imported;
    });
  }

  function editSource() {
    const dialog = document.createElement("dialog");
    dialog.className = "script-editor";
    dialog.setAttribute("aria-label", "Python topology");
    dialog.innerHTML = `<header class="spread"><h2>Python topology</h2>
      <button aria-label="Close editor" type="button" id="closeEditor">${ico("close")}</button></header>
      <p>Build with <code>net</code> declarations, variables, f-strings and range loops. Use the local Python API for general programs.</p>
      <div class="script-grid">
        <textarea aria-label="Topology source" spellcheck="false" autocapitalize="off" autocomplete="off" maxlength="8192"></textarea>
        <div class="script-help"><h3>Devices</h3><code>net.add_host("desk",\n    ip="10.0.0.2/24")\nnet.add_switch("edge")\nnet.add_router("west")</code>
        <h3>Links</h3><code>net.add_link("desk", "edge",\n    port2=3, vlan=20)</code>
        <p>Use <code>tunnel=True</code> on a direct router link for WireGuard.</p>
        <h3>Routing</h3><code>net.interface("west", 3,\n    "10.0.0.1/24")\nnet.route("west",\n    "0.0.0.0/0", "10.0.0.3")</code></div>
      </div>
      <output role="status">${graph.nodes.length ? "Building replaces the canvas. Undo restores the previous project." : "Change the example or write a new topology."}</output>
        <footer><button id="starter">Example</button><button id="floorsExample">Five floors + GPU</button><button id="clearCode">Clear</button>
      <button id="saveCode">Download .py</button>
      <button class="primary" id="buildCode">Build network</button></footer>`;
    view.append(dialog);
    const editor = dialog.querySelector("textarea"),
      status = dialog.querySelector("output");
    editor.value = draft;
    $("#floorsExample").onclick = () => {
      editor.value = draft = floorsExample;
      status.textContent =
        "Editable example · five laptop clients and one model plan.";
    };
    editor.oninput = () => {
      draft = editor.value;
      status.textContent = "";
    };
    editor.onkeydown = (event) => {
      if (
        event.key === "Tab" &&
        !event.shiftKey &&
        editor.selectionStart !== editor.value.length
      ) {
        event.preventDefault();
        editor.setRangeText(
          "    ",
          editor.selectionStart,
          editor.selectionEnd,
          "end",
        );
        editor.oninput();
      }
    };
    dialog.onclose = () => dialog.remove();
    $("#closeEditor").onclick = () => dialog.close();
    for (const [button, value] of [
      ["starter", starter],
      ["clearCode", ""],
    ]) {
      $("#" + button).onclick = () => {
        editor.value = value;
        editor.oninput();
        editor.focus();
      };
    }
    const submitCode = async (save) => {
      if (editor.disabled) return;
      const source = editor.value;
      const controls = dialog.querySelectorAll("footer button,textarea");
      for (const el of controls) el.disabled = true;
      status.textContent = "Checking topology in Netlab…";
      try {
        const response = await request("/api/build", "POST", { source });
        if (!dialog.isConnected || !dialog.open || page() !== "lab") return;
        if (!response.ok) {
          status.textContent = response.error;
          return;
        }
        if (save) {
          const script =
            "from annulon_netlab import Network\n\nnet = Network()\n" +
            source +
            "\n\nnet.save('network.json')\n";
          download(
            "topology.py",
            new Blob([script], { type: "text/x-python" }),
          );
          status.textContent =
            "Run with the console directory on PYTHONPATH to create network.json.";
        } else {
          loadProject(response.project);
        }
      } catch {
        status.textContent =
          "Could not build. Check the console, input and --enable-lab setting.";
      } finally {
        for (const el of controls) el.disabled = false;
      }
    };
    $("#buildCode").onclick = () => submitCode(false);
    $("#saveCode").onclick = () => submitCode(true);
    dialog.showModal();
    editor.focus();
  }
  function library() {
    const hw = nodeConsole.hardware;
    const models = Object.entries(hw.catalog().networkChassis || {});
    const item = (kind, label, spec, key = "") =>
      `<button data-place data-do="${kind}" data-chassis="${key}" aria-label="Add ${esc(label)}">
        ${labIcon(kind)}<span>${esc(label)}<small>${esc(spec)}</small></span></button>`;
    const group = (title, kind) => `<section><h4>${title}</h4><div>
      ${models
        .filter(([, v]) => v.profile === kind)
        .map(([k, v]) => item(kind, v.label, v.ports + " ports", k))
        .join("")}
      </div></section>`;
    return `<section class="dock device-library" aria-label="Device library">
      <div class="spread"><h3>${labIcon("library")} Device library</h3>
        ${graph.nodes.length ? '<button data-pane="traffic">Done</button>' : '<button data-do="open">' + labIcon("open") + " Open project</button>"}</div>
      ${models.length ? group("Routers", "r") + group("Switches", "s") : "<p>Restart the console to load the network chassis library.</p>"}
      <section><h4>End devices</h4><div>${hw.hostProfiles
        .map((kind) => {
          const spec = hw.catalog().systems[hw.catalog().defaults[kind]];
          return item(
            kind,
            kind === "h" ? "Desktop PC" : types[kind],
            spec
              ? spec.bays + " GPU " + (spec.bays === 1 ? "bay" : "bays")
              : "Portable",
          );
        })
        .join("")}</div></section>
      ${data.lab.enabled ? "" : "<p>Start with --enable-lab to build and run networks.</p>"}
      </section>`;
  }
  function panels() {
    if (!graph.nodes.length || pane === "library") return library();
    const tabs = {
      traffic: "Traffic",
      inspect: second
        ? "Ports"
        : node(focus)
          ? "Device"
          : selected()
            ? "Link"
            : "Devices",
    };
    if (result?.metrics?.events?.length) tabs.events = "Replay";
    if (result?.decode) tabs.packets = "Packets";
    if (result) tabs.output = "Output";
    if (attempts.length) tabs.tests = "Tests";
    if (!(pane in tabs)) pane = "traffic";
    return `<section class="dock" aria-label="Lab tools">
        <div class="paneltabs">${Object.entries(tabs)
          .map(
            ([id, title]) =>
              `<button data-pane="${id}" aria-pressed="${pane === id}">${title}</button>`,
          )
          .join("")}</div>
        ${statusBar()}
        <div class="dockbody">
        <div class="traffic" ${pane === "traffic" ? "" : "hidden"}>${trafficForm()}<small>${mode === "demo" ? "Outage & recovery starts a fresh experiment." : "Step through keeps the lab and selected capture point active between tests."}</small></div>
        ${pane === "traffic" && graph.nodes.length ? `<div class="overview-list">${inventory()}</div>` : ""}
        ${pane === "inspect" ? `<div class="inspector">${inspector()}</div>` : ""}
        ${pane === "events" ? '<section id="replay"></section>' : ""}
        ${pane === "output" ? output() : ""}
        ${pane === "tests" ? testLog() : ""}
        ${pane === "packets" ? '<section class="packets"></section>' : ""}
        </div></section>`;
  }
  function tools() {
    const tool = (k, title, label = "", disabled = false, pressed = null) =>
      `<button data-do="${k}" title="${title}" aria-label="${title}" ${disabled ? "disabled" : ""} ${pressed == null ? "" : `aria-pressed="${pressed}"`} ${Object.hasOwn(types, k) ? "data-place" : ""}>${labIcon(k)}${label ? `<span>${label}</span>` : ""}</button>`;
    return `<div class="labtools">
      <select id="layout" aria-label="Load topology">${choice === "custom" ? '<option value="custom" selected disabled>Custom</option>' : ""}${Object.entries(
        presets,
      )
        .map(([k, v]) => option(k, v, choice))
        .join("")}</select>
      <div class="creation">${Object.entries(types)
        .map(([key, label]) =>
          tool(
            key,
            "Add " + (key === "gpu" ? label : label.toLowerCase()),
            label,
          ),
        )
        .join(
          "",
        )}${tool("link", "Connect nodes", "Link", false, joining)}${tool("ping", "Ping between devices", "Ping", !canPing(), pinging)}</div>
      <div class="files">${tool("code", "Python topology", "Python", !data.lab.enabled)}${tool("undo", "Undo edit", "", !history.past.length)}${tool("redo", "Redo edit", "", !history.future.length)}${tool("open", "Open topology")}${tool("save", "Save topology")}</div>
      <input type="file" hidden id="loadfile" accept=".json">
      </div>`;
  }
  function diagram() {
    const hs = hosts().length,
      routers = graph.nodes.filter((n) => n.id[0] === "r").length,
      count = graph.nodes.length - hs - routers;
    const note = second
      ? "Select both ports in the Ports panel."
      : joining || pinging
        ? first
          ? `Choose ${pinging ? "a destination" : "another device"} for ${first}.`
          : pinging
            ? "Choose a source host or router."
            : "Choose the first device."
        : "";
    return `<section class="canvas" aria-label="Topology studio">
       <div class="board"><div class="mapscroll"><svg id="design" width="${zoom * 100}%" height="${zoom * 100}%" viewBox="0 0 800 450" aria-label="Editable lab topology">${draw()}</svg></div>
       ${
         graph.nodes.length
           ? ""
           : `<div class="blank">
         <div class="empty-tools" aria-hidden="true"><span>${labIcon("h")}</span><i></i><span>${labIcon("s")}</span><i></i><span>${labIcon("r")}</span></div>
         <h2>Build your network</h2>
         <p>Drag a device onto the canvas or select one from the library.</p>
         <div class="launch-actions">
           <button class="primary" data-do="r">${labIcon("r")} Add a router</button>
           <button data-do="code" ${data.lab.enabled ? "" : "disabled"}>${labIcon("code")} Write Python</button>
         </div></div>`
       }</div>
       <div id="hint" role="status" class="${feedback ? "warn" : ""}">${esc(feedback || note)}${joining || pinging ? '<button data-do="clear-tool">Cancel</button>' : ""}</div>
       <div class="boardinfo"><span class="totals">${hs} host${hs === 1 ? "" : "s"} · ${count} switch${count === 1 ? "" : "es"}${routers ? " · " + routers + " router" + (routers === 1 ? "" : "s") : ""} · ${graph.links.length} link${graph.links.length === 1 ? "" : "s"}</span>
       <div class="zoom">
       ${graph.nodes.length ? `<button data-pane="library" title="Device library" aria-label="Device library" aria-pressed="${pane === "library"}">${labIcon("library")}</button>` : ""}
       <button data-do="labels" title="Show link and address labels" aria-label="Show link and address labels" aria-pressed="${labels}">${labIcon("labels")}</button>
       <button data-do="out" aria-label="Zoom out" ${zoom <= 0.75 ? "disabled" : ""}>−</button><button data-do="fit" aria-label="Reset zoom">${Math.round(zoom * 100)}%</button><button data-do="in" aria-label="Zoom in" ${zoom >= 2.5 ? "disabled" : ""}>+</button></div></div>
    </section>`;
  }
  function show() {
    stop();
    if (simulation) {
      simulation.mount(view);
      mountDiagram($(".mapscroll"));
      simulation.highlight();
      return;
    }
    if (pane !== "inspect" || joining || !node(focus)) expanded = false;
    const prev = $(".mapscroll");
    const position = prev &&
      prev.clientWidth && [
        (prev.scrollLeft + prev.clientWidth / 2) / prev.scrollWidth,
        (prev.scrollTop + prev.clientHeight / 2) / prev.scrollHeight,
      ];
    view.innerHTML = `<fieldset class="desk ${pane === "packets" || expanded ? "reading" : ""}" ${busy ? "disabled" : ""}>
      ${tools()}${diagram()}${panels()}</fieldset>`;
    const map = $(".mapscroll");
    if (position && zoom > 1) {
      map.scrollLeft = map.scrollWidth * position[0] - map.clientWidth / 2;
      map.scrollTop = map.scrollHeight * position[1] - map.clientHeight / 2;
    }
    bindTools();
    if ($("#mode")) bindTraffic();
    bindInspector();
    mountDiagram(map);
    if (pane === "events") replay(result.metrics);
    if (pane === "packets") packetPanel($(".packets"), result.decode);
  }
  function bindTools() {
    $(".desk").onclick = (e) => {
      const button = e.target.closest("button");
      if (!button || busy) return;
      if (!button.dataset.do && !button.dataset.edge && !button.dataset.pane)
        return;
      e.preventDefault();
      if (button.dataset.chassis)
        return add(button.dataset.do, undefined, button.dataset.chassis);
      if (button.dataset.pane) {
        pane = button.dataset.pane;
        cancelTool();
        show();
        if (pane === "library")
          $(".device-library button[data-place]")?.focus();
        else $(`[data-pane="${pane}"]`)?.focus({ preventScroll: true });
        return;
      }
      if (button.dataset.do === "expand") {
        const draft = $("#line")?.value;
        expanded = !expanded;
        show();
        if (draft !== undefined) {
          $("#line").value = draft;
          $("#line").focus();
        }
        return;
      }
      if (button.dataset.do === "submit") return submit($("#line").value);
      if (button.dataset.do === "store") return submit(["write memory"]);
      if (button.dataset.do === "help") return submit("help");
      if (button.dataset.edge) return pick(button.dataset.edge);
      actions(button.dataset.do, button.dataset.index);
    };
    $("#layout").onchange = (e) => {
      remember();
      choice = e.target.value;
      graph = preset(choice);
      tap = "";
      if (["isolated", "routed", "routers", "backbone"].includes(choice)) {
        src = "h1";
        dst = hosts().at(-1);
        mode = "ping";
      }
      zoom = 1;
      redraw();
    };
    $("#loadfile").onchange = async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      try {
        if (file.size > projectLimit) throw Error();
        const imported = JSON.parse(await file.text());
        if (page() !== "lab" || busy || !e.target.isConnected) return;
        loadProject(imported);
      } catch {
        message(
          "Invalid topology file. Use a saved Netlab JSON up to 512 KiB.",
        );
      }
    };
  }
  function bindTraffic() {
    if ($("#query"))
      $("#query").onchange = (e) => {
        query = e.target.value;
        resetRun();
        show();
      };
    $("#mode").onchange = (e) => {
      mode = e.target.value;
      resetRun();
      show();
    };
    if ($("#src")) {
      $("#src").onchange = (e) => {
        if (dst === e.target.value) dst = src;
        src = e.target.value;
        resetRun();
        show();
      };
      $("#dst").onchange = (e) => {
        dst = e.target.value;
        resetRun();
        show();
      };
    }
    if ($("#service"))
      $("#service").onchange = (e) => {
        const input = e.target;
        if (input.validity.valid && input.value) {
          port = +input.value;
          resetRun();
          show();
        } else {
          input.value = port;
          message("Choose a port from 1 to 65535.");
        }
      };
    $("#capture").onchange = (e) => {
      capture = e.target.checked;
      resetRun();
      show();
    };
    if ($("#tap"))
      $("#tap").onchange = (e) => {
        tap = e.target.value;
        resetRun();
        show();
      };
  }
  function bindInspector() {
    devicePanel.bind(node(focus), {
      nodes: graph.nodes,
      links: graph.links,
      bindPlacement,
      show,
      change,
      submit,
      test: (kind, peer) => {
        const inbound = !!node(focus).hardware?.model;
        mode = kind;
        src = inbound ? peer : focus;
        dst = inbound ? focus : peer;
        nodeConsole.session(focus).notice = "";
        run(focus, true);
      },
    });
    if ($("#tunnel"))
      $("#tunnel").onchange = (event) => {
        const link = selected(),
          on = event.target.checked;
        change(() => {
          nodeConsole.setTunnel(link, on);
        }, key(link));
      };
    if ($("#line")) {
      $("#history").scrollTop = $("#history").scrollHeight;
      $("#line").onkeydown = (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          submit(e.target.value);
        }
      };
    }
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
  }
  function mountDiagram(map) {
    const svg = $("#design");
    const adapt = (resized = false) => {
      if (!svg.isConnected) return;
      const scale = svg.getScreenCTM()?.a || 1;
      const next = scale < 0.84,
        small = scale < 0.62;
      if (next === compact && small === moreCompact) return;
      compact = next;
      moreCompact = small;
      svg.innerHTML = draw();
      if (simulation) simulation.highlight();
      if (resized && pane === "events")
        highlightDecision(result.metrics.events[decision]);
    };
    if (pane !== "packets" && !expanded) {
      adapt();
      resize = new ResizeObserver(adapt);
      resize.observe(map);
    }
    if (!simulation) gestures(svg);
  }
  if (typeof module !== "undefined")
    module.exports = {
      recordAttempt,
      repeatable,
      bindPlacement,
      placement,
      reserve,
      relocate,
      historyStep,
      initialDecision,
      badgePosition,
      portPosition,
      availableTap,
      endpointsFor,
      readDesign,
      preset,
      floorsExample,
    };
  return { show, stop };
})(typeof module !== "undefined" ? require("./terminal.js") : nodeConsole);
