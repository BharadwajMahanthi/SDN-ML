"use strict";
function decisionProtocol(event) {
  return event.packet?.protocol || "Control";
}

function simulationWindow(history, filter, selected) {
  const protocols = new Set(history.map(decisionProtocol));
  if (filter) protocols.add(filter);
  const events = history.filter(
    (e) => !filter || decisionProtocol(e) === filter,
  );
  return {
    events,
    protocols: [...protocols],
    selected: events.some((e) => e.index === selected)
      ? selected
      : events.at(-1)?.index,
  };
}
if (typeof module !== "undefined") module.exports = { simulationWindow };

// The native process owns the clock. The browser only schedules requests for
// the next decision. Picking an old event never restores old device state.
function createSimulation({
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
  usesDns,
  records,
  endpointsFor,
  endpoints,
  labIcon,
  traffic,
  downloadPcap,
  exit,
}) {
  const history = [],
    limit = 384;
  const design = structuredClone(graph);
  const session = initial.session;
  let state = initial,
    root,
    busy = false,
    playing = false,
    timer,
    fault = "",
    selected,
    next = 0,
    filter = "",
    tab = "packet",
    cable = 0,
    device = traffic.source,
    interval = 520,
    outcome = "",
    closed = false;
  const find = (selector) => root.querySelector(selector);
  const paused = () => state.phase === "paused";
  const label = (id) => {
    const alias = graph.nodes.find((n) => n.id === id)?.name;
    return alias ? alias + " · " + id : id;
  };
  const active = () => root?.isConnected && !closed;
  const current = () => history.find((e) => e.index === selected);
  function pause() {
    playing = false;
    clearTimeout(timer);
    if (active()) buttons();
  }
  function buttons() {
    const pending = busy || !!fault;
    const play = find("[data-sim=play]");
    play.innerHTML = playing
      ? labIcon("pause") + " Pause"
      : ico("play") + " Play";
    play.disabled = !paused() || (!playing && pending);
    for (const control of root.querySelectorAll("[data-needs]")) {
      const needs = control.dataset.needs;
      control.disabled =
        pending ||
        playing ||
        (needs === "paused" && !paused()) ||
        (needs === "idle" && paused());
    }
    find("[data-sim=exit]").disabled = busy;
    const pcap = find("[data-sim=pcap]");
    pcap.hidden = !state.recording;
    if (state.recording) {
      const { frames, skipped, tap } = state.recording;
      pcap.disabled = pending || playing || !frames;
      pcap.textContent =
        "PCAP · " + frames + (skipped ? " · " + skipped + " omitted" : "");
      pcap.title =
        "Download " +
        (tap || "host transmissions") +
        " · up to 2 MiB or 4096 frames";
      pcap.classList.toggle("disrupt", !!skipped);
    }
    const stamp = find(".sim-state");
    stamp.textContent = fault
      ? "Stopped"
      : playing
        ? "Playing"
        : busy
          ? "Working"
          : paused()
            ? "Paused"
            : state.phase === "ready"
              ? "Ready"
              : state.delivered
                ? "Delivered"
                : "Failed";
    stamp.dataset.tone =
      fault || state.delivered === false
        ? "bad"
        : paused() && !playing
          ? "wait"
          : "good";
    find(".sim-time").textContent = state.metrics.elapsed_ms + " ms";
  }
  function send(action, fields = {}) {
    return request("/api/session", "POST", {
      action,
      session,
      revision: state.revision,
      fields,
    });
  }
  async function drive(action, fields) {
    if (closed || busy || fault) return;
    busy = true;
    if (active()) buttons();
    try {
      const reply = await send(action, fields);
      if (reply.error) throw Error(reply.error);
      if (action === "pcap") {
        if (reply.capture) downloadPcap(reply.capture);
        return;
      }
      state = reply;
      if (action === "start" || action === "run") outcome = "";
      if (reply.event && (action === "start" || action === "step")) {
        selected = ++next;
        history.push({ ...reply.event, index: next });
        if (history.length > limit) history.shift();
      }
      if (
        state.phase === "complete" &&
        ["start", "step", "resume", "run"].includes(action)
      ) {
        const pairs = state.metrics.pairs;
        outcome = pairs
          ? pairs.replies + "/" + pairs.sent + " replies"
          : [
              state.lookup,
              ...state.output
                .split("\n")
                .filter(
                  (line) => line.includes(" -> ") && line !== state.lookup,
                ),
            ]
              .filter(Boolean)
              .join("\n") || "Exchange ended";
      }
      for (const link of design.links) {
        const observed = state.metrics.links.find(
          (e) =>
            (e.a === link.a && e.b === link.b) ||
            (e.a === link.b && e.b === link.a),
        );
        link.up = observed.up;
        link.delay = observed.delay;
        link.rate = observed.rate;
      }
    } catch (error) {
      fault =
        error.message === "Request failed"
          ? "Command refused. Check the design and open a new session."
          : error.message;
    } finally {
      busy = false;
      if (!paused() || fault || !active() || document.hidden) playing = false;
      if (active()) paint();
      if (playing) timer = setTimeout(() => drive("step"), interval);
    }
  }
  function start() {
    if (!paused()) return drive("start", traffic);
  }
  async function finish() {
    if (busy) return;
    closed = true;
    pause();
    document.removeEventListener("visibilitychange", visibility);
    window.removeEventListener("pagehide", leave);
    exit();
    try {
      await send("close");
    } catch {
      console.warn(
        "The local simulation could not be closed. Idle expiry applies.",
      );
    }
  }
  function visibility() {
    if (document.hidden) pause();
  }
  function leave() {
    pause();
    if (!busy) finish();
  }
  document.addEventListener("visibilitychange", visibility);
  window.addEventListener("pagehide", leave);

  function highlight() {
    highlightDecision(current() || {});
  }
  function timeline() {
    const view = simulationWindow(history, filter, selected);
    const { events, protocols } = view;
    selected = view.selected;
    find("#sim-filter").innerHTML =
      option("", "All protocols", filter) +
      protocols.map((p) => option(p, p, filter)).join("");
    find(".sim-count").textContent =
      events.length +
      " of " +
      next +
      (next > limit ? " · last " + limit + " retained" : "");
    const list = find(".sim-list");
    list.innerHTML =
      events
        .slice()
        .reverse()
        .map(
          (e) =>
            `<button data-event="${e.index}" aria-pressed="${e.index === selected}">
        <span>${e.index}</span><span>${e.time} ms</span><b>${esc(decisionProtocol(e))}</b>
        <span>${esc(e.node)} · ${esc(e.peer)}</span><span>${esc(e.reason)}</span></button>`,
        )
        .join("") || "<small>No matching events.</small>";
    if (playing || selected === next) list.scrollTop = 0;
  }
  function packetInfo() {
    const event = current();
    if (!event)
      return filter
        ? "<p>No matching events in retained history.</p>"
        : "<p>Start traffic to inspect the first decision.</p>";
    const { packet: p, node, peer, reason, vlan, index } = event;
    return `<div class="sim-eyebrow">Decision ${index} · ${event.time} ms${index !== next ? " · history" : ""}</div>
      <h3>${esc(label(node))} · ${esc(reason)}</h3>
      <p>Peer ${esc(label(peer))}${vlan ? " · VLAN " + vlan : ""}</p>
      ${Object.hasOwn(reasons, reason) ? '<p class="sim-warning">' + esc(reasons[reason]) + "</p>" : ""}
      ${
        p
          ? `<div class="sim-path">${esc(p.layers.split(":").join("  ›  "))}</div>
      <dl>${[
        ["Source", p.src],
        ["Destination", p.dst],
        ["Source port", p.sport],
        ["Destination port", p.dport],
        ["TTL", p.ttl],
        ["TCP flags", p.flags],
        ["Sequence", p.sequence],
        ["Acknowledgment", p.ack],
        ["Payload", p.payload_size == null ? "" : p.payload_size + " bytes"],
        ["Frame", p.size + " bytes"],
      ]
        .filter(([, v]) => v !== "" && v != null)
        .map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`)
        .join("")}</dl>
        ${p.message ? '<pre class="sim-message">' + esc(p.message) + "</pre>" : ""}
        <pre class="sim-hex">${esc(packetHex(p, Math.max(0, find(".sim-detail").clientWidth - 46)))}</pre>`
          : "<p>No frame emitted at this decision.</p>"
      }`;
  }
  function tables() {
    const entries = state.metrics.learned.map((e) => [
      e.switch,
      e.mac,
      "VLAN " + e.vlan + " · " + e.peer,
    ]);
    const neighbors = state.neighbors.map((e) => [
      e.node,
      e.ip,
      e.mac + " · " + e.remaining_ms + " ms",
    ]);
    const rows = (name, items) =>
      `<h3>${name} · ${items.length}</h3>` +
      (items
        .map(
          ([node, key, value]) =>
            `<div class="sim-line"><b>${esc(node)}</b><span>${esc(key)}<small>${esc(value)}</small></span></div>`,
        )
        .join("") || "<p>No learned entries.</p>");
    return `<div class="sim-eyebrow">Current state · ${state.metrics.elapsed_ms} ms</div>${rows("MAC table", entries)}${rows("Router & SVI ARP", neighbors)}
      <button data-sim="advance" data-needs="idle">Advance clock 30 s</button>`;
  }
  function cli() {
    const target = design.nodes.find((n) => n.id === device);
    return `<label>Device<select id="sim-device">${design.nodes.map((n) => option(n.id, label(n.id), device)).join("")}</select></label>
      <pre id="sim-history">${esc(nodeConsole.session(device).log.join("\n") || "Enter help for available commands.")}</pre>
      <form id="sim-form" data-device="${esc(device)}"><b>${esc(target.name || device)}&gt;</b>
      <input id="sim-line" aria-label="Device command" autocomplete="off" spellcheck="false" maxlength="200"></form>
      <small>Live queries and traffic. Return to Design to edit saved settings.</small>`;
  }
  function submit(event) {
    event.preventDefault();
    const text = find("#sim-line").value.trim();
    if (!text || busy) return;
    pause();
    find("#sim-line").value = "";
    const n = design.nodes.find((n) => n.id === device);
    nodeConsole.log(device, device + "> " + text);
    const cmd = text.toLowerCase();
    let queued;
    try {
      let response;
      if (cmd === "help" || cmd === "?")
        response =
          "show interfaces · show counters · show running-config\n" +
          (device[0] === "s"
            ? "show mac address-table · show vlan brief"
            : device[0] === "r"
              ? "show arp · show ip route · ping <target>"
              : "ping <target> · tcp <host> · udp <host> · http <host> · dns <server> [hN.test] · web <server> [hN.test]");
      else if (cmd === "show arp" && device[0] !== "h")
        response =
          state.neighbors
            .filter((e) => e.node === device)
            .map((e) => e.ip + "  " + e.mac + "  " + e.remaining_ms + " ms")
            .join("\n") || "No learned neighbors.";
      else {
        if (!/^(show |ping |udp |tcp |http |dns |web )/i.test(text))
          throw Error("Use help for runtime commands.");
        response = nodeConsole.execute(n, text, {
          graph: design,
          metrics: state.metrics,
          edit() {
            throw Error("Edit device settings in Design.");
          },
          traffic(kind, a, b, p, name) {
            if (paused()) throw Error("Complete the current exchange first.");
            if (p && p !== port)
              throw Error("Session service port is " + port + ".");
            queued = {
              mode: kind,
              source: a,
              destination: b,
              ...(name ? { query: name } : {}),
            };
            return "";
          },
        });
      }
      if (response) nodeConsole.log(device, response);
    } catch (e) {
      nodeConsole.log(device, "% " + e.message);
    }
    if (queued) {
      const original = device;
      drive("run", queued).then(() => {
        nodeConsole.log(original, fault || outcome);
        if (active() && tab === "console") details();
      });
    }
    details();
    find("#sim-line")?.focus();
  }
  function details() {
    for (const b of root.querySelectorAll("[data-tab]"))
      b.setAttribute("aria-pressed", b.dataset.tab === tab);
    const detail = find(".sim-detail");
    if (tab === "console" && find("#sim-form")?.dataset.device === device) {
      find("#sim-history").textContent = nodeConsole
        .session(device)
        .log.join("\n");
      find("#sim-history").scrollTop = find("#sim-history").scrollHeight;
      return;
    }
    detail.innerHTML =
      tab === "packet" ? packetInfo() : tab === "tables" ? tables() : cli();
    if (tab === "console") {
      find("#sim-form").onsubmit = submit;
      find("#sim-history").scrollTop = find("#sim-history").scrollHeight;
    }
  }
  function route() {
    const all = traffic.mode === "pingall";
    const { source, sources, destinations } = endpointsFor(
      graph,
      traffic.mode,
      all ? undefined : traffic.source,
    );
    traffic.source = source;
    if (all || !destinations.some(([id]) => id === traffic.destination))
      traffic.destination = destinations.at(-1)?.[0];
    find("#sim-mode").innerHTML = Object.entries(modes)
      .filter(
        ([id]) =>
          id !== "demo" &&
          (id === "ping" ||
            graph.nodes.filter((n) => n.id[0] === "h").length > 1),
      )
      .map(([id, name]) => option(id, name, traffic.mode))
      .join("");
    find("#sim-src").innerHTML = sources
      .map((id) => option(id, label(id), source))
      .join("");
    find("#sim-dst").innerHTML = destinations
      .map(([id, name]) =>
        option(
          id,
          graph.nodes.some((n) => n.id === id) ? label(id) : name,
          traffic.destination,
        ),
      )
      .join("");
    find(".sim-pair").hidden = all;
    const lookup = usesDns(traffic.mode);
    find("#sim-dst").setAttribute(
      "aria-label",
      lookup ? "DNS server" : "Destination",
    );
    find("#sim-query").hidden = !lookup;
    if (
      !lookup ||
      (traffic.mode === "web" && traffic.query === source + ".test")
    )
      delete traffic.query;
    if (lookup)
      find("#sim-query").innerHTML = Object.entries(
        records(
          graph,
          traffic.mode,
          source,
          traffic.destination,
          traffic.query,
        ),
      )
        .map(([id, name]) => option(id, name, traffic.query || ""))
        .join("");
  }
  function linkSetting() {
    const property = find("#sim-property").value;
    const input = find("#sim-value");
    input.min = property === "delay" ? 1 : 0;
    input.max = property === "delay" ? 10 : 1000;
    input.value = design.links[cable][property];
  }
  function links() {
    const e = design.links[cable];
    const button = find("[data-sim=link]");
    find("#sim-link").value = String(cable);
    find("#sim-condition").textContent =
      e.delay + " ms · " + (e.rate ? e.rate + " Mbps" : "Unlimited");
    button.textContent = e.up ? "Disconnect" : "Reconnect";
    button.classList.toggle("disrupt", e.up);
    button.hidden = !!e.disabled?.length;
    find(".sim-link-state").textContent = e.disabled?.length
      ? "Admin down"
      : e.up
        ? "Up"
        : "Down";
  }
  function paint() {
    if (!active()) return;
    find("#design").innerHTML = draw();
    find(".sim-result").textContent =
      fault ||
      outcome ||
      "In transit · " +
        state.pending +
        "   /   Host frames · " +
        state.metrics.frames;
    find(".sim-result").classList.toggle(
      "sim-warning",
      !!fault || state.delivered === false,
    );
    links();
    timeline();
    details();
    highlight();
    buttons();
  }
  function pick(id) {
    pause();
    const i = graph.links.findIndex((e) => e.a + "-" + e.b === id);
    if (i >= 0) {
      cable = i;
      linkSetting();
      links();
      find("#sim-link").focus();
      return;
    }
    device = id;
    tab = "console";
    details();
    find("#sim-line").focus();
  }
  function click(e) {
    const hit = e.target.closest("[data-pick]");
    if (hit) return pick(hit.dataset.pick);
    const button = e.target.closest("button");
    if (!button) return;
    const { sim, tab: nextTab, event, do: zoom } = button.dataset;
    if (zoom) return actions(zoom);
    if (nextTab) {
      if (nextTab === "console") pause();
      tab = nextTab;
      details();
      buttons();
      return;
    }
    if (event) {
      pause();
      selected = Number(event);
      tab = "packet";
      timeline();
      highlight();
      details();
      return;
    }
    if (sim === "exit") return finish();
    if (sim === "pcap") return drive("pcap");
    if (sim === "play") {
      if (playing) return pause();
      playing = true;
      return drive("step");
    }
    if (sim === "start") return start();
    if (sim === "link") {
      const { a, b, up } = design.links[cable];
      return drive("link", { a, b, up: !up });
    }
    if (sim === "advance") return drive("advance", { ms: 30000 });
    if (sim === "step" || sim === "resume") return drive(sim);
  }
  function mount(view) {
    view.innerHTML = `<section class="desk simulator" aria-label="Interactive simulation">
      <div class="sim-bar"><button data-sim="exit">‹ Design</button><strong>Simulation</strong>
        <span class="sim-state"></span><span class="sim-time" title="Virtual time"></span>
        <div class="sim-controls">
        <button data-sim="step" data-needs="paused" class="primary">Step ${ico("arrow", 14)}</button>
        <button data-sim="play">Play</button>
        <select id="sim-speed" aria-label="Playback speed">${[
          ["1000", "Slow"],
          ["520", "Normal"],
          ["100", "Fast"],
        ]
          .map(([id, name]) => option(id, name, String(interval)))
          .join("")}</select>
        <button data-sim="resume" data-needs="paused" title="Run to completion without stopping at further events">Finish</button></div>
      </div>${diagram()}
      <section class="sim-timeline">
        <div class="sim-line"><h3>Event list</h3><small class="sim-count"></small><button data-sim="pcap"></button><select id="sim-filter" aria-label="Filter event list"></select></div>
        <div class="sim-list" aria-label="Decisions, latest first"></div>
      </section>
      <section class="dock sim-dock">
        <div class="sim-route">
          <div class="sim-line"><select id="sim-mode" data-needs="idle" aria-label="Traffic type"></select>
          <button data-sim="start" data-needs="idle">Send again</button></div>
          <div class="sim-pair"><select id="sim-src" data-needs="idle" aria-label="Source"></select>${ico("arrow", 14)}<select id="sim-dst" data-needs="idle" aria-label="Destination"></select></div>
          <select id="sim-query" aria-label="Query name" data-needs="idle"></select>
          <div class="sim-result" role="status"></div>
        </div>
        <div class="sim-wire"><div class="sim-line"><h3>Link control</h3><small class="sim-link-state"></small></div>
          <div class="sim-line"><select id="sim-link" aria-label="Cable">${graph.links.map((e, i) => option(String(i), endpoints(e), String(cable))).join("")}</select>
          <button data-sim="link" data-needs="ready"></button></div>
          <details><summary><span id="sim-condition"></span> · Edit</summary>
          <form id="sim-shape" class="sim-line">
            <select id="sim-property" aria-label="Link property"><option value="delay">Delay (ms)</option><option value="rate">Rate (Mbps)</option></select>
            <input id="sim-value" type="number" required step="1" aria-label="Link value">
            <button type="submit" data-needs="ready">Apply</button>
          </form><small>Rate 0 removes the limit. Changes affect new frames.</small></details>
        </div>
        <div class="paneltabs">${["packet", "tables", "console"].map((k) => '<button data-tab="' + k + '">' + k + "</button>").join("")}</div>
        <div class="sim-detail"></div>
      </section></section>`;
    root = view.querySelector(".simulator");
    find("#sim-shape").onsubmit = (event) => {
      event.preventDefault();
      const { a, b } = design.links[cable];
      drive(find("#sim-property").value, {
        a,
        b,
        value: find("#sim-value").valueAsNumber,
      });
    };
    linkSetting();
    root.onclick = click;
    root.onkeydown = (e) => {
      const hit = e.target.closest("[data-pick]");
      if (hit && ["Enter", " "].includes(e.key)) {
        e.preventDefault();
        pick(hit.dataset.pick);
      }
    };
    root.onchange = (e) => {
      const value = e.target.value;
      switch (e.target.id) {
        case "sim-filter":
          filter = value;
          timeline();
          details();
          highlight();
          break;
        case "sim-speed":
          interval = Number(value);
          break;
        case "sim-mode":
          traffic.mode = value;
          route();
          break;
        case "sim-src":
          traffic.source = value;
          route();
          break;
        case "sim-dst":
          traffic.destination = value;
          route();
          break;
        case "sim-query":
          if (value) traffic.query = value;
          else delete traffic.query;
          break;
        case "sim-link":
          pause();
          cable = Number(value);
          linkSetting();
          links();
          break;
        case "sim-property":
          linkSetting();
          break;
        case "sim-device":
          device = value;
          details();
          break;
      }
    };
    route();
    paint();
  }
  return {
    get metrics() {
      return state.metrics;
    },
    pause,
    highlight,
    mount,
    start,
  };
}
