"use strict";
// GUI adapter for the device console. Port selection and edits go through its command parser.
const devicePanel = ((cli) => {
  const hw = cli.hardware;
  const activePort = (n) =>
    Number.isInteger(cli.session(n.id).port)
      ? cli.session(n.id).port
      : n.id[0] === "h"
        ? 0
        : 1;
  function ports(n, graph) {
    const edges = new Map(
      graph.links
        .filter((e) => e.a === n.id || e.b === n.id)
        .map((e) => [e.ports[n.id], e]),
    );
    return cli.portChoices(graph.links, n.id).map((p) => {
      const e = edges.get(p.number);
      const config = e ? cli.portConfig(n, e) : (n.detached?.[p.number] ?? {});
      const state = config.down
        ? "disabled"
        : !e
          ? "free"
          : cli.enabled(e)
            ? "up"
            : "down";
      const remote = e
        ? p.peer + " " + cli.portName(e.ports[p.peer])
        : "Unconnected";
      return { ...p, ...config, remote, state };
    });
  }
  function physical(n, rows, p) {
    const profile = hw.profile(n);
    return `<div class="chassis ${profile}">
      <div class="spread"><b>${hw.types[profile]} · ${n.id}</b><small>${rows.filter((x) => x.peer).length} / ${rows.length} cabled</small></div>
      <div class="jacks">${rows
        .map((x) => {
          const info = esc(
            [x.label, x.state, x.remote, n.descriptions?.[x.number]]
              .filter(Boolean)
              .join(" · "),
          );
          return `<button class="jack ${x.state}" title="${info}" aria-label="${info}" aria-pressed="${x.number === p.number}" data-jack="${x.number}"><i></i>${x.number || x.label}</button>`;
        })
        .join("")}</div></div>
      <small>Choose a jack to configure it. Green is up, amber is down, grey is free.${profile === "r" ? " Enable each new router port in Config or CLI." : ""}</small>
      ${profile === "laptop" ? "<small>Portable chassis · no replaceable PCIe GPU bays.</small>" : n.id[0] === "h" ? partsPanel.render(n) : ""}`;
  }
  function field(label, action, value = "", button = "Set") {
    return `<label>${label}<span class="devicefield"><input maxlength="64" data-value="${action}" value="${esc(value)}"><button data-set="${action}">${button}</button></span></label>`;
  }
  function config(n, rows, p) {
    const sw = n.id[0] === "s",
      host = n.id[0] === "h";
    const vlans = sw
      ? [
          !p.peer || p.peer[0] !== "s"
            ? field("Access VLAN", "access", p.vlan ?? 1)
            : "",
          !p.peer || p.peer[0] === "s"
            ? field("Trunk VLANs", "trunk", p.trunk?.join(",") ?? "")
            : "",
        ].join("")
      : field(
          "IPv4 / prefix",
          "address",
          host ? cli.address(n) : (n.interfaces?.[p.number] ?? ""),
        );
    return `<label>Interface<select id="jack-select">${rows.map((x) => `<option value="${x.number}" ${x === p ? "selected" : ""}>${x.label} · ${x.state} · ${x.remote}</option>`).join("")}</select></label>
      <button data-set="${p.down ? "up" : "down"}">${p.down ? "Enable" : "Shut down"} ${p.label}</button>
      ${field("Port description", "description", n.descriptions?.[p.number] ?? "")}
      ${vlans}
      ${host ? field("Default gateway", "gateway", n.gateway ?? "") : ""}
      ${
        n.id[0] === "r"
          ? `<label>Static route · prefix and next hop<span class="devicefield"><input data-value="route" maxlength="48" placeholder="10.10.2.0/24 10.10.12.2"><button data-set="route">Add</button></span></label>
        ${Object.entries(n.routes || {})
          .map(
            ([prefix, via]) =>
              `<button data-set="unroute" data-prefix="${esc(prefix)}">Remove ${esc(prefix)} via ${esc(via)}</button>`,
          )
          .join("")}`
          : ""
      }
      ${field("Hostname", "name", n.name || n.id)}
      <div class="spread"><small>${n.startup ? "Startup config saved" : "No startup config"}</small>
      ${n.startup ? '<button data-set="restore">Restore startup</button>' : ""}</div>
      <div class="pair"><button data-export="running">Export running</button><button data-export="startup" ${n.startup ? "" : "disabled"}>Export startup</button></div>
      ${n.startup ? (cli.session(n.id).erasePending ? '<div class="pair"><button data-set="confirm">Confirm erase</button><button data-set="cancel">Cancel</button></div>' : '<button data-set="erase">Erase startup</button>') : ""}
      <small>Equivalent lab commands</small><pre class="equivalent">${esc(cli.session(n.id).log.slice(-6).join("\n") || "Changes also appear in CLI.")}</pre>`;
  }
  function attributes(n) {
    const h = n.hardware || {},
      profile = hw.profile(n);
    const number = (title, key, initial) =>
      `<label>${title}<input id="hw-${key}" type="number" min="1" max="${hw.limits[key]}" value="${h[key] ?? initial}"></label>`;
    return `<div class="pair"><label>Floor<input id="hw-floor" maxlength="32" value="${esc(h.floor || "")}"></label>
    <label>Rack<input id="hw-rack" maxlength="32" value="${esc(h.rack || "")}"></label></div>
    ${
      n.id[0] === "h"
        ? `<label>Device profile<select id="hw-profile">${hw.hostProfiles.map((k) => `<option value="${k}" ${profile === k ? "selected" : ""}>${hw.types[k]}</option>`).join("")}</select></label>
      <section class="gpuplan" ${profile !== "laptop" ? "" : "hidden"}>
      <label>Model label (optional)<input id="hw-model" maxlength="64" value="${esc(h.model || "")}"></label>
      <div class="pair">${number("GB per replica", "memory", "")}${number("Replicas", "replicas", 1)}</div>
      <small>Include runtime overhead. Each replica must fit on one card. No inference runs.</small></section>`
        : ""
    }
      <button data-set="attributes" class="primary">Apply attributes</button>
      <small>Project settings stay with the device when you restore its network configuration.</small>`;
  }
  function desktop(n, graph, check) {
    const others = graph.nodes.filter((x) => x.id[0] === "h" && x !== n);
    const model = n.hardware?.model;
    const label = model ? "Check service from" : "Destination";
    return `<div class="pair"><button data-jack="0">IP configuration</button><button data-device="cli">Terminal</button></div>
      ${model ? `<pre class="equivalent">${esc(hw.workload(n))}</pre>` : ""}
      ${
        others.length
          ? `<label>${label}<select id="device-peer">${others.map((x) => `<option value="${x.id}">${esc(x.name || x.id)} · ${cli.address(x)}</option>`).join("")}</select></label>
        <div class="pair"><button data-test="ping">Ping</button><button data-test="http">HTTP GET</button></div>
        <small>${model ? "Inbound from the selected client. Placement and connectivity are independent." : "Outbound from this device."} Virtual lab only.</small>`
          : "<small>Add another host to test a path.</small>"
      }
      ${check ? `<pre role="status" class="equivalent">${esc(check)}</pre>` : ""}`;
  }
  function render(n, graph, terminal, expanded, check) {
    const state = cli.openSession(n),
      tab = state.tab || "physical";
    const tabs = {
      physical: "Physical",
      config: "Config",
      cli: "CLI",
      ...(n.id[0] === "h" && { desktop: "Desktop" }),
      attributes: "Attributes",
    };
    const rows = ports(n, graph),
      p = rows.find((x) => x.number === activePort(n));
    const content = {
      physical: () => physical(n, rows, p),
      config: () => config(n, rows, p),
      cli: terminal,
      attributes: () => attributes(n),
      desktop: () => desktop(n, graph, check),
    };
    return `<div class="device-tabs">${Object.entries(tabs)
      .map(
        ([id, t]) =>
          `<button aria-pressed="${tab === id}" data-device="${id}">${t}</button>`,
      )
      .join("")}</div>
     ${tab !== "cli" ? `<button data-do="expand">${expanded ? "Show canvas" : "Expand device"}</button>` : ""}
     <small id="device-notice" role="status">${esc(state.notice || "")}</small>
     ${content[tab]()}`;
  }
  function commands(action, p, value) {
    const global = ["configure terminal"];
    if (action === "restore") return ["reload"];
    if (action === "erase") return ["erase startup-config"];
    if (action === "confirm" || action === "cancel") return [action];
    if (action === "name") return [...global, "hostname " + value];
    if (action === "route" || action === "unroute")
      return [
        ...global,
        (action === "route" ? "" : "no ") + "ip route " + value,
      ];
    if (action === "gateway")
      return [
        ...global,
        value ? "ip default-gateway " + value : "no ip default-gateway",
      ];
    const select = [...global, "interface " + cli.portName(p)];
    if (action === "select") return select;
    const cmds = {
      down: "shutdown",
      description: value ? "description " + value : "no description",
      up: "no shutdown",
      access: "switchport access vlan " + value,
      trunk: value
        ? "switchport trunk allowed vlan " + value
        : "switchport mode access",
      address: value ? "ip address " + value : "no ip address",
    };
    if (!Object.hasOwn(cmds, action)) throw Error("Unknown interface action.");
    return [...select, cmds[action]];
  }
  function readAttributes(n) {
    const profile = $("#hw-profile")?.value ?? n.id[0];
    const raw = {
      profile,
      floor: $("#hw-floor").value.trim(),
      rack: $("#hw-rack").value.trim(),
    };
    if (
      profile !== hw.profile(n) &&
      (n.hardware?.boards?.length || n.hardware?.model)
    )
      throw Error(
        "Remove boards and clear the model before changing profiles.",
      );
    if (n.id[0] === "h" && profile !== "laptop") {
      if (profile === hw.profile(n) && n.hardware)
        Object.assign(raw, {
          boards: n.hardware.boards,
          chassis: n.hardware.chassis,
          psu: n.hardware.psu,
        });
      raw.model = $("#hw-model").value.trim();
      for (const k of Object.keys(hw.limits))
        if (raw.model) raw[k] = $("#hw-" + k).valueAsNumber;
    }
    return hw.settings(n.id, raw);
  }
  function bind(n, { nodes, show, change, submit, test, bindPlacement }) {
    const root = $(".inspector");
    if (!root || !n) return;
    const state = cli.session(n.id);
    if ($("#hw-profile"))
      $("#hw-profile").onchange = (e) =>
        ($(".gpuplan").hidden = e.target.value === "laptop");
    if ($("#parts")) partsPanel.bind(n, nodes, change, bindPlacement);
    function select(p) {
      state.tab = "config";
      submit(commands("select", p));
    }
    if ($("#jack-select"))
      $("#jack-select").onchange = (e) => select(+e.target.value);
    root.onclick = (e) => {
      const b = e.target.closest("button");
      if (!b) return;
      const { device, jack, set, test: kind } = b.dataset;
      if (device) {
        state.tab = device;
        state.notice = "";
        show();
        if (device === "cli") $("#line")?.focus();
        else
          $('button[data-device="' + device + '"]')?.focus({
            preventScroll: true,
          });
      }
      if (jack !== undefined) select(+jack);
      if (b.dataset.export) {
        const which = b.dataset.export;
        const config = submit(["show " + which + "-config"]);
        if (config)
          download(
            n.id + "-" + which + ".txt",
            new Blob([config + "\n"], { type: "text/plain" }),
          );
        return;
      }
      if (kind) test(kind, $("#device-peer").value);
      if (set === "attributes") {
        try {
          const attributes = readAttributes(n);
          state.notice = "Attributes updated.";
          state.tab = attributes.hardware.model ? "desktop" : "physical";
          change(() => Object.assign(n, attributes), n.id);
        } catch (error) {
          $("#device-notice").textContent = error.message;
        }
      } else if (set)
        submit(
          commands(
            set,
            activePort(n),
            b.dataset.prefix ??
              root.querySelector('[data-value="' + set + '"]')?.value.trim(),
          ),
        );
    };
  }
  return { ports, commands, render, bind };
})(typeof module !== "undefined" ? require("./terminal.js") : nodeConsole);
if (typeof module !== "undefined") module.exports = devicePanel;
