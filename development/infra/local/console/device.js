"use strict";
// GUI adapter for the device console. Port selection and edits go through its command parser.
const devicePanel = ((cli) => {
  const hw = cli.hardware;
  function selectedJack(n, rows) {
    const state = cli.session(n.id);
    const number = Number.isInteger(state.port) ? state.port : state.jack;
    return rows.find((x) => x.number === number) || rows[0];
  }
  function ports(n, graph) {
    const edges = new Map(
      graph.links
        .filter((e) => e.a === n.id || e.b === n.id)
        .map((e) => [e.ports[n.id], e]),
    );
    return cli.portChoices(graph.links, n.id, n).map((p) => {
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
  function chassisPicker(n) {
    if (!hw.catalog().networkChassis) return "";
    const options = Object.entries(hw.catalog().networkChassis)
      .filter(([, spec]) => spec.profile === n.id[0])
      .map(
        ([id, spec]) =>
          `<option value="${id}" ${n.hardware?.chassis === id ? "selected" : ""}>${esc(spec.label)} · ${spec.ports} ports</option>`,
      );
    return `<label>Network chassis<span class="devicefield">
      <select id="network-chassis"><option value="">Standard lab chassis</option>${options.join("")}</select>
      <button data-set="chassis">Apply</button></span></label>`;
  }
  function physical(n, rows, p) {
    const profile = hw.profile(n);
    return `${n.id[0] === "h" ? "" : chassisPicker(n)}<div class="chassis ${profile}">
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
  function vlanRouting(n) {
    const interfaces = Object.entries(n.svis || {});
    return `<section class="config-group">
      <div class="spread"><h4>VLAN interfaces</h4><button data-set="${n.routing ? "norouting" : "routing"}">${n.routing ? "Disable" : "Enable"} IP routing</button></div>
      <small>${n.routing ? "Routing enabled" : "Routing disabled"} · Use these IPs as gateways for their VLANs.</small>
      ${interfaces.map(([id, ip]) => `<div class="spread"><span>VLAN ${esc(id)} · ${esc(ip)}</span><button data-set="unsvi" data-prefix="${esc(id)}" aria-label="Remove VLAN ${esc(id)} address">Remove</button></div>`).join("")}
      <div class="svi-entry"><label>VLAN<input id="svi-vlan" type="number" min="1" max="4094" placeholder="10"></label>
      <label>IPv4 / prefix<input id="svi-address" maxlength="18" placeholder="10.10.0.1/24"></label></div>
      <button data-set="svi">Set VLAN interface</button>
    </section>`;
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
    return `<div class="device-config"><section class="config-group">
      <h4>${host ? "Network adapter" : "Interfaces"}</h4>
      <label>Interface<select id="jack-select">${rows.map((x) => `<option value="${x.number}" ${x === p ? "selected" : ""}>${x.label} · ${x.state} · ${x.remote}</option>`).join("")}</select></label>
      ${host ? "" : `<div class="interface-list">${rows.map((x) => `<button data-jack="${x.number}" aria-pressed="${x === p}"><b>${x.label}</b><span>${x.state}</span><small>${esc(n.descriptions?.[x.number] || x.remote)}</small></button>`).join("")}</div>`}
      <button data-set="${p.down ? "up" : "down"}">${p.down ? "Enable" : "Shut down"} ${p.label}</button>
      ${field("Port description", "description", n.descriptions?.[p.number] ?? "")}
      ${vlans}
      ${host ? field("Default gateway", "gateway", n.gateway ?? "") : ""}
      </section>
      <div class="config-stack">
      ${sw ? vlanRouting(n) : ""}
      ${
        n.id[0] === "r"
          ? `<section class="config-group"><h4>Routing</h4><label>Static route · prefix and next hop<span class="devicefield"><input data-value="route" maxlength="48" placeholder="10.10.2.0/24 10.10.12.2"><button data-set="route">Add</button></span></label>
        ${Object.entries(n.routes || {})
          .map(
            ([prefix, via]) =>
              `<button data-set="unroute" data-prefix="${esc(prefix)}">Remove ${esc(prefix)} via ${esc(via)}</button>`,
          )
          .join("")}</section>`
          : ""
      }
      <section class="config-group"><h4>Global settings</h4>
      ${field("Hostname", "name", n.name || n.id)}
      <button data-do="store">Save running config to startup</button>
      <div class="spread"><small>${n.startup ? "Startup config saved" : "No startup config"}</small>
      ${n.startup ? '<button data-set="restore">Restore startup</button>' : ""}</div>
      <div class="pair"><button data-export="running">Export running</button><button data-export="startup" ${n.startup ? "" : "disabled"}>Export startup</button></div>
      ${n.startup ? (cli.session(n.id).erasePending ? '<div class="pair"><button data-set="confirm">Confirm erase</button><button data-set="cancel">Cancel</button></div>' : '<button data-set="erase">Erase startup</button>') : ""}
      </section></div></div>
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
      p = selectedJack(n, rows);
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
    if (action === "routing" || action === "norouting")
      return [...global, action === "routing" ? "ip routing" : "no ip routing"];
    if (action === "svi" || action === "unsvi")
      return [
        ...global,
        "interface vlan " + p,
        action === "svi" ? "ip address " + value : "no ip address",
      ];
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
    if (n.id[0] !== "h" && n.hardware?.chassis)
      raw.chassis = n.hardware.chassis;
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
  function bind(
    n,
    { nodes, links, show, change, submit, test, bindPlacement },
  ) {
    const root = $(".inspector");
    if (!root || !n) return;
    const state = cli.session(n.id);
    if ($("#jack-select")) {
      state.jack = Number($("#jack-select").value);
      const selected = root.querySelector(
        '.interface-list [aria-pressed="true"]',
      );
      if (selected) {
        const list = selected.parentElement;
        list.scrollTop =
          selected.offsetTop -
          list.offsetTop -
          (list.clientHeight - selected.offsetHeight) / 2;
      }
    }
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
      if (set === "svi") {
        return submit(
          commands(set, $("#svi-vlan").value, $("#svi-address").value.trim()),
        );
      }
      if (set === "unsvi") return submit(commands(set, b.dataset.prefix));
      if (set === "chassis") {
        try {
          const next = cli.resizeChassis(n, links, $("#network-chassis").value);
          state.port = null;
          state.notice = "Chassis applied.";
          change(() => Object.assign(n, next), n.id);
        } catch (error) {
          $("#device-notice").textContent = error.message;
        }
        return;
      }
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
            state.jack,
            b.dataset.prefix ??
              root.querySelector('[data-value="' + set + '"]')?.value.trim(),
          ),
        );
    };
  }
  return { ports, commands, render, bind, selectedJack };
})(typeof module !== "undefined" ? require("./terminal.js") : nodeConsole);
if (typeof module !== "undefined") module.exports = devicePanel;
