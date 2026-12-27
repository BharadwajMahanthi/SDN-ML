"use strict";
// This console edits a lab design. Only normalized configuration reaches Rust.
const nodeConsole = (() => {
  const sessions = new Map();
  const address = (n) => n.cidr || "10.0.0." + n.id.slice(1) + "/24";
  const enabled = (e) => e.up && !e.disabled?.length;
  const other = (e, id) => (e.a === id ? e.b : e.a);
  const localLinks = (graph, id) =>
    graph.links.filter((e) => e.a === id || e.b === id);
  const validId = (id) =>
    typeof id === "string" && /^[hs]([1-9]|[12]\d|3[0-2])$/.test(id);
  const ipOf = (n) => address(n).split("/")[0];
  const addressInUse = (n, nodes) =>
    nodes.some((x) => x.id !== n.id && x.id[0] === "h" && ipOf(x) === ipOf(n));
  function validateIdentity(n, nodes) {
    if (
      n.name !== undefined &&
      (typeof n.name !== "string" ||
        !/^[a-zA-Z][a-zA-Z0-9-]{0,23}$/.test(n.name) ||
        (validId(n.name) && n.name !== n.id) ||
        nodes.some((x) => x.id !== n.id && x.name === n.name))
    ) {
      throw Error(
        "Choose a unique hostname of 1–24 letters, digits or hyphens. Device IDs are reserved.",
      );
    }
    if (n.id[0] === "h" && addressInUse(n, nodes))
      throw Error("Duplicate IPv4 address.");
  }
  function nextDevice(kind, nodes) {
    const id = Array.from({ length: 32 }, (_, i) => kind + (i + 1)).find(
      (k) => !nodes.some((n) => n.id === k),
    );
    if (!id) return null;
    const device = { id };
    if (kind === "h" && addressInUse(device, nodes)) {
      // At most 31 other hosts occupy this /24. Pick the first free lab address.
      device.cidr = Array.from({ length: 32 }, (_, i) =>
        address({ id: "h" + (i + 1) }),
      ).find((cidr) => !addressInUse({ id, cidr }, nodes));
    }
    return device;
  }
  function parseAddress(words) {
    const [raw, mask] = words;
    let [ip, len] = raw.split("/");
    const octets = (x) =>
      x.split(".").length === 4 &&
      x
        .split(".")
        .every((o) => /^(0|[1-9]\d{0,2})$/.test(o) && Number(o) < 256);
    if (words.length === 2 && raw === ip && octets(mask)) {
      const bits = mask
        .split(".")
        .map((o) => Number(o).toString(2).padStart(8, "0"))
        .join("");
      if (!/^1+0*$/.test(bits)) throw Error("Expected a contiguous netmask.");
      len = String(bits.indexOf("0") < 0 ? 32 : bits.indexOf("0"));
    } else if (words.length !== 1 || raw !== ip + "/" + len)
      throw Error("Use ip address IPv4/prefix or IPv4 netmask.");
    if (!octets(ip) || !/^([1-9]|[12]\d|3[0-2])$/.test(len))
      throw Error("Expected IPv4 with prefix 1–32.");
    const num = ip.split(".").reduce((v, x) => v * 256 + Number(x), 0),
      span = 2 ** (32 - Number(len));
    if (
      !num ||
      num === 4294967295 ||
      ip.startsWith("127.") ||
      (+ip.split(".")[0] >= 224 && +ip.split(".")[0] <= 239) ||
      (span > 2 && (num % span === 0 || num % span === span - 1))
    )
      throw Error("Choose a unicast host address.");
    return ip + "/" + len;
  }
  function vlanId(raw) {
    if (!/^[1-9]\d{0,3}$/.test(String(raw)) || Number(raw) > 4094)
      throw Error("Use a VLAN from 1 to 4094.");
    return Number(raw);
  }
  function vlanList(raw) {
    const ids = raw.split(",").map(vlanId);
    if (ids.length > 64 || new Set(ids).size !== ids.length)
      throw Error("Use 1–64 different VLANs.");
    return ids.sort((a, b) => a - b);
  }
  function gateway(raw) {
    if (typeof raw !== "string") throw Error("Use an IPv4 gateway.");
    return parseAddress([raw + "/32"]).split("/")[0];
  }
  function deviceSettings(n) {
    if (n.id[0] === "h") {
      if (n.svis !== undefined || n.routing !== undefined)
        throw Error("Switch settings on a host.");
      return n.gateway === undefined ? {} : { gateway: gateway(n.gateway) };
    }
    if (
      n.gateway !== undefined ||
      (n.routing !== undefined && typeof n.routing !== "boolean")
    )
      throw Error("Invalid routing settings.");
    const svis = {};
    if (n.svis !== undefined) {
      if (
        !n.svis ||
        typeof n.svis !== "object" ||
        Array.isArray(n.svis) ||
        Object.keys(n.svis).length > 64
      )
        throw Error("Invalid VLAN interfaces.");
      for (const [raw, ip] of Object.entries(n.svis)) {
        if (typeof ip !== "string") throw Error("Invalid VLAN address.");
        svis[vlanId(raw)] = parseAddress([ip]);
      }
    }
    return { svis, routing: n.routing === true };
  }
  function linkSettings(e) {
    const access = e.a.startsWith("h") || e.b.startsWith("h");
    if (access) {
      if (
        e.trunks !== undefined ||
        (e.vlan !== undefined && !Number.isInteger(e.vlan))
      )
        throw Error("Invalid access link.");
      return { vlan: vlanId(e.vlan === undefined ? 1 : e.vlan) };
    }
    if (e.vlan !== undefined)
      throw Error("Use a tagged trunk between switches.");
    const trunks = {};
    if (e.trunks !== undefined) {
      if (!e.trunks || typeof e.trunks !== "object" || Array.isArray(e.trunks))
        throw Error("Invalid trunk.");
      for (const [id, list] of Object.entries(e.trunks)) {
        if (
          ![e.a, e.b].includes(id) ||
          !Array.isArray(list) ||
          !list.every(Number.isInteger)
        )
          throw Error("Invalid trunk.");
        trunks[id] = vlanList(list.join(","));
      }
    }
    return { trunks };
  }
  function network(graph, tap) {
    const result = { access: {}, trunks: {}, svis: {}, gateways: {}, tap };
    for (const n of graph.nodes) {
      const config = deviceSettings(n);
      if (config.gateway) result.gateways[n.id] = config.gateway;
      if (config.routing)
        for (const [v, addr] of Object.entries(config.svis))
          result.svis[n.id + "." + v] = addr;
    }
    for (const e of graph.links) {
      const { vlan, trunks } = linkSettings(e);
      if (vlan) result.access[e.a.startsWith("h") ? e.a : e.b] = vlan;
      else
        for (const [sw, ids] of Object.entries(trunks))
          result.trunks[sw + "-" + other(e, sw)] = ids;
    }
    return result;
  }
  function membership(e, id) {
    return e.trunks?.[id]
      ? "trunk allowed " + e.trunks[id].join(",")
      : "access vlan " + (e.vlan || 1);
  }
  function session(id) {
    if (!sessions.has(id)) sessions.set(id, { mode: "", port: null, log: [] });
    return sessions.get(id);
  }
  function prompt(n) {
    const { mode, port } = session(n.id);
    return (
      (n.name || n.id) + (port ? "(config-if)" : mode ? "(config)" : "") + "#"
    );
  }
  function log(id, line) {
    const state = session(id);
    state.log.push(line);
    if (state.log.length > 64) state.log.shift();
  }
  function execute(n, text, { graph, edit, traffic, metrics }) {
    const id = n.id,
      host = id.startsWith("h"),
      ports = localLinks(graph, id),
      state = session(id);
    const args = text.trim().split(/\s+/),
      cmd = args.join(" ").toLowerCase();
    const link = ports.find((e) => other(e, id) === state.port);
    const portName = (e) => (host ? "eth0" : other(e, id));
    if (cmd === "help" || cmd === "?")
      return [
        "show running-config | show interfaces | show counters",
        host
          ? "ping <host or IP> | udp <host> [port] | tcp <host> [port]"
          : "show mac address-table | show vlan brief | show interfaces trunk | show ip route",
        "configure terminal | hostname <name>",
        host
          ? "interface eth0 | ip address <IPv4/prefix> | ip default-gateway <IPv4>"
          : "interface <peer> | switchport access vlan <id> | switchport trunk allowed vlan 10,20\ninterface vlan <id> | ip address <IPv4/prefix> | ip routing | no ip routing",
        "shutdown | no shutdown | delay <ms> | rate <Mbps>",
        "exit | end | clear",
      ].join("\n");
    if (!host && ["show vlan brief", "show interfaces trunk"].includes(cmd)) {
      return (
        ports
          .filter((e) => cmd === "show vlan brief" || e.trunks?.[id])
          .map((e) => portName(e) + " · " + membership(e, id))
          .join("\n") || "No matching ports."
      );
    }
    if (cmd === "show ip route") {
      if (host)
        return [
          address(n) + " connected",
          n.gateway ? "default via " + n.gateway : "No default gateway",
        ].join("\n");
      if (!n.routing) return "IP routing disabled.";
      return (
        Object.entries(n.svis || {})
          .map(([v, ip]) => "Connected via Vlan" + v + " · " + ip)
          .join("\n") || "No connected routes."
      );
    }
    if (cmd === "clear") {
      state.log = [];
      return "";
    }
    if (
      cmd === "show running-config" ||
      cmd === "show interfaces" ||
      cmd === "show counters"
    ) {
      if (cmd === "show counters" && !metrics)
        throw Error("No run for this configuration.");
      const lines =
        cmd === "show running-config" ? ["hostname " + (n.name || id)] : [];
      if (host) {
        lines.push("eth0 · " + address(n));
        if (n.gateway) lines.push("ip default-gateway " + n.gateway);
      } else {
        lines.push(n.routing ? "ip routing" : "no ip routing");
        for (const [v, addr] of Object.entries(n.svis || {}))
          lines.push("interface vlan " + v + " · " + addr);
      }
      for (const e of ports) {
        const peer = other(e, id),
          c = metrics?.links.find(
            (l) => (l.a === id && l.b === peer) || (l.a === peer && l.b === id),
          );
        lines.push(
          `interface ${portName(e)} → ${peer} · ${enabled(e) ? "up" : "down"}${e.disabled?.includes(id) ? " (admin)" : ""}`,
        );
        if (!host) lines.push(" " + membership(e, id));
        if (cmd === "show counters")
          lines.push(
            c
              ? ` ${c.admitted} admitted, ${c.dropped} dropped (both directions)`
              : " counters unavailable",
          );
        else
          lines.push(
            ` delay ${e.delay} ms · ${e.rate ? e.rate + " Mbps" : "unlimited"}`,
          );
      }
      return lines.join("\n") || "No attached interfaces.";
    }
    if (!host && cmd === "show mac address-table") {
      if (!metrics) throw Error("Run traffic to read learned entries.");
      return (
        metrics.learned
          .filter((item) => item.switch === id)
          .map((m) => "VLAN " + (m.vlan || 1) + " · " + m.mac + " → " + m.peer)
          .join("\n") || "No learned addresses in the last run."
      );
    }
    if (cmd === "end" || cmd === "exit") {
      if (cmd === "end" || !state.port) state.mode = "";
      state.port = null;
      return "";
    }
    if (cmd === "configure terminal" || cmd === "conf t") {
      state.mode = "config";
      state.port = null;
      return "Changes apply on the next run.";
    }
    if (host && /^(ping|tcp|udp) /.test(cmd)) {
      const [, dest, custom] = args,
        kind = args[0].toLowerCase();
      if (
        args.length > 3 ||
        (kind === "ping" && custom) ||
        (custom &&
          (!/^\d{1,5}$/.test(custom) || +custom < 1 || +custom > 65535))
      )
        throw Error("Choose a host and optional TCP/UDP port 1–65535.");
      const target = graph.nodes.find(
        (x) =>
          x.id[0] === "h" &&
          (x.id === dest || x.name === dest || ipOf(x) === dest),
      );
      if (!target || target.id === id)
        throw Error("Choose another host in this topology.");
      return traffic(kind, id, target.id, custom ? +custom : undefined);
    }
    if (!state.mode)
      throw Error("Unknown command. Enter help or configure terminal.");
    if (cmd.startsWith("hostname ") && args.length === 2) {
      const name = args[1];
      validateIdentity({ ...n, name }, graph.nodes);
      edit(() => (n.name = name));
      return "";
    }
    if (host && cmd.startsWith("ip default-gateway ") && args.length === 3) {
      const ip = gateway(args[2]);
      edit(() => (n.gateway = ip));
      return "Default via " + ip;
    }
    if (host && cmd === "no ip default-gateway") {
      edit(() => delete n.gateway);
      return "";
    }
    if (!host && (cmd === "ip routing" || cmd === "no ip routing")) {
      edit(() => (n.routing = cmd === "ip routing"));
      return n.routing
        ? "Routing configured for addressed VLAN interfaces."
        : "IP routing disabled.";
    }
    if (!host && cmd.startsWith("interface vlan ") && args.length === 3) {
      state.port = "vlan" + vlanId(args[2]);
      return "Set ip address, then enable ip routing.";
    }
    if (!host && state.port?.startsWith("vlan")) {
      const v = state.port.slice(4);
      if (cmd === "no ip address") {
        edit(() => {
          if (n.svis) delete n.svis[v];
        });
        return "";
      }
      if (!cmd.startsWith("ip address "))
        throw Error("Use ip address, no ip address or exit.");
      const cidr = parseAddress(args.slice(2));
      if (!n.svis?.[v] && Object.keys(n.svis || {}).length >= 64)
        throw Error("VLAN interface limit reached.");
      edit(() => {
        (n.svis ??= {})[v] = cidr;
      });
      return "Vlan" + v + " · " + cidr;
    }
    if (cmd.startsWith("interface ") && args.length === 2) {
      const e = ports.find((e) => portName(e) === args[1]);
      if (!e) throw Error("Unknown port. Use show interfaces.");
      state.port = other(e, id);
      return "";
    }
    if (!link) throw Error("Select an attached interface first.");
    if (!host && cmd.startsWith("switchport ")) {
      const peer = other(link, id);
      if (cmd === "switchport mode access") {
        edit(() => {
          if (link.trunks) delete link.trunks[id];
        });
      } else if (
        peer.startsWith("h") &&
        cmd.startsWith("switchport access vlan ") &&
        args.length === 4
      ) {
        const vlan = vlanId(args[3]);
        edit(() => (link.vlan = vlan));
      } else if (
        peer.startsWith("s") &&
        (cmd === "switchport mode trunk" ||
          (cmd.startsWith("switchport trunk allowed vlan ") &&
            args.length === 5))
      ) {
        const allowed =
          args.length === 5 ? vlanList(args[4]) : link.trunks?.[id] || [1];
        edit(() => {
          (link.trunks ??= {})[id] = allowed;
        });
      } else
        throw Error(
          "Access VLANs require a host port. Trunks require a switch peer.",
        );
      return membership(link, id);
    }
    if (host && cmd.startsWith("ip address ")) {
      const cidr = parseAddress(args.slice(2));
      validateIdentity({ ...n, cidr }, graph.nodes);
      edit(() => (n.cidr = cidr));
      return cidr;
    }
    if (cmd === "shutdown" || cmd === "no shutdown") {
      const disabled = new Set(link.disabled || []);
      if (cmd === "shutdown") disabled.add(id);
      else disabled.delete(id);
      edit(() => (link.disabled = [...disabled]));
      return enabled(link) ? "Link up" : "Link down";
    }
    if (/^(delay|rate) \d+$/.test(cmd)) {
      const k = args[0].toLowerCase(),
        v = Number(args[1]);
      if (k === "delay" ? v < 1 || v > 10 : v > 1000)
        throw Error("Delay 1–10 ms. Rate 0–1000 Mbps.");
      edit(() => (link[k] = v));
      return "";
    }
    throw Error("Unsupported command. Enter help.");
  }
  return {
    address,
    validId,
    validateIdentity,
    nextDevice,
    enabled,
    parseAddress,
    deviceSettings,
    linkSettings,
    network,
    vlanId,
    vlanList,
    execute,
    log,
    prompt,
    session,
    reset: () => sessions.clear(),
  };
})();
if (typeof module !== "undefined") module.exports = nodeConsole;
