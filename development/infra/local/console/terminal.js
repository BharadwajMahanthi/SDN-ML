"use strict";
// This console edits a lab design. Only normalized configuration reaches Rust.
const nodeConsole = ((hardware) => {
  const sessions = new Map();
  const address = (n) => n.cidr || "10.0.0." + n.id.slice(1) + "/24";
  const enabled = (e) => e.up && !e.disabled?.length;
  const routerLink = (e) => e?.a.startsWith("r") && e.b.startsWith("r");
  function setTunnel(link, on) {
    if (!routerLink(link) || typeof on !== "boolean")
      throw Error("WireGuard requires a cable between two lab routers.");
    link.tunnel = on;
  }
  const other = (e, id) => (e.a === id ? e.b : e.a);
  const localLinks = (graph, id) =>
    graph.links.filter((e) => e.a === id || e.b === id);
  const validId = (id) =>
    typeof id === "string" && /^[hsr]([1-9]|[12]\d|3[0-2])$/.test(id);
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
    // New interactive routers ship shut. Imported projects and declared topologies keep their own state.
    if (kind === "r")
      device.detached = Object.fromEntries(
        numbers(id).map((p) => [p, { down: true }]),
      );
    if (kind === "h" && addressInUse(device, nodes)) {
      // At most 31 other hosts occupy this /24. Pick the first free lab address.
      device.cidr = Array.from({ length: 32 }, (_, i) =>
        address({ id: "h" + (i + 1) }),
      ).find((cidr) => !addressInUse({ id, cidr }, nodes));
    }
    return device;
  }
  const portName = (number) => (number === 0 ? "eth0" : "Gi0/" + number);
  const numbers = (id, n) =>
    id[0] === "h"
      ? [0]
      : Array.from(
          {
            length: n?.hardware?.chassis
              ? hardware.networkChassis(n.hardware).ports
              : id[0] === "r"
                ? 8
                : 63,
          },
          (_, i) => i + 1,
        );
  // Check both configurations. A reload must never bring a removed jack back.
  function validateChassis(n, links) {
    if (n.id[0] === "h") return;
    const available = numbers(n.id, n);
    const used = [
      ...links
        .filter((e) => e.a === n.id || e.b === n.id)
        .map((e) => e.ports[n.id]),
      ...[
        n.detached,
        n.interfaces,
        n.descriptions,
        n.startup?.ports,
        n.startup?.interfaces,
        n.startup?.descriptions,
      ].flatMap((rows) => Object.keys(rows || {}).map(Number)),
    ];
    const missing = used.find((p) => !available.includes(p));
    if (missing !== undefined)
      throw Error(
        portName(missing) +
          " is cabled or configured outside this chassis. Check startup config too.",
      );
  }
  function resizeChassis(n, links, key) {
    if (n.id[0] === "h") throw Error("Choose a router or switch.");
    const { chassis, ...attrs } = n.hardware || { profile: n.id[0] };
    const update = hardware.settings(
      n.id,
      key ? { ...attrs, chassis: key } : attrs,
    );
    const next = { ...n, ...update, detached: { ...n.detached } };
    if (n.id[0] === "r") {
      const old = numbers(n.id, n),
        now = numbers(n.id, next);
      for (const p of old) {
        // Fresh router jacks are administratively down, even before a cable exists.
        const row = next.detached[p];
        if (!now.includes(p) && row?.down && Object.keys(row).length === 1)
          delete next.detached[p];
      }
      for (const p of now)
        if (!old.includes(p)) next.detached[p] = { down: true };
    }
    validateChassis(next, links);
    return { ...update, detached: next.detached };
  }
  function checkPort(id, raw) {
    const port = Number(raw);
    if (!numbers(id).includes(port) || String(port) !== raw)
      throw Error("Invalid interface on " + id + ".");
    return port;
  }
  function portChoices(links, id, n) {
    const used = new Map(
      links
        .filter((e) => e.a === id || e.b === id)
        .map((e) => [e.ports[id], other(e, id)]),
    );
    return numbers(id, n).map((number) => ({
      number,
      label: portName(number),
      peer: used.get(number),
    }));
  }
  // Legacy files had peer names only. Allocate once, without moving any explicit endpoint.
  function assignPorts(links) {
    const seen = new Set();
    for (const e of links) {
      if (e.ports === undefined) continue;
      if (
        !e.ports ||
        typeof e.ports !== "object" ||
        Array.isArray(e.ports) ||
        Object.keys(e.ports).length !== 2
      )
        throw Error("Supply both ports.");
      for (const id of [e.a, e.b]) {
        const p = e.ports[id],
          key = id + "." + p;
        if (!numbers(id).includes(p) || seen.has(key))
          throw Error("Invalid or occupied port on " + id + ".");
        seen.add(key);
      }
    }
    for (const e of links) {
      if (e.ports !== undefined) continue;
      e.ports = {};
      for (const id of [e.a, e.b]) {
        const p = numbers(id).find((p) => !seen.has(id + "." + p));
        if (p === undefined) throw Error("No free ports on " + id + ".");
        e.ports[id] = p;
        seen.add(id + "." + p);
      }
    }
    return links;
  }
  const ipNumber = (ip) =>
    ip.split(".").reduce((v, x) => v * 256 + Number(x), 0);
  function subnet(cidr) {
    const [ip, len] = cidr.split("/"),
      span = 2 ** (32 - Number(len)),
      num = ipNumber(ip);
    const base = num - (num % span);
    return (
      [24, 16, 8, 0].map((bits) => (base >>> bits) & 255).join(".") + "/" + len
    );
  }
  function parseAddress(words, route = false) {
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
      if (!/^1*0*$/.test(bits)) throw Error("Expected a contiguous netmask.");
      len = String(bits.indexOf("0") < 0 ? 32 : bits.indexOf("0"));
    } else if (words.length !== 1 || raw !== ip + "/" + len)
      throw Error("Use ip address IPv4/prefix or IPv4 netmask.");
    if (
      !octets(ip) ||
      (!(route && len === "0") && !/^([1-9]|[12]\d|3[0-2])$/.test(len))
    )
      throw Error("Expected IPv4 with prefix 1–32.");
    if (route) {
      const prefix = ip + "/" + len;
      if (subnet(prefix) !== prefix)
        throw Error("Expected a network prefix without host bits.");
      return prefix;
    }
    const num = ipNumber(ip),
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
  function entries(obj, limit) {
    if (obj === undefined) return [];
    if (
      !obj ||
      typeof obj !== "object" ||
      Array.isArray(obj) ||
      Object.keys(obj).length > limit
    )
      throw Error("Invalid configuration size or type.");
    return Object.entries(obj);
  }
  function routerSettings(n) {
    if (
      n.svis !== undefined ||
      n.gateway !== undefined ||
      n.cidr !== undefined ||
      n.routing !== undefined
    )
      throw Error("Invalid router settings.");
    const interfaces = {},
      routes = {};
    for (const [port, value] of entries(n.interfaces, 8)) {
      if (typeof value !== "string") throw Error("Invalid interface address.");
      interfaces[checkPort(n.id, port)] = parseAddress([value]);
    }
    for (const [dest, via] of entries(n.routes, 128))
      routes[parseAddress([dest], true)] = gateway(via);
    return { interfaces, routes };
  }
  function description(value) {
    if (
      typeof value !== "string" ||
      !/^[A-Za-z0-9 ._:/()-]{1,64}$/.test(value) ||
      !value.trim() ||
      value !== value.trim()
    )
      throw Error(
        "Use 1–64 letters, numbers, spaces or . _ : / ( ) - for a port description.",
      );
    return value;
  }
  function deviceSettings(n) {
    const result = addressSettings(n);
    for (const [port, value] of entries(n.descriptions, numbers(n.id).length))
      (result.descriptions ??= {})[checkPort(n.id, port)] = description(value);
    return result;
  }
  function addressSettings(n) {
    if (n.id[0] === "r") return routerSettings(n);
    if (n.interfaces !== undefined || n.routes !== undefined)
      throw Error("Router settings on another device.");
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
    const access = e.a[0] !== "s" || e.b[0] !== "s";
    if (e.a[0] !== "s" && e.b[0] !== "s") {
      if (e.vlan !== undefined || e.trunks !== undefined)
        throw Error("Routed links do not carry VLAN settings.");
      return {};
    }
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
  // A detached address stays in the project, but is not a traffic endpoint.
  function routerPorts(graph) {
    return graph.nodes
      .filter((n) => n.id[0] === "r")
      .flatMap((n) => {
        const { interfaces } = routerSettings(n);
        return localLinks(graph, n.id).flatMap((e) => {
          const port = e.ports[n.id],
            cidr = interfaces[port];
          return cidr ? [{ id: n.id, port, cidr, ip: cidr.split("/")[0] }] : [];
        });
      });
  }
  function network(graph, tap) {
    const result = { access: {}, trunks: {}, svis: {}, gateways: {}, tap };
    for (const { id, port, cidr } of routerPorts(graph))
      (result.interfaces ??= {})[id + "." + port] = cidr;
    for (const n of graph.nodes) {
      validateChassis(n, graph.links);
      const config = deviceSettings(n);
      if (n.id[0] === "r") {
        for (const [prefix, via] of Object.entries(config.routes))
          (result.routes ??= {})[n.id + "=" + prefix] = via;
      }
      if (config.gateway) result.gateways[n.id] = config.gateway;
      if (config.routing)
        for (const [v, addr] of Object.entries(config.svis))
          result.svis[n.id + "." + v] = addr;
    }
    for (const e of graph.links) {
      const { vlan, trunks } = linkSettings(e);
      if (vlan) {
        const sw = e.a[0] === "s" ? e.a : e.b,
          peer = other(e, sw);
        result.access[peer[0] === "h" ? peer : sw + "-" + peer] = vlan;
      } else if (trunks)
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
  // Only device-owned settings enter startup. Cable and session state stay outside.
  function savedSettings(id, raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw))
      throw Error("Invalid startup configuration.");
    const config = { ...deviceSettings({ ...raw, id }), ports: {} };
    if (raw.name !== undefined) {
      validateIdentity({ id, name: raw.name }, []);
      config.name = raw.name;
    }
    if (raw.cidr !== undefined) {
      if (id[0] !== "h" || typeof raw.cidr !== "string")
        throw Error("Invalid host address.");
      config.cidr = parseAddress([raw.cidr]);
    }
    for (const [key, row] of entries(raw.ports, 63)) {
      const p = checkPort(id, key);
      if (!row || typeof row.down !== "boolean")
        throw Error("Invalid port state.");
      const port = { down: row.down };
      if (row.vlan !== undefined || row.trunk !== undefined) {
        if (
          id[0] !== "s" ||
          (row.vlan !== undefined && row.trunk !== undefined)
        )
          throw Error("Invalid switch port.");
        if (row.vlan !== undefined) {
          if (!Number.isInteger(row.vlan)) throw Error("Invalid access VLAN.");
          port.vlan = vlanId(row.vlan);
        } else {
          if (!Array.isArray(row.trunk) || !row.trunk.every(Number.isInteger))
            throw Error("Invalid trunk.");
          port.trunk = vlanList(row.trunk.join(","));
        }
      }
      config.ports[p] = port;
    }
    return config;
  }
  function portConfig(n, e) {
    const row = { down: !!e.disabled?.includes(n.id) };
    if (n.id[0] === "s") {
      if (e.trunks?.[n.id]) row.trunk = e.trunks[n.id];
      else if (other(e, n.id)[0] !== "s") row.vlan = e.vlan ?? 1;
    }
    return row;
  }
  function snapshot(n, links) {
    const ports = { ...n.detached };
    for (const e of links) ports[e.ports[n.id]] = portConfig(n, e);
    return savedSettings(n.id, { ...n, ports });
  }
  function checkMode(e, id, row) {
    if (
      (row?.trunk && other(e, id)[0] !== "s") ||
      (row?.vlan && row.vlan !== 1 && other(e, id)[0] === "s")
    )
      throw Error(
        "Incompatible port mode on " +
          id +
          ". Choose another port or reset its switchport mode.",
      );
  }
  function applyPort(e, id, row) {
    e.disabled = (e.disabled || []).filter((d) => d !== id);
    if (row?.down) e.disabled.push(id);
    if (id[0] !== "s") return;
    if (other(e, id)[0] !== "s") e.vlan = row?.vlan ?? 1;
    else {
      if (e.trunks) delete e.trunks[id];
      if (row?.trunk) (e.trunks ??= {})[id] = row.trunk;
    }
  }
  // Move local state between the occupied cable end and the free port.
  // Startup and the other end of the cable never supply running settings.
  function detach(graph, e) {
    for (const id of [e.a, e.b]) {
      const n = graph.nodes.find((n) => n.id === id),
        p = e.ports[id];
      const row = portConfig(n, e);
      if (row.down || row.trunk || row.vlan > 1) (n.detached ??= {})[p] = row;
    }
  }
  function attach(graph, e, edit) {
    assignPorts([...graph.links, e]);
    for (const id of [e.a, e.b]) {
      const n = graph.nodes.find((n) => n.id === id),
        row = n.detached?.[e.ports[id]];
      validateChassis(n, [e]);
      checkMode(e, id, row);
      applyPort(e, id, row);
    }
    edit(() => {
      for (const n of graph.nodes) {
        if (n.id === e.a || n.id === e.b) delete n.detached?.[e.ports[n.id]];
      }
      graph.links.push(e);
    });
  }
  function restore(n, graph, links, edit) {
    validateChassis(n, links);
    const id = n.id;
    const { ports, ...config } = savedSettings(id, n.startup);
    validateIdentity({ id, ...config }, graph.nodes);
    for (const e of links) checkMode(e, id, ports[e.ports[id]]);
    edit(() => {
      for (const key of [
        "name",
        "cidr",
        "gateway",
        "svis",
        "routing",
        "interfaces",
        "descriptions",
        "routes",
      ])
        delete n[key];
      Object.assign(n, config);
      for (const e of links) {
        const p = e.ports[id];
        applyPort(e, id, ports[p]);
        delete ports[p];
      }
      n.detached = ports;
    });
  }
  function configText(id, config) {
    const lines = ["hostname " + (config.name || id)];
    if (config.gateway) lines.push("ip default-gateway " + config.gateway);
    if (id[0] === "s")
      lines.push(config.routing ? "ip routing" : "no ip routing");
    for (const [v, cidr] of Object.entries(config.svis || {}))
      lines.push("interface vlan " + v, " ip address " + cidr);
    const ports = { ...config.ports };
    if (id[0] === "h") ports[0] ??= {};
    for (const p of Object.keys(config.interfaces || {})) ports[p] ??= {};
    for (const p of Object.keys(config.descriptions || {})) ports[p] ??= {};
    for (const [p, row] of Object.entries(ports)) {
      lines.push("interface " + portName(+p));
      if (config.descriptions?.[p])
        lines.push(" description " + config.descriptions[p]);
      const cidr =
        id[0] === "h" ? address({ id, ...config }) : config.interfaces?.[p];
      if (cidr) lines.push(" ip address " + cidr);
      if (row.vlan) lines.push(" switchport access vlan " + row.vlan);
      if (row.trunk)
        lines.push(" switchport trunk allowed vlan " + row.trunk.join(","));
      lines.push(row.down ? " shutdown" : " no shutdown");
    }
    for (const [prefix, via] of Object.entries(config.routes || {}))
      lines.push("ip route " + prefix + " " + via);
    return lines.join("\n");
  }
  function session(id) {
    if (!sessions.has(id)) sessions.set(id, { mode: "", port: null, log: [] });
    return sessions.get(id);
  }
  // Interactive consoles start in user EXEC. The programmatic command API
  // retains its privileged starting mode for existing project scripts.
  function openSession(n) {
    const state = session(n.id);
    state.userExec ??= n.id[0] !== "h";
    return state;
  }
  function panelCommands(n, commands) {
    const state = openSession(n);
    const prefix = [];
    if (state.userExec) prefix.push("enable");
    if (state.mode) prefix.push("end");
    return [...prefix, ...commands];
  }
  function prompt(n) {
    const { mode, port } = session(n.id);
    if (session(n.id).userExec) return (n.name || n.id) + ">";
    return (
      (n.name || n.id) +
      (port !== null ? "(config-if)" : mode ? "(config)" : "") +
      "#"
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
      router = id[0] === "r",
      sw = id[0] === "s",
      ports = localLinks(graph, id),
      state = session(id);
    const args = text.trim().split(/\s+/),
      cmd = args.join(" ").toLowerCase();
    if (ports.some((e) => !e.ports)) assignPorts(graph.links);
    const link = ports.find((e) => e.ports[id] === state.port);
    const label = (e) => portName(e.ports[id]);
    if (state.erasePending) {
      const same = state.erasePending === n.startup;
      delete state.erasePending;
      if (cmd === "confirm" && same) {
        edit(() => delete n.startup);
        return "Startup configuration erased. Running configuration preserved.";
      }
      if (cmd === "cancel" || cmd === "confirm") return "Erase cancelled.";
    }
    if (cmd === "enable" && !state.mode) {
      state.userExec = false;
      return "Lab configuration commands available.";
    }
    if (!host && cmd === "disable" && !state.mode) {
      state.userExec = true;
      return "";
    }
    if (state.userExec) {
      if (cmd === "help" || cmd === "?")
        return (
          "enable | show inventory | show interfaces | show ip interface brief | show ip route" +
          (router ? " | ping <lab IP>" : " | show vlan brief")
        );
      if (!(
        (cmd.startsWith("show ") && !cmd.endsWith("-config")) ||
        cmd === "clear" ||
        (router && cmd.startsWith("ping "))
      ))
        throw Error("Enter enable for privileged EXEC commands.");
    }
    if (cmd === "erase startup-config" || cmd === "write erase") {
      if (state.mode)
        throw Error("Use end before erasing startup configuration.");
      if (!n.startup) throw Error("No startup configuration.");
      state.erasePending = n.startup;
      return "Erase saved configuration for this device? Type confirm or cancel.";
    }
    if (
      ["write memory", "copy running-config startup-config", "wr"].includes(cmd)
    ) {
      const value = snapshot(n, ports);
      edit(() => (n.startup = value));
      return "Startup configuration saved in this project. Save topology to keep it on disk.";
    }
    if (cmd === "show inventory")
      return (
        hardware.describe(n) +
        "\n" +
        numbers(id, n).length +
        " ports · " +
        ports.length +
        " cabled"
      );
    if (cmd === "show workload" && host) return hardware.workload(n);
    if (cmd === "show running-config")
      return configText(id, snapshot(n, ports));
    if (cmd === "show startup-config" || cmd === "reload") {
      if (!n.startup)
        throw Error("No startup configuration. Use write memory.");
      if (cmd === "show startup-config") return configText(id, n.startup);
      restore(n, graph, ports, edit);
      state.mode = "";
      state.port = null;
      return "Startup configuration restored.";
    }
    if (cmd === "help" || cmd === "?")
      return [
        "show running-config | show startup-config | show interfaces | show ip interface brief | show counters",
        "write memory | copy running-config startup-config | reload | erase startup-config",
        "show interfaces description | description <text> | no description",
        host ? "show inventory | show workload" : "show inventory",
        host
          ? "ping <host or IP> | udp <host> [port] | tcp <host> [port] | http <host> [port] | dns <server> [hN.test] | web <server> [hN.test]"
          : router
            ? "show ip route | show wireguard | ping <host or interface IP>"
            : "show mac address-table | show vlan brief | show interfaces trunk | show ip route",
        "configure terminal | hostname <name>",
        host
          ? "interface eth0 | ip address <IPv4/prefix> | ip default-gateway <IPv4>"
          : router
            ? "interface Gi0/1 | ip address IPv4/prefix | no ip address\nip route network/prefix next-hop | no ip route network/prefix\nwireguard link | no wireguard link (both ends of the selected cable)"
            : "interface Gi0/1 | switchport access vlan <id> | switchport trunk allowed vlan 10,20\ninterface vlan <id> | ip address <IPv4/prefix> | ip routing | no ip routing",
        "shutdown | no shutdown | delay <ms> | rate <Mbps>",
        host ? "exit | end | clear" : "exit | end | disable | clear",
      ].join("\n");
    if (sw && ["show vlan brief", "show interfaces trunk"].includes(cmd)) {
      return (
        ports
          .filter((e) => cmd === "show vlan brief" || e.trunks?.[id])
          .map((e) => label(e) + " · " + membership(e, id))
          .join("\n") || "No matching ports."
      );
    }
    if (router && cmd === "show wireguard") {
      const peers = ports.filter(routerLink).map((e) => {
        const peer = other(e, id);
        const received = metrics?.events?.filter(
          (ev) =>
            ev.node === id &&
            ev.peer === peer &&
            ev.reason === "wireguard-received",
        ).length;
        const evidence = received
          ? ` · ${received} authenticated IPv4 events in trace`
          : "";
        return `${label(e)} → ${peer} ${portName(e.ports[peer])} · ${e.tunnel ? "configured" : "plain"} · link ${enabled(e) ? "up" : "down"}${evidence}`;
      });
      return peers.join("\n") || "No directly attached lab routers.";
    }
    if (cmd === "show ip route") {
      if (host)
        return [
          address(n) + " connected",
          n.gateway ? "default via " + n.gateway : "No default gateway",
        ].join("\n");
      if (router) {
        const lines = [];
        for (const [p, cidr] of Object.entries(n.interfaces || {})) {
          const e = ports.find((e) => e.ports[id] === +p);
          lines.push(
            "C " +
              subnet(cidr) +
              " · " +
              portName(+p) +
              (e && enabled(e) ? "" : " (down)"),
          );
        }
        for (const [net, via] of Object.entries(n.routes || {}))
          lines.push("S " + net + " via " + via);
        return lines.join("\n") || "No routes.";
      }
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
      [
        "show interfaces",
        "show ip interface brief",
        "show counters",
        "show interfaces description",
      ].includes(cmd)
    ) {
      if (cmd === "show counters" && !metrics)
        throw Error("No run for this configuration.");
      if (
        router ||
        cmd === "show ip interface brief" ||
        cmd === "show interfaces description"
      ) {
        const lines = portChoices(graph.links, id, n).map(
          ({ label, number, peer }) => {
            const e = ports.find((e) => e.ports[id] === number);
            const status = !e
              ? n.detached?.[number]?.down
                ? "admin down · unconnected"
                : "unconnected"
              : e.disabled?.includes(id)
                ? "admin down"
                : enabled(e)
                  ? "up"
                  : "down";
            if (cmd === "show interfaces description")
              return [label, status, n.descriptions?.[number]]
                .filter(Boolean)
                .join("  ");
            const ip = host
              ? address(n)
              : (n.interfaces?.[number] ?? "unassigned");
            return [label, ip, status, peer].filter(Boolean).join("  ");
          },
        );
        if (cmd === "show interfaces description") return lines.join("\n");
        for (const [v, ip] of Object.entries(n.svis || {}))
          lines.push("Vlan" + v + "  " + ip);
        if (cmd !== "show counters") return lines.join("\n");
      }
      const lines = [];
      if (host) lines.push("eth0 · " + address(n));
      for (const e of ports) {
        const peer = other(e, id),
          c = metrics?.links.find(
            (l) => (l.a === id && l.b === peer) || (l.a === peer && l.b === id),
          );
        lines.push(
          `interface ${label(e)} → ${peer} · ${enabled(e) ? "up" : "down"}${e.disabled?.includes(id) ? " (admin)" : ""}`,
        );
        if (sw) lines.push(" " + membership(e, id));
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
    if (sw && cmd === "show mac address-table") {
      if (!metrics) throw Error("Run traffic to read learned entries.");
      return (
        metrics.learned
          .filter((item) => item.switch === id)
          .map((m) => "VLAN " + (m.vlan || 1) + " · " + m.mac + " → " + m.peer)
          .join("\n") || "No learned addresses in the last run."
      );
    }
    if (cmd === "end" || cmd === "exit") {
      if (cmd === "end" || state.port === null) state.mode = "";
      state.port = null;
      return "";
    }
    if (cmd === "configure terminal" || cmd === "conf t") {
      state.mode = "config";
      state.port = null;
      return "Changes apply on the next run.";
    }
    if (
      (host && /^(ping|tcp|udp|http|dns|web) /.test(cmd)) ||
      (router && cmd.startsWith("ping "))
    ) {
      const [, dest, custom] = args,
        kind = args[0].toLowerCase();
      const lookup = kind === "dns" || kind === "web";
      if (
        lookup &&
        (args.length > 3 ||
          (custom && !/^[a-z0-9]{1,63}\.test$/.test(custom)) ||
          (kind === "web" && custom === id + ".test"))
      )
        throw Error(
          "Use a DNS server and an optional lab name such as h3.test. HTTP requires another host.",
        );
      if (
        !lookup &&
        (args.length > 3 ||
          (kind === "ping" && custom) ||
          (custom &&
            (!/^\d{1,5}$/.test(custom) || +custom < 1 || +custom > 65535)))
      )
        throw Error("Choose a host and optional TCP/UDP port 1–65535.");
      const target = graph.nodes.find(
        (x) =>
          x.id[0] === "h" &&
          (x.id === dest || x.name === dest || ipOf(x) === dest),
      );
      if (kind === "ping") {
        const interfaces = routerPorts(graph);
        if (router && !interfaces.some((p) => p.id === id))
          throw Error("Connect and address a router interface first.");
        const matches = interfaces.filter((p) => p.ip === dest);
        if (matches.length + Number(!!target) > 1)
          throw Error("Duplicate IPv4 address.");
        const port = matches[0];
        if ((!target && !port) || (target || port).id === id)
          throw Error("Choose another lab host or a router interface IP.");
        return traffic(kind, id, target?.id ?? port.ip);
      }
      if (!target || target.id === id)
        throw Error("Choose another host in this topology.");
      if (lookup)
        return traffic(
          kind,
          id,
          target.id,
          undefined,
          custom || target.id + ".test",
        );
      return traffic(kind, id, target.id, custom ? +custom : undefined);
    }
    if (!state.mode)
      throw Error("Unknown command. Enter help or configure terminal.");
    if (cmd.startsWith("description ") || cmd === "no description") {
      if (!Number.isInteger(state.port))
        throw Error("Select a physical interface first.");
      const values = { ...n.descriptions };
      if (cmd === "no description") delete values[state.port];
      else values[state.port] = description(args.slice(1).join(" "));
      edit(() => (n.descriptions = values));
      return "";
    }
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
    if (router && /^(no )?ip route /.test(cmd)) {
      const remove = cmd.startsWith("no "),
        parts = args.slice(remove ? 3 : 2);
      const nwords = parts[0].includes("/") ? 1 : 2;
      const prefix = parseAddress(parts.slice(0, nwords), true);
      if (parts.length !== nwords + 1 && !(remove && parts.length === nwords))
        throw Error("Use ip route network/prefix next-hop.");
      const via = parts[nwords] === undefined ? null : gateway(parts[nwords]);
      if (remove) {
        if (!n.routes?.[prefix] || (via && n.routes[prefix] !== via))
          throw Error("No matching route.");
        edit(() => delete n.routes[prefix]);
        return "Removed " + prefix;
      }
      const routes = { ...n.routes, [prefix]: via };
      routerSettings({ ...n, routes });
      edit(() => (n.routes = routes));
      return prefix + " via " + via;
    }
    if (sw && (cmd === "ip routing" || cmd === "no ip routing")) {
      edit(() => (n.routing = cmd === "ip routing"));
      return n.routing
        ? "Routing configured for addressed VLAN interfaces."
        : "IP routing disabled.";
    }
    if (sw && cmd.startsWith("interface vlan ") && args.length === 3) {
      state.port = "vlan" + vlanId(args[2]);
      return "Set ip address, then enable ip routing.";
    }
    if (sw && (cmd.startsWith("interface ") || cmd.startsWith("int ")))
      state.port = null;
    if (sw && typeof state.port === "string" && state.port.startsWith("vlan")) {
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
    if (cmd.startsWith("interface ") || cmd.startsWith("int ")) {
      const token = args
        .slice(1)
        .join("")
        .toLowerCase()
        .replace(/^gigabitethernet/, "gi");
      const match = portChoices(graph.links, id, n).find(
        (p) => p.label.toLowerCase() === token || (!host && p.peer === token),
      );
      if (!match) throw Error("Unknown port. Use show interfaces.");
      state.port = match.number;
      return match.label + (match.peer ? " → " + match.peer : " · unconnected");
    }
    if (router && (cmd === "wireguard link" || cmd === "no wireguard link")) {
      if (!routerLink(link))
        throw Error("Select a router-to-router interface first.");
      const on = cmd === "wireguard link";
      edit(() => setTunnel(link, on));
      return `WireGuard ${on ? "configured" : "removed"} at both ends. Save topology to keep this link setting.`;
    }
    if (
      router &&
      state.port !== null &&
      (cmd.startsWith("ip address ") || cmd === "no ip address")
    ) {
      const interfaces = { ...n.interfaces };
      if (cmd === "no ip address") delete interfaces[state.port];
      else interfaces[state.port] = parseAddress(args.slice(2));
      edit(() => (n.interfaces = interfaces));
      return (
        portName(state.port) + " · " + (interfaces[state.port] || "unassigned")
      );
    }
    if (host && state.port === 0 && cmd.startsWith("ip address ")) {
      const cidr = parseAddress(args.slice(2));
      validateIdentity({ ...n, cidr }, graph.nodes);
      edit(() => (n.cidr = cidr));
      return cidr;
    }
    if (!Number.isInteger(state.port))
      throw Error("Select an interface first.");
    if (
      cmd === "shutdown" ||
      cmd === "no shutdown" ||
      (sw && cmd.startsWith("switchport "))
    ) {
      const row = link
        ? portConfig(n, link)
        : { down: false, ...n.detached?.[state.port] };
      if (cmd === "shutdown" || cmd === "no shutdown")
        row.down = cmd === "shutdown";
      else if (cmd === "switchport mode access") {
        delete row.trunk;
        delete row.vlan;
      } else if (
        cmd.startsWith("switchport access vlan ") &&
        args.length === 4
      ) {
        if (link && other(link, id)[0] === "s")
          throw Error("Access VLANs require a host or router port.");
        row.vlan = vlanId(args[3]);
        delete row.trunk;
      } else if (
        cmd === "switchport mode trunk" ||
        (cmd.startsWith("switchport trunk allowed vlan ") && args.length === 5)
      ) {
        row.trunk = args.length === 5 ? vlanList(args[4]) : row.trunk || [1];
        delete row.vlan;
      } else throw Error("Unsupported switchport command.");
      if (link) checkMode(link, id, row);
      edit(() => {
        if (link) applyPort(link, id, row);
        else (n.detached ??= {})[state.port] = row;
      });
      if (!link) return portName(state.port) + " · unconnected";
      return cmd.startsWith("switchport")
        ? membership(link, id)
        : enabled(link)
          ? "Link up"
          : "Link down";
    }
    if (!link) throw Error("Select an attached interface first.");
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
    hardware,
    portConfig,
    address,
    routerPorts,
    routerLink,
    setTunnel,
    validId,
    savedSettings,
    attach,
    detach,
    portName,
    portChoices,
    validateChassis,
    resizeChassis,
    assignPorts,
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
    openSession,
    panelCommands,
    log,
    prompt,
    session,
    reset: () => sessions.clear(),
  };
})(typeof module !== "undefined" ? require("./hardware.js") : labHardware);
if (typeof module !== "undefined") module.exports = nodeConsole;
