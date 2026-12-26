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
          : "show mac address-table",
        "configure terminal | hostname <name>",
        host
          ? "interface eth0 | ip address <IPv4/prefix>"
          : "interface <neighbor ID>",
        "shutdown | no shutdown | delay <ms> | rate <Mbps>",
        "exit | end | clear",
      ].join("\n");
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
      if (host) lines.push("eth0 · " + address(n));
      for (const e of ports) {
        const peer = other(e, id),
          c = metrics?.links.find(
            (l) => (l.a === id && l.b === peer) || (l.a === peer && l.b === id),
          );
        lines.push(
          `interface ${portName(e)} → ${peer} · ${enabled(e) ? "up" : "down"}${e.disabled?.includes(id) ? " (admin)" : ""}`,
        );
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
          .map((m) => m.mac + " → " + m.peer)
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
    if (cmd.startsWith("interface ") && args.length === 2) {
      const e = ports.find((e) => portName(e) === args[1]);
      if (!e) throw Error("Unknown port. Use show interfaces.");
      state.port = other(e, id);
      return "";
    }
    if (!link) throw Error("Select an attached interface first.");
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
    execute,
    log,
    prompt,
    session,
    reset: () => sessions.clear(),
  };
})();
if (typeof module !== "undefined") module.exports = nodeConsole;
