const test = require("node:test"),
  assert = require("node:assert/strict"),
  term = require("./terminal.js");
function lab() {
  term.reset();
  const edge = { a: "h1", b: "s1", up: true },
    h = { id: "h1" },
    s = { id: "s1" };
  const graph = { nodes: [h, s, { id: "h2" }], links: [edge] };
  const send = (node, text) =>
    term.execute(node, text, { graph, edit: (f) => f(), traffic: (...a) => a });
  return { edge, h, s, send };
}
test("interactive EXEC and config modes are per device and never run system commands", () => {
  const { s, h, send } = lab();
  term.openSession(s);
  term.openSession(h);
  assert.equal(term.prompt(s), "s1>");
  assert.equal(term.prompt(h), "h1#");
  assert.match(send(s, "?"), /enable/);
  for (const cmd of [
    "configure terminal",
    "conf t",
    "wr",
    "show running-config",
    "reload",
    "erase startup-config",
    "hostname x",
  ])
    assert.throws(() => send(s, cmd), /enable/);
  assert.equal(s.startup, undefined);
  send(s, "enable");
  assert.equal(term.prompt(s), "s1#");
  send(s, "configure terminal");
  send(s, "interface GigabitEthernet0/1");
  term.openSession(s);
  assert.equal(term.prompt(s), "s1(config-if)#");
  assert.throws(() => send(s, "disable"));
  send(s, "exit");
  assert.equal(term.prompt(s), "s1(config)#");
  send(s, "end");
  send(s, "disable");
  assert.equal(term.prompt(s), "s1>");
  assert.match(send(s, "show interfaces"), /Gi0/);
  for (const cmd of term.panelCommands(s, [
    "configure terminal",
    "hostname Edge",
  ]))
    send(s, cmd);
  assert.equal(term.prompt(s), "Edge(config)#");
  for (const cmd of term.panelCommands(s, ["write memory"])) send(s, cmd);
  assert.equal(term.prompt(s), "Edge#");
  assert.match(send(s, "show startup-config"), /hostname Edge/);
});
test("port descriptions survive recabling and startup restore, with validated import", () => {
  const { s, send } = lab();
  send(s, "conf t");
  assert.throws(() => send(s, "description wrong mode"));
  send(s, "interface Gi0/3");
  send(s, "description Floor 3 uplink");
  send(s, "end");
  send(s, "copy running-config startup-config");
  assert.match(
    send(s, "show startup-config"),
    /interface Gi0\/3\n description Floor 3 uplink/,
  );
  const graph = { nodes: [s, { id: "h2" }], links: [] };
  term.attach(
    graph,
    { a: "s1", b: "h2", ports: { s1: 3, h2: 0 }, up: true },
    (f) => f(),
  );
  assert.match(
    term.execute(s, "show interfaces description", { graph }),
    /Gi0\/3  up  Floor 3 uplink/,
  );
  send(s, "conf t");
  send(s, "interface Gi0/3");
  send(s, "no description");
  assert.doesNotMatch(send(s, "show running-config"), /uplink/);
  send(s, "end");
  send(s, "reload");
  assert.match(send(s, "show running-config"), /uplink/);
  for (const descriptions of [
    { 0: "bad" },
    { 3: 42 },
    { 3: "a".repeat(65) },
    { 3: "a\nshutdown" },
    { 3: "<tag>" },
  ])
    assert.throws(() => term.savedSettings(s.id, { descriptions }));
  assert.match(send(s, "erase startup-config"), /confirm/i);
  send(s, "cancel");
  assert.ok(s.startup);
  send(s, "write erase");
  send(s, "confirm");
  assert.equal(s.startup, undefined);
  assert.match(send(s, "show running-config"), /uplink/);
});
test("administrative state is independent at each end", () => {
  const { edge, h, s, send } = lab();
  for (const node of [h, s]) {
    send(node, "configure terminal");
    send(node, "interface " + (node === h ? "eth0" : "h1"));
    send(node, "shutdown");
  }
  send(h, "no shutdown");
  assert.equal(term.enabled(edge), false);
  send(s, "no shutdown");
  assert.equal(term.enabled(edge), true);
  assert.throws(() => send(s, "ip address 192.0.2.2/24"));
});
test("addresses are applied to one host and commands resolve exclusively in the lab", () => {
  const { h, s, send } = lab();
  assert.throws(() => send(h, "ping 203.0.113.15"));
  assert.throws(() => send(h, "ip address 192.0.2.2/24"));
  send(h, "conf t");
  send(h, "interface eth0");
  send(h, "ip address 192.0.2.2 255.255.255.0");
  assert.equal(term.address(h), "192.0.2.2/24");
  for (const bad of [
    "10.0.0.2/24",
    "10.0.0.0/24",
    "10.0.0.1 255.1.0.0",
    "127.0.0.1/8",
  ])
    assert.throws(() => send(h, "ip address " + bad));
  assert.deepEqual(send(h, "tcp 10.0.0.2 65535"), ["tcp", "h1", "h2", 65535]);
  assert.deepEqual(send(h, "http h2 8000"), ["http", "h1", "h2", 8000]);
  assert.throws(() => send(h, "http example.invalid 80"));
  assert.throws(() => send(s, "http h2"));
  assert.deepEqual(send(h, "web h2 h3.test"), [
    "web",
    "h1",
    "h2",
    undefined,
    "h3.test",
  ]);
  assert.throws(() => send(h, "web h2 h1.test"));
  assert.throws(() => send(h, "dns h2 not-here.invalid"));
  assert.throws(() => send(h, "udp h2 65536"));
  assert.throws(() => send(s, "tcp h2 25"));
  assert.throws(() => send(h, "ping h2; exit"));
  assert.equal(term.prompt(s), "s1#");
});

test("device names and addresses remain unique across design imports and new nodes", () => {
  const h = { id: "h1", cidr: "10.0.0.3/24", name: "gateway" };
  const nodes = [h, { id: "h2" }, { id: "s1" }];
  assert.throws(() => term.validateIdentity({ id: "h3" }, nodes), /Duplicate/);
  assert.deepEqual(term.nextDevice("h", nodes), {
    id: "h3",
    cidr: "10.0.0.1/24",
  });
  assert.deepEqual(term.nextDevice("s", nodes), { id: "s2" });
  assert.throws(
    () => term.validateIdentity({ id: "s2", name: "gateway" }, nodes),
    /hostname/,
  );
  assert.throws(
    () => term.validateIdentity({ id: "s2", name: "h2" }, nodes),
    /hostname/,
  );
  assert.throws(
    () => term.validateIdentity({ id: "h4", name: "h3" }, nodes),
    /hostname/,
  );
  assert.doesNotThrow(() => term.validateIdentity(h, nodes));
  assert.doesNotThrow(() =>
    term.validateIdentity({ id: "h3", cidr: "10.0.0.9/24" }, nodes),
  );
});

test("per-port VLANs and host gateways feed the same experiment as the canvas", () => {
  const { h, s, edge, send } = lab();
  send(h, "conf t");
  send(h, "ip default-gateway 10.0.0.254");
  send(s, "conf t");
  send(s, "interface h1");
  for (const value of ["0", "4095", "10,20", "01"])
    assert.throws(() => send(s, "switchport access vlan " + value));
  send(s, "switchport access vlan 10");
  assert.throws(() => send(s, "switchport mode trunk"));
  send(s, "exit");
  send(s, "interface vlan 10");
  send(s, "ip address 10.0.0.254 255.255.255.0");
  send(s, "end");
  send(s, "conf t");
  send(s, "ip routing");
  const design = { nodes: [h, s], links: [edge] };
  assert.deepEqual(term.network(design, null), {
    access: { h1: 10 },
    trunks: {},
    svis: { "s1.10": "10.0.0.254/24" },
    gateways: { h1: "10.0.0.254" },
    tap: null,
  });
  assert.match(send(s, "show vlan brief"), /access vlan 10/);
  assert.match(send(s, "show ip route"), /Vlan10/);
  send(s, "no ip routing");
  assert.deepEqual(term.network(design, null).svis, {});
  send(h, "no ip default-gateway");
  assert.deepEqual(term.network(design, null).gateways, {});
});

test("trunk endpoints are independent and survive design serialization", () => {
  term.reset();
  const nodes = [{ id: "s1" }, { id: "s2" }],
    graph = { nodes, links: [{ a: "s1", b: "s2", up: true }] };
  const send = (n, text) => term.execute(n, text, { graph, edit: (f) => f() });
  for (const [i, n] of nodes.entries()) {
    send(n, "configure terminal");
    send(n, "interface " + nodes[1 - i].id);
    send(n, "switchport mode trunk");
    send(n, "switchport trunk allowed vlan " + (i ? "20" : "20,10"));
    assert.throws(() => send(n, "switchport access vlan 10"));
    assert.throws(() => send(n, "switchport trunk allowed vlan 20,20"));
  }
  assert.deepEqual(
    term.network(JSON.parse(JSON.stringify(graph)), null).trunks,
    { "s1-s2": [10, 20], "s2-s1": [20] },
  );
  assert.throws(() =>
    term.linkSettings({ a: "s1", b: "s2", trunks: { s3: [10] } }),
  );
  assert.throws(() => term.deviceSettings({ id: "s1", routing: "false" }));
});
const { preset, readDesign } = require("./studio.js");
function routed() {
  term.reset();
  let graph = preset("routers");
  const device = (id) => graph.nodes.find((n) => n.id === id);
  const send = (id, text) =>
    term.execute(device(id), text, {
      graph,
      edit: (f) => f(),
      traffic: (...a) => a,
    });
  const open = () => {
    term.reset();
    graph = readDesign(JSON.stringify(graph));
  };
  return {
    send,
    device,
    open,
    get graph() {
      return graph;
    },
  };
}
test("ping resolves connected router addresses only and never exposes a system command", () => {
  const { send, graph } = routed();
  assert.deepEqual(send("h1", "ping 10.0.2.1"), ["ping", "h1", "10.0.2.1"]);
  assert.deepEqual(send("r1", "ping 10.0.2.2"), ["ping", "r1", "h2"]);
  assert.deepEqual(send("r1", "ping 10.0.12.2"), ["ping", "r1", "10.0.12.2"]);
  for (const command of [
    "ping 10.0.1.1",
    "ping r2",
    "ping 127.0.0.1",
    "ping 10.0.2.1 80",
    "tcp h1",
    "udp h2",
  ])
    assert.throws(() => send("r1", command));
  assert.throws(() => send("s1", "ping h2"));
  graph.links.pop();
  assert.throws(() => send("r1", "ping 10.0.12.2"));
  assert.equal(term.network(graph, null).interfaces["r2.4"], undefined);
});
test("numbered routers retain their own modes and independently saved startup after reopening", () => {
  const lab = routed(),
    { send, open, device } = lab;
  assert.throws(() => send("r2", "reload"));
  send("r1", "conf t");
  send("r1", "int GigabitEthernet0/7");
  assert.match(term.prompt(device("r1")), /config-if/);
  assert.equal(term.prompt(device("r2")), "r2#");
  assert.throws(() => send("r1", "switchport mode trunk"));
  send("r1", "ip address 10.0.12.1 255.255.255.252");
  send("r1", "exit");
  send("r1", "ip route 0.0.0.0 0.0.0.0 10.0.12.2");
  send("r1", "copy running-config startup-config");
  send("r1", "no ip route 0.0.0.0/0");
  send("r1", "int gi0/7");
  send("r1", "no ip address");
  send("r2", "write memory");
  send("r2", "conf t");
  send("r2", "no ip route 10.0.1.0/24");
  open();
  assert.doesNotMatch(send("r1", "show running-config"), /0\.0\.0\.0\/0/);
  assert.match(
    send("r1", "show startup-config"),
    /ip route 0\.0\.0\.0\/0 10\.0\.12\.2/,
  );
  send("r1", "reload");
  assert.match(
    send("r1", "show ip interface brief"),
    /Gi0\/7 +10\.0\.12\.1\/30 +up +r2/,
  );
  assert.doesNotMatch(send("r2", "show ip route"), /via/);
  send("r2", "reload");
  const config = term.network(lab.graph, "r1-r2");
  assert.equal(config.routes["r2=10.0.1.0/24"], "10.0.12.1");
  assert.equal(config.routes["r1=0.0.0.0/0"], "10.0.12.2");
  assert.equal(config.interfaces["r1.7"], "10.0.12.1/30");
  assert.equal(config.access["s1-r1"], 10);
  assert.deepEqual(config.trunks, {});
});
test("switch settings and independent shutdown follow the numbered port through recabling", () => {
  const lab = routed(),
    { send, open, device } = lab;
  for (const [id, p] of [
    ["s1", 2],
    ["r1", 1],
  ]) {
    send(id, "conf t");
    send(id, "interface Gi0/" + p);
    send(id, "shutdown");
    send(id, "write memory");
  }
  const e = lab.graph.links.splice(1, 1)[0];
  term.detach(lab.graph, e);
  open();
  assert.match(send("s1", "show running-config"), /switchport access vlan 10/);
  const cable = { a: e.b, b: e.a, up: true, rate: 0, delay: 1, ports: e.ports };
  term.attach(lab.graph, cable, (f) => f());
  assert.equal(cable.vlan, 10);
  assert.deepEqual(cable.disabled, ["r1", "s1"]);
  send("s1", "conf t");
  send("s1", "interface Gi0/2");
  send("s1", "no shutdown");
  send("r1", "reload");
  assert.deepEqual(cable.disabled, ["r1"]);
  assert.equal(term.enabled(cable), false);
  send("r1", "conf t");
  send("r1", "int gi0/1");
  send("r1", "no shutdown");
  assert.equal(term.enabled(cable), true);
  assert.deepEqual(device("r1").detached, {});
  open();
});
test("a newly placed device can be configured before cabling", () => {
  const r = term.nextDevice("r", []),
    s = term.nextDevice("s", []),
    graph = { nodes: [s, r], links: [] };
  term.reset();
  for (const [n, port, command] of [
    [r, 8, "ip address 192.0.2.1/24"],
    [s, 63, "switchport access vlan 4000"],
  ]) {
    for (const text of [
      "conf t",
      "interface Gi0/" + port,
      command,
      "no shutdown",
    ])
      term.execute(n, text, { graph, edit: (f) => f() });
  }
  term.attach(
    graph,
    { a: "s1", b: "r1", ports: { s1: 63, r1: 8 }, up: true },
    (f) => f(),
  );
  const network = term.network(graph, null);
  assert.equal(network.interfaces["r1.8"], "192.0.2.1/24");
  assert.equal(network.access["s1-r1"], 4000);
});
test("invalid commands cannot replace an existing route or add impossible ports", () => {
  const lab = routed(),
    before = structuredClone(lab.graph);
  lab.send("r1", "conf t");
  for (const cmd of [
    "ip route 10.0.2.1/24 10.0.12.2",
    "ip route 10.0.2.0 255.0.255.0 10.0.12.2",
    "ip route 10.0.2.0/24",
    "ip route 10.0.2.0/24 host",
    "no ip route 10.0.2.0/24 10.0.12.3",
    "interface gi0/0",
    "interface gi0/9",
    "interface vlan 10",
  ])
    assert.throws(() => lab.send("r1", cmd), cmd);
  assert.deepEqual(lab.graph, before);
});

test("a router can configure a paired WireGuard link but cannot tunnel a host port", () => {
  term.reset();
  const graph = require("./studio.js").preset("backbone");
  const edge = graph.links.find(term.routerLink);
  const send = (id, text) =>
    term.execute(
      graph.nodes.find((n) => n.id === id),
      text,
      { graph, edit: (f) => f() },
    );
  assert.throws(() => send(edge.a, "wireguard link"));
  send(edge.a, "conf t");
  assert.throws(() => send(edge.a, "wireguard link"));
  send(edge.a, "interface " + edge.b);
  send(edge.a, "wireguard link");
  assert.match(send(edge.b, "show wireguard"), /configured/);
  assert.equal(edge.tunnel, true);
  send(edge.a, "no wireguard link");
  assert.doesNotMatch(send(edge.b, "show wireguard"), /configured/);
  assert.throws(() => term.setTunnel(edge, "true"));
  assert.throws(() =>
    term.setTunnel(
      graph.links.find((e) => !term.routerLink(e)),
      true,
    ),
  );
});
