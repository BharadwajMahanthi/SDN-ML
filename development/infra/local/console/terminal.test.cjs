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
