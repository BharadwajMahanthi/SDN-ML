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
