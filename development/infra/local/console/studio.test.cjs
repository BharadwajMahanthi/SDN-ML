const test = require("node:test");
const assert = require("node:assert/strict");
const {
  placement,
  reserve,
  relocate,
  historyStep,
  initialDecision,
  recordAttempt,
  repeatable,
} = require("./studio.js");

test("run summaries separate failed delivery from unavailable results and exclude capture data", () => {
  const rows = [];
  const spec = { mode: "ping", source: "h1", destination: "h2", port: 8080 };
  const metrics = { elapsed_ms: 25, links: [{ dropped: 2 }, { dropped: 1 }] };
  recordAttempt(rows, spec, { ok: true, capture: "payload", metrics });
  recordAttempt(rows, spec, { ok: false, metrics });
  recordAttempt(rows, spec, { ok: false });
  assert.deepEqual(
    rows.map((r) => r.outcome),
    ["Run unavailable", "Traffic failed", "Completed"],
  );
  assert.equal(rows[0].elapsed, null);
  assert.equal(rows[1].drops, 3);
  assert.deepEqual(rows[2].spec, spec);
  assert.doesNotMatch(JSON.stringify(rows), /payload/);
  for (let i = 0; i < 40; i++) recordAttempt(rows, spec, { ok: false });
  assert.equal(rows.length, 20);
});

test("placement avoids an occupied node and stays on the diagram", () => {
  const nodes = [{ id: "s1", x: 210, y: 108 }];
  assert.equal(placement(nodes, 210, 108), null);
  assert.deepEqual(placement(nodes, -20, 800), { x: 44, y: 390 });
  assert.deepEqual(placement(nodes, 210, 108, "s1"), { x: 210, y: 108 });
  assert.equal(placement(nodes, 250, 158), null);
});

test("three-router traffic choices survive save and exclude local interfaces and non-ICMP router flows", () => {
  const { preset, readDesign, endpointsFor } = require("./studio.js"),
    term = require("./terminal.js");
  const before = preset("backbone");
  for (const n of before.nodes)
    term.execute(n, "write memory", { graph: before, edit: (f) => f() });
  const graph = readDesign(JSON.stringify(before));
  const spec = { mode: "ping", source: "h1", destination: "10.0.1.1" };
  assert.ok(repeatable(graph, spec));
  assert.equal(repeatable(graph, { ...spec, destination: "192.0.2.1" }), false);
  assert.equal(repeatable(graph, { ...spec, source: "h8" }), false);
  assert.ok(graph.nodes.every((n) => n.startup));
  assert.deepEqual(term.network(graph, null), term.network(before, null));
  const { sources, destinations } = endpointsFor(graph, "ping", "r2");
  assert.deepEqual(sources.sort(), ["h1", "h2", "r1", "r2", "r3"]);
  assert.deepEqual(destinations.map(([key]) => key).sort(), [
    "10.0.1.1",
    "10.0.12.1",
    "10.0.2.1",
    "10.0.23.2",
    "h1",
    "h2",
  ]);
  for (const mode of ["pingall", "demo", "tcp", "udp"])
    assert.deepEqual(endpointsFor(graph, mode, "r2").sources, ["h1", "h2"]);
});
test("crowded imports retain all 64 devices with separate hit targets", () => {
  const nodes = Array.from({ length: 64 }, (_, i) => ({
    id: (i < 32 ? "h" : "s") + (1 + (i % 32)),
    x: 32,
    y: 32,
  }));
  relocate(nodes);
  for (const n of nodes)
    assert.deepEqual(placement(nodes, n.x, n.y, n.id), { x: n.x, y: n.y });
});
test("label bounds reject both clipped text and collisions", () => {
  const used = [];
  assert.ok(reserve(used, 100, 100, 126, 20));
  assert.ok(!reserve(used, 200, 98, 90, 21));
  assert.ok(!reserve(used, 790, 20, 90, 21));
  assert.ok(reserve(used, 300, 100, 90, 21));
  assert.equal(used.length, 2);
});
test("a new edit invalidates redo and undo does not alias the live design", () => {
  const stack = { past: [], future: [] };
  const edited = { graph: { nodes: [1] }, choice: "custom" };
  historyStep(stack, edited);
  edited.graph.nodes.push(2);
  const old = historyStep(stack, edited, "undo");
  assert.deepEqual(old.graph.nodes, [1]);
  assert.deepEqual(historyStep(stack, old, "redo"), edited);
  historyStep(stack, edited, "undo");
  historyStep(stack, old);
  assert.equal(historyStep(stack, old, "redo"), undefined);
});
test("replay highlights a recorded denial only for failed traffic", () => {
  const events = [{ reason: "vlan-excluded" }, { reason: "ingress-denied" }];
  assert.equal(initialDecision(events, true), 0);
  assert.equal(initialDecision(events, false), 1);
  assert.equal(initialDecision([], false), 0);
});
test("narrow VLAN badges retain both labels on the same switch fan-out", () => {
  const { badgePosition } = require("./studio.js");
  const used = [];
  const spots = [115, 305].map((x) =>
    badgePosition(used, { x, y: 330 }, { x: 210, y: 108 }, 114, 33),
  );
  assert.ok(spots.every(Boolean));
  assert.ok(Math.abs(spots[0].y - spots[1].y) > 33);
});
test("vertical uplinks leave room for both port names beside the cable", () => {
  const { portPosition, badgePosition } = require("./studio.js");
  for (const x of [126, 674]) {
    const a = { x, y: 84 },
      b = { x, y: 218 };
    const used = [a, b].flatMap(({ x, y }) => [
      { x, y, w: 76, h: 56 },
      { x, y: y - 42, w: 34, h: 20 },
    ]);
    assert.ok(badgePosition(used, a, b, 76, 26));
    for (const [n, peer] of [
      [a, b],
      [b, a],
    ]) {
      const spot = portPosition(used, n, peer, "Gi0/2", 15);
      assert.ok(spot && Math.abs(spot.x - x) > 30);
    }
    assert.equal(used.length, 7);
  }
});
test("undo and redo preserve the selected tap only when that link exists", () => {
  const { availableTap } = require("./studio.js");
  assert.equal(availableTap([{ a: "s2", b: "s1" }], "s2-s1"), "s2-s1");
  assert.equal(availableTap([{ a: "h1", b: "s1" }], "s2-s1"), "");
});
test("port migration reserves explicit choices and never renumbers remaining cables", () => {
  const { readDesign, preset } = require("./studio.js");
  const design = preset("single,4");
  for (const e of design.links) delete e.ports;
  design.links[3].ports = { s1: 1, h4: 0 };
  const { links } = readDesign(JSON.stringify(design));
  assert.deepEqual(
    links.map((e) => e.ports.s1),
    [2, 3, 4, 1],
  );
  links.shift();
  assert.deepEqual(
    readDesign(JSON.stringify({ ...design, links })).links.map(
      (e) => e.ports.s1,
    ),
    [3, 4, 1],
  );
});
test("malformed numbered ports, startup settings and ambiguous assignments fail on open", () => {
  const { readDesign, preset } = require("./studio.js");
  for (const ports of [
    { r1: 1, r2: 4 },
    { r1: true, r2: 4 },
    { r1: 7 },
    { r1: 7, r2: 9 },
    { r1: 7, r2: 4, h1: 0 },
    null,
  ]) {
    const design = preset("routers");
    design.links.at(-1).ports = ports;
    assert.throws(() => readDesign(JSON.stringify(design)));
  }
  for (const startup of [
    { interfaces: { 1: "bad" } },
    { ports: { 9: { down: false } } },
    { ports: { 1: { down: "false" } } },
    { routes: { "0.0.0.0/0": "--run" } },
    { name: "<script>" },
    false,
  ]) {
    const design = preset("routers");
    design.nodes[0].startup = startup;
    assert.throws(() => readDesign(JSON.stringify(design)));
  }
});

test("router tunnel survives a project round trip and fails closed on bad imports", () => {
  const { preset, readDesign } = require("./studio.js");
  const graph = preset("backbone");
  const link = graph.links.find(
    (e) => e.a.startsWith("r") && e.b.startsWith("r"),
  );
  link.tunnel = true;
  const saved = readDesign(JSON.stringify(graph));
  assert.equal(saved.links.filter((e) => e.tunnel).length, 1);
  for (const bad of [0, "true", "false", null, {}]) {
    link.tunnel = bad;
    assert.throws(() => readDesign(JSON.stringify(graph)));
  }
  link.tunnel = false;
  graph.links.find((e) => e.a.startsWith("h") || e.b.startsWith("h")).tunnel =
    true;
  assert.throws(() => readDesign(JSON.stringify(graph)));
});
