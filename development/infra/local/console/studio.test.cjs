const test = require("node:test");
const assert = require("node:assert/strict");
const {
  placement,
  reserve,
  relocate,
  historyStep,
  initialDecision,
} = require("./studio.js");

test("placement avoids an occupied node and stays on the diagram", () => {
  const nodes = [{ id: "s1", x: 210, y: 108 }];
  assert.equal(placement(nodes, 210, 108), null);
  assert.deepEqual(placement(nodes, -20, 800), { x: 44, y: 390 });
  assert.deepEqual(placement(nodes, 210, 108, "s1"), { x: 210, y: 108 });
  assert.equal(placement(nodes, 250, 158), null);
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
