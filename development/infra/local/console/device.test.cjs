const test = require("node:test");
const assert = require("node:assert/strict");
const term = require("./terminal.js");
const panel = require("./device.js");
const hw = term.hardware;
const { readDesign, bindPlacement } = require("./studio.js");

test("physical model determines jacks, CLI, cables, saved and imported configuration", () => {
  term.reset();
  for (const [key, spec] of Object.entries(hw.catalog().networkChassis)) {
    const n = { ...term.nextDevice(spec.profile, []), x: 100, y: 100 };
    const graph = { nodes: [n], links: [] };
    Object.assign(n, term.resizeChassis(n, [], key));
    const ports = panel.ports(n, graph);
    assert.equal(ports.length, spec.ports);
    if (n.id === "r1") assert.ok(ports.every((p) => p.state === "disabled"));
    const send = (text) => term.execute(n, text, { graph, edit: (fn) => fn() });
    assert.match(send("show inventory"), new RegExp(spec.label));
    send("configure terminal");
    const bad = spec.ports + 1;
    assert.throws(() => send("interface Gi0/" + bad), /Unknown port/);
    send("interface Gi0/" + spec.ports);
    send("description Uplink");
    send("end");
    send("write memory");
    const copy = readDesign(JSON.stringify(graph));
    assert.equal(copy.nodes[0].hardware.chassis, key);
    copy.nodes[0].startup.ports[bad] = { down: true };
    assert.throws(() => readDesign(JSON.stringify(copy)));
    if (spec.ports < (n.id === "r1" ? 8 : 63)) {
      const peer = { id: "h1", x: 300, y: 100 };
      graph.nodes.push(peer);
      const cable = {
        a: n.id,
        b: "h1",
        up: true,
        rate: 0,
        delay: 1,
        ports: { [n.id]: bad, h1: 0 },
      };
      assert.throws(() => term.attach(graph, cable, (fn) => fn()), /outside/);
      assert.equal(graph.links.length, 0);
      assert.throws(
        () => readDesign(JSON.stringify({ ...graph, links: [cable] })),
        /outside/,
      );
    }
  }
  const s = { id: "s1", startup: { ports: { 24: { vlan: 10 } } } };
  assert.throws(() => term.resizeChassis(s, [], "s8"), /outside/);
  assert.throws(() => term.resizeChassis(s, [], "r2"), /compatible/);
});

test("switch VLAN GUI, terminal, startup and routed traffic share one configuration", () => {
  term.reset();
  const s = { id: "s1", x: 100, y: 100 },
    graph = { nodes: [s], links: [] };
  const send = (text) => term.execute(s, text, { graph, edit: (fn) => fn() });
  const submit = (op, v, ip) =>
    term.panelCommands(s, panel.commands(op, v, ip)).map(send);
  submit("select", 24);
  term.session(s.id).jack = 24;
  submit("svi", 10, "10.1.0.1/24");
  assert.equal(panel.selectedJack(s, panel.ports(s, graph)).number, 24);
  assert.deepEqual(term.network(graph).svis, {});
  submit("routing");
  const sv = { "s1.10": "10.1.0.1/24" };
  assert.deepEqual(term.network(graph).svis, sv);
  submit("select", 24);
  send("write memory");
  submit("unsvi", 10);
  assert.deepEqual(term.network(graph).svis, {});
  submit("restore");
  assert.deepEqual(term.network(readDesign(JSON.stringify(graph))).svis, sv);
  assert.throws(() => submit("svi", 4095, "10.1.0.1/24"), /4094/);
  assert.throws(() => submit("svi", 1, "999.1.0.1/24"));
  assert.deepEqual(term.network(graph).svis, sv);
  submit("norouting");
  assert.deepEqual(term.network(graph).svis, {});
});

test("placement commits once on a local drop and never on cancel, click or a different pointer", () => {
  const classList = new Set();
  classList.remove = classList.delete;
  const bay = { classList };
  const source = {
    ownerDocument: { elementFromPoint: (x) => (x === 60 ? bay : null) },
    classList,
    setPointerCapture(id) {
      assert.equal(id, 1);
    },
    addEventListener(name, fn) {
      this[name] = fn;
    },
  };
  const drops = [];
  bindPlacement(
    source,
    (hit) => hit,
    (item) => drops.push(item),
  );
  const start = {
    isPrimary: true,
    button: 0,
    pointerId: 1,
    clientX: 0,
    clientY: 0,
  };
  const end = { ...start, clientX: 60 };
  for (const cancel of ["onpointercancel", "onlostpointercapture"]) {
    source.onpointerdown(start);
    source.onpointermove(end);
    assert.ok(classList.has("drop-target"));
    source[cancel](end);
    source.onpointerup(end);
    assert.equal(classList.size, 0);
  }
  source.onpointerdown(start);
  source.onpointerup({ ...end, pointerId: 2 });
  source.onpointerup({ ...end, clientX: 21 });
  source.onpointerdown(start);
  source.onpointerup(start);
  assert.deepEqual(drops, []);
  source.onpointerdown(start);
  source.onpointerup(end);
  source.onpointerup(end);
  assert.deepEqual(drops, [bay]);
  assert.equal(classList.size, 0);
  let skipped = 0;
  for (const detail of [1, 0])
    source.click({ detail, stopImmediatePropagation: () => skipped++ });
  assert.equal(skipped, 1);
});

function roundTrip(hardware) {
  return readDesign(
    JSON.stringify({
      nodes: [{ id: "h1", x: 100, y: 100, hardware }],
      links: [],
    }),
  ).nodes[0];
}

test("every catalog entry has a source and at least one compatible simulated platform", () => {
  const { cards, systems, sources } = hw.catalog();
  for (const [sku, board] of Object.entries(cards)) {
    assert.match(sources[board.source], /^https:\/\//);
    if (board.lengthSource)
      assert.match(sources[board.lengthSource], /^https:\/\//);
    if (board.width)
      assert.ok(Number.isInteger(board.length) && board.length > 0, sku);
    const matches = Object.entries(systems).filter(
      ([, s]) =>
        s.kind === board.kind &&
        s.perBay >= board.watts &&
        s.width >= board.width &&
        s.length >= board.length,
    );
    assert.ok(matches.length, sku);
    for (const [chassis, s] of matches) {
      const n = roundTrip({ profile: s.profiles[0], chassis, boards: [sku] });
      assert.equal(hw.fit(n.hardware), s.base + board.watts);
    }
  }
});

test("a three-slot board needs a wide case and independent PSU headroom", () => {
  const one = { profile: "h", boards: ["rtx4090"] };
  assert.throws(() => roundTrip(one), /slots/);
  const pair = { ...one, chassis: "full", boards: ["rtx4090", "rtx4090"] };
  assert.equal(hw.fit(roundTrip(pair).hardware), 1200);
  assert.throws(() => roundTrip({ ...pair, psu: 1199 }), /1200 W/);
});

test("invalid form factors, budgets and opaque card overrides cannot enter an imported project", () => {
  for (const hardware of [
    { profile: "laptop", boards: ["b580"] },
    { profile: "gpu", boards: ["rtx5090"] },
    { profile: "gpu", boards: ["h100-sxm"] },
    { profile: "gpu", chassis: "sxm5", boards: ["h100-sxm", "h200-sxm"] },
    { profile: "gpu", chassis: "sxm4", boards: ["h100-sxm"] },
    { profile: "h", chassis: "compact", boards: ["b580"] },
    { profile: "h", chassis: "compact", boards: ["w7600"] },
    { profile: "h", boards: ["rtx5090"], psu: 999 },
    { profile: "gpu", chassis: "edge", boards: ["l40s"] },
    { profile: "gpu", boards: ["h200", "h200", "l4"] },
    { profile: "h", boards: ["a400", "a400", "a400"] },
    { profile: "h", boards: ["constructor"] },
    { profile: "h", chassis: "__proto__" },
    { profile: "h", boards: [{ name: "a400", gb: 100 }] },
    { profile: "s" },
    { profile: "h", psu: true },
    { profile: "gpu", model: "no budget" },
    { profile: "gpu", model: "<unsafe>", replicas: 1, memory: 1 },
    { profile: "gpu", replicas: 2 },
    { profile: "gpu", cards: 5 },
    { profile: "gpu", floor: 1 },
    { profile: "gpu", model: "x", memory: 12, replicas: 0 },
  ])
    assert.throws(() => roundTrip(hardware), JSON.stringify(hardware));
});

test("custom boards require complete data and obey independent clearance and power limits", () => {
  const base = {
    name: "custom",
    gb: 4,
    watts: 70,
    width: 1,
    length: 220,
    psu: 400,
    kind: "pcie",
  };
  const plan = (changes) =>
    roundTrip({
      profile: "h",
      chassis: "compact",
      boards: [{ ...base, ...changes }],
    });
  assert.equal(hw.fit(plan({}).hardware), 200);
  const catalog = hw.customBoards([
    plan({}),
    plan({ gb: 8 }),
    plan({}),
    { id: "s1" },
  ]);
  assert.deepEqual(
    catalog.map((c) => c.gb),
    [4, 8],
  );
  assert.deepEqual(hw.customBoards([]), []);
  assert.throws(() =>
    hw.customBoards([{ hardware: { boards: [{ name: "malformed" }] } }]),
  );
  const second = hw.replaceBoard(
    roundTrip({ profile: "h" }).hardware,
    0,
    catalog[0],
  );
  assert.equal(hw.fit(second), 320);
  assert.throws(() => hw.replaceBoard(second, 0, catalog[1]), /Remove/);
  assert.throws(() => plan({ length: 231 }), /clearance/);
  assert.throws(() => plan({ watts: 76 }), /75 W/);
  assert.throws(() => plan({ width: 2 }), /slots/);
  assert.throws(() => plan({ name: "<b>" }));
  assert.throws(() => plan({ source: "workstation" }));
});

test("no pooled VRAM and no stale capacity after a removal or rejection", () => {
  const n = roundTrip({
    profile: "gpu",
    boards: ["l4", "l4"],
    model: "model",
    memory: 32,
    replicas: 1,
  });
  assert.deepEqual(hw.placement(n), {
    perCard: [0, 0],
    capacity: 0,
    missing: 1,
  });
  assert.throws(() => hw.replaceBoard(n.hardware, 0, "l40s"), /Remove/);
  assert.throws(() => hw.replaceBoard(n.hardware, 4, "l40s"), /available/);
  const upgraded = roundTrip(hw.replaceBoard(n.hardware, 3, "l40s"));
  assert.deepEqual(hw.placement(upgraded), {
    perCard: [0, 0, 0, 1],
    capacity: 1,
    missing: 0,
  });
  const after = roundTrip(hw.replaceBoard(upgraded.hardware, 3, null));
  assert.deepEqual(after, n);
  assert.match(hw.describe(n), /Replica shortfall/);
  assert.equal(hw.placement(roundTrip(undefined)), null);
});

test("router jack, Config, CLI, static routes and startup restore use the same graph", () => {
  term.reset();
  const r = { ...term.nextDevice("r", []), x: 100, y: 100 },
    s = { id: "s1", x: 300, y: 100 };
  const graph = { nodes: [r, s], links: [] };
  const edit = (f) => f(),
    send = (command) => term.execute(r, command, { graph, edit });
  const apply = (action, value) => panel.commands(action, 3, value).map(send);
  const first = () => panel.ports(r, graph)[2];
  assert.equal(first().state, "disabled");
  term.attach(
    graph,
    { a: "r1", b: "s1", up: true, delay: 1, rate: 0, ports: { r1: 3, s1: 24 } },
    edit,
  );
  assert.equal(term.enabled(graph.links[0]), false);
  apply("address", "10.10.12.1/30");
  assert.equal(term.prompt(r), "r1(config-if)#");
  assert.equal(first().state, "disabled");
  apply("up");
  assert.equal(first().state, "up");
  assert.equal(first().remote, "s1 Gi0/24");
  apply("route", "10.10.2.0/24 10.10.12.2");
  assert.match(send("show ip route"), /10.10.2.0\/24 via 10.10.12.2/);
  send("write memory");
  apply("down");
  apply("unroute", "10.10.2.0/24");
  const saved = readDesign(JSON.stringify(graph));
  assert.equal(term.enabled(saved.links[0]), false);
  term.execute(saved.nodes[0], "reload", { graph: saved, edit });
  assert.equal(term.enabled(saved.links[0]), true);
  assert.equal(saved.nodes[0].routes["10.10.2.0/24"], "10.10.12.2");
  assert.equal(term.session("s1").port, null);
});

test("model plan remains independent of the network startup snapshot", () => {
  term.reset();
  const h = roundTrip({
    profile: "gpu",
    boards: ["l4"],
    model: "example",
    memory: 24,
    replicas: 2,
  });
  const send = (text) =>
    term.execute(h, text, {
      graph: { nodes: [h], links: [] },
      edit: (f) => f(),
    });
  assert.match(send("show inventory"), /NVIDIA L4/);
  send("write memory");
  h.hardware = hw.replaceBoard(h.hardware, 1, "l4");
  send("reload");
  assert.match(send("show workload"), /All requested replicas fit/);
});
