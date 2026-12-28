"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { networkHistory, siteLayout } = require("./network.js");

test("backbone keeps cycles and separate components, omitting unsupported adjacency", () => {
  const devices = "ABCDEF"
    .split("")
    .map((id) => ({ id, capabilities: [id === "C" ? "router" : "bridge"] }));
  const links = ["AB", "BC", "CA", "DE", "DE"].map(([a, b]) => ({
    a,
    b,
    state: "reciprocal",
  }));
  links.push(
    { a: "F", b: "A", state: "one-sided" },
    { a: "D", b: "B", state: "conflict" },
  );
  const { edges, points, columns, rows } = siteLayout({ devices, links });
  assert.equal(edges.length, 5);
  assert.equal(points.get("C").col, 0);
  assert.equal(points.has("F"), false);
  assert.equal(
    new Set([...points.values()].map((p) => JSON.stringify(p))).size,
    5,
  );
  assert.deepEqual([columns, rows], [2, 3]);
});
test("masked device numbers follow surviving IDs, not row order", () => {
  const h = networkHistory();
  const first = h.observe(sample(1)).site.numbers;
  const later = sample(2);
  later.site.devices[0].id = "Added";
  later.site.devices.reverse();
  const second = h.observe(later).site.numbers;
  assert.equal(first.get("Edge"), second.get("Edge"));
  assert.notEqual(first.get("Core"), second.get("Added"));
  assert.equal(second.has("Core"), false);
});
test("large reported fanout keeps independent positions", () => {
  const devices = Array.from({ length: 1024 }, (_, i) => ({
    id: String(i),
    capabilities: [],
  }));
  const links = devices
    .slice(1)
    .map((d) => ({ a: "0", b: d.id, state: "reciprocal" }));
  const result = siteLayout({ devices, links });
  assert.equal(result.rows, 1023);
  assert.equal(result.points.size, 1024);
});

function sample(t, fields = {}) {
  return {
    issues: [],
    observed_at: new Date(t * 1000).toISOString(),
    gateways: [],
    neighbors: [],
    connections: [],
    site: {
      source: "local",
      status: "reported",
      observed_at: t,
      expires_at: t + 10,
      sha256: String(t),
      devices: [
        { id: "Core", capabilities: ["bridge"] },
        { id: "Edge", capabilities: ["station"] },
      ],
      links: [
        { a: "Core", port_a: "1", b: "Edge", port_b: "2", state: "reciprocal" },
      ],
      ...fields,
    },
  };
}

test("consecutive files compare role, model readiness and link state without retaining identity", () => {
  const h = networkHistory();
  const before = sample(10);
  h.observe(before);
  h.observe(before);
  const next = sample(11);
  next.site.devices.reverse();
  h.observe(next);
  assert.deepEqual(h.changes, []);
  const lost = sample(12);
  lost.site.links[0].state = "one-sided";
  lost.site.devices[1].service = { model: "private", ready: 0, desired: 1 };
  h.observe(lost);
  assert.equal(h.changes.length, 1);
  assert.match(
    h.changes[0].summary,
    /Inventory .*1 changed.*Links .*1 changed.*Reciprocal 1 → 0/,
  );
  assert.doesNotMatch(JSON.stringify(h.changes), /private|Core|Edge/);
  h.observe(sample(13, { links: [], devices: [next.site.devices[1]] }));
  assert.match(h.changes[0].summary, /Inventory .*−1.*Links .*−1/);
  h.observe(sample(14, { source: "another" }));
  assert.deepEqual(h.changes, []);
});

test("reordered, conflicting, missing, paused and stale reports cannot imply a topology change", () => {
  const h = networkHistory();
  h.observe(sample(11));
  for (const bad of [sample(10), sample(11, { sha256: "different" })])
    assert.deepEqual(h.observe(bad).site, { status: "out of sequence" });
  h.observe(sample(12, { links: [] }));
  h.observe(sample(13, { status: "stale" }));
  h.observe(sample(14));
  h.observe({ ...sample(15), site: { status: "invalid" } });
  h.observe(sample(16, { links: [] }));
  h.observe(sample(26));
  h.gap();
  h.observe(sample(27, { links: [] }));
  assert.deepEqual(h.changes, []);
});

test("host changes scoped per page, bounded and suppress partial sample diffs", () => {
  const h = networkHistory();
  const next = (t) => ({
    ...sample(t),
    gateways: [{ interface: "a", address: "192.0.2.1" }],
    connections: [
      {
        protocol: "TCP",
        local: "192.0.2.10",
        local_port: t,
        peer: "192.0.2.2",
        peer_port: 443,
        interface: "a",
      },
    ],
  });
  h.observe(sample(1));
  h.observe({ ...next(2), issues: ["Cache unavailable."] });
  h.observe(next(3));
  assert.deepEqual(h.changes, []);
  for (let i = 4; i <= 30; i++) h.observe(next(i));
  assert.equal(h.changes.length, 20);
  assert.equal(h.changes[0].summary, "Sockets +1 / −1");
  assert.doesNotMatch(JSON.stringify(h.changes), /192\.0/);
  assert.deepEqual(networkHistory().changes, []);
});
