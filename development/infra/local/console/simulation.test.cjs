"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { simulationWindow } = require("./simulation.js");

const events = ["ARP", "ARP", "ICMP", null].map((protocol, index) => ({
  index: index + 1,
  packet: protocol && { protocol },
}));

test("the packet inspector selects only a visible event", () => {
  const view = simulationWindow(events, "ARP", 3);
  assert.deepEqual(view.events, events.slice(0, 2));
  assert.equal(view.selected, 2);
  assert.equal(simulationWindow(events, "ARP", 1).selected, 1);
  assert.equal(simulationWindow(events, "Control", 3).selected, 4);
  assert.equal(simulationWindow(events, "", 4).events.length, 4);
});

test("a retained filter survives eviction and empty history without inventing a packet", () => {
  for (const history of [[], events.slice(-1)]) {
    const view = simulationWindow(history, "ARP", 1);
    assert.ok(view.protocols.includes("ARP"));
    assert.equal(view.selected, undefined);
    assert.deepEqual(view.events, []);
  }
});
