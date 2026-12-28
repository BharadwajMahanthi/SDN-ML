"use strict";
// Project-local plans only. No runtime device IDs, model files or live addresses.
const labHardware = (() => {
  const types = Object.freeze({
    h: "Host",
    s: "Switch",
    r: "Router",
    laptop: "Laptop",
    server: "Server",
    gpu: "GPU server",
  });
  const profile = (n) => n.hardware?.profile ?? n.id[0];
  const hostProfiles = Object.keys(types).filter(
    (k) => !["s", "r"].includes(k),
  );
  const catalog = () =>
    typeof module !== "undefined"
      ? require("./components.json")
      : data.lab.components;
  const label = (v) =>
    typeof v === "string" &&
    /^[a-zA-Z0-9][a-zA-Z0-9 ._:/-]{0,63}$/.test(v) &&
    v === v.trim();
  const integer = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;
  function card(id) {
    if (typeof id === "string" && Object.hasOwn(catalog().cards, id))
      return catalog().cards[id];
    // Custom cards cannot override a catalog entry. All physical limits are required.
    if (
      id &&
      typeof id === "object" &&
      !Array.isArray(id) &&
      Object.keys(id).length === 7 &&
      label(id.name) &&
      ["pcie", "airflow"].includes(id.kind) &&
      integer(id.gb, 1, 4096) &&
      integer(id.width, 1, 4) &&
      integer(id.watts, 1, 2000) &&
      integer(id.length, 1, 1000) &&
      integer(id.psu, 0, 10000)
    )
      return id;
    throw Error("Choose a catalog GPU or complete every custom board field.");
  }
  function system(h) {
    const key =
      h.chassis === undefined ? catalog().defaults[h.profile] : h.chassis;
    const spec =
      typeof key === "string" &&
      Object.hasOwn(catalog().systems, key) &&
      catalog().systems[key];
    if (!spec || !spec.profiles.includes(h.profile))
      throw Error("This chassis does not support the selected device.");
    return spec;
  }
  function networkChassis(h) {
    const models = catalog().networkChassis;
    if (
      typeof h.chassis !== "string" ||
      !Object.hasOwn(models, h.chassis) ||
      models[h.chassis].profile !== h.profile
    )
      throw Error("Choose a compatible network chassis.");
    return models[h.chassis];
  }
  // Reuse custom designs from this project only. Names alone cannot identify a board.
  function customBoards(nodes) {
    const unique = new Map();
    for (const n of nodes)
      for (const id of n.hardware?.boards ?? []) {
        if (id === null || typeof id === "string") continue;
        const part = card(id);
        const key = JSON.stringify(part, Object.keys(part).sort());
        unique.set(key, part);
      }
    return [...unique.values()];
  }
  function fit(h) {
    const spec = system(h);
    if (!integer(h.psu, spec.base, 10000))
      throw Error(`Choose a PSU between ${spec.base} and 10000 W.`);
    if (!Array.isArray(h.boards) || h.boards.length > spec.bays)
      throw Error("Remove boards beyond the available bays.");
    let watts = spec.base;
    for (const sku of h.boards) {
      if (sku === null) continue;
      const b = card(sku);
      if (b.kind !== spec.kind)
        throw Error(
          `Requires ${b.kind === "airflow" ? "a forced-air server PCIe bay" : b.kind === "pcie" ? "a workstation PCIe bay" : b.kind.toUpperCase()}. Choose another platform.`,
        );
      if (
        b.kind.startsWith("sxm") &&
        h.boards.some((x) => x !== null && x !== sku)
      )
        throw Error("Match all modules on this SXM baseboard.");
      if (b.width > spec.width)
        throw Error(
          `Needs ${b.width} slots per bay. This chassis allows ${spec.width}.`,
        );
      if (spec.length && !integer(b.length, 1, spec.length))
        throw Error(
          `Needs ${b.length} mm clearance. Only ${spec.length} mm available.`,
        );
      if (b.watts > spec.perBay)
        throw Error(`Needs ${b.watts} W. Each bay allows ${spec.perBay} W.`);
      if (b.psu > h.psu)
        throw Error(`This card specifies at least ${b.psu} W system power.`);
      watts += b.watts;
    }
    if (watts > h.psu)
      throw Error(
        `${watts} W required. Upgrade the ${h.psu} W power supply or remove a card.`,
      );
    return watts;
  }
  function replaceBoard(h, slot, sku) {
    if (!integer(slot, 0, system(h).bays - 1))
      throw Error("Choose an available bay.");
    const boards = h.boards.slice();
    if (boards[slot] != null && sku !== null)
      throw Error("Remove the installed card first.");
    while (boards.length <= slot) boards.push(null);
    boards[slot] = sku;
    while (boards.length && boards.at(-1) === null) boards.pop();
    const next = { ...h, boards };
    fit(next);
    return next;
  }
  function settings(id, raw) {
    if (raw === undefined) return {};
    if (!raw || typeof raw !== "object" || Array.isArray(raw))
      throw Error("Invalid device attributes.");
    const { profile: kind, floor = "", rack = "" } = raw;
    if (id[0] === "h" ? !hostProfiles.includes(kind) : kind !== id[0])
      throw Error("Incompatible device profile.");
    for (const value of [floor, rack]) {
      if (
        typeof value !== "string" ||
        !/^[a-zA-Z0-9 ._-]{0,32}$/.test(value) ||
        value !== value.trim()
      )
        throw Error("Use a short floor or rack label without outer spaces.");
    }
    const hardware = { profile: kind, floor, rack };
    if ((kind === "r" || kind === "s") && raw.chassis !== undefined) {
      hardware.chassis = raw.chassis;
      networkChassis(hardware);
    }
    const { defaults, limits } = catalog();
    if (Object.hasOwn(defaults, kind)) {
      hardware.chassis =
        raw.chassis === undefined ? defaults[kind] : raw.chassis;
      hardware.psu = raw.psu === undefined ? system(hardware).psu : raw.psu;
      hardware.boards =
        raw.boards === undefined ? [] : structuredClone(raw.boards);
      fit(hardware);
      const { model = "" } = raw;
      if (model !== "" && !label(model))
        throw Error("Use a model label up to 64 characters.");
      hardware.model = model;
      for (const [key, max] of Object.entries(limits)) {
        if (!model) continue;
        const value = raw[key];
        if (!Number.isInteger(value) || value < 1 || value > max)
          throw Error(key + " must be a whole number from 1 to " + max + ".");
        hardware[key] = value;
      }
    }
    if (Object.keys(raw).some((k) => !Object.hasOwn(hardware, k)))
      throw Error("Unexpected fields for this profile.");
    return { hardware };
  }
  function placement(n) {
    const h = n.hardware;
    if (!h?.model) return null;
    const perCard = h.boards.map((id) =>
      id === null ? 0 : Math.floor(card(id).gb / h.memory),
    );
    const capacity = perCard.reduce((a, b) => a + b, 0);
    return { perCard, capacity, missing: Math.max(0, h.replicas - capacity) };
  }
  function workload(n) {
    const plan = placement(n);
    if (!plan) return "No model planned.";
    const { model, replicas, memory } = n.hardware;
    return (
      model +
      " · " +
      replicas +
      " × " +
      memory +
      " GB\n" +
      (plan.perCard.join(" / ") || "0") +
      " per bay · " +
      plan.capacity +
      " total capacity\n" +
      (plan.missing
        ? "Replica shortfall · " + plan.missing
        : "All requested replicas fit")
    );
  }
  function describe(n) {
    const h = n.hardware;
    return [
      types[profile(n)],
      h?.chassis && !h.boards && networkChassis(h).label,
      h?.floor && "Floor " + h.floor,
      h?.rack && "Rack " + h.rack,
      h?.boards && system(h).label + " · " + fit(h) + " / " + h.psu + " W",
      ...(h?.boards || []).map(
        (sku, i) =>
          sku &&
          "Bay " +
            (i + 1) +
            " · " +
            (typeof sku === "string" ? "" : "Custom ") +
            card(sku).name,
      ),
      h?.model && workload(n),
    ]
      .filter(Boolean)
      .join("\n");
  }
  return {
    types,
    hostProfiles,
    get limits() {
      return catalog().limits;
    },
    profile,
    settings,
    placement,
    workload,
    describe,
    system,
    networkChassis,
    fit,
    catalog,
    card,
    customBoards,
    replaceBoard,
  };
})();
if (typeof module !== "undefined") module.exports = labHardware;
