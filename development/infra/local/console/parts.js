"use strict";
// Only catalog IDs from this panel's current drag can be installed.
const partsPanel = ((hw) => {
  const config = (n) =>
    n.hardware || hw.settings(n.id, { profile: "h" }).hardware;
  const modes = {
    pcie: "PCIe",
    airflow: "Server PCIe",
    sxm4: "SXM4",
    sxm5: "SXM5",
  };
  function render(n) {
    const h = config(n),
      s = hw.system(h),
      watts = hw.fit(h);
    const { cards, systems } = hw.catalog();
    return `<section id="parts">
      <div class="spread"><h3>GPU bays</h3><b>${watts} / ${h.psu} W</b></div>
      <div class="devicefield"><label>Platform<select id="platform">${Object.entries(
        systems,
      )
        .filter(([, p]) => p.profiles.includes(h.profile))
        .map(
          ([key, p]) =>
            `<option value="${key}" ${key === h.chassis ? "selected" : ""}>${p.label}</option>`,
        )
        .join("")}</select></label>
      <label>PSU (W)<input type="number" id="psu" value="${h.psu}" min="${s.base}" max="10000"></label><button id="apply-power">Apply</button></div>
      <small>${modes[s.kind]} · ${s.base} W base · ${s.perBay} W per bay${s.width ? " · " + s.width + " slots · " + s.length + " mm" : ""}</small>
      <div class="bays">${Array.from({ length: s.bays }, (_, i) => {
        const sku = h.boards[i],
          part = sku && hw.card(sku);
        return `<button data-bay="${i}" class="${part ? "occupied" : ""}" title="${part ? "Remove board" : "Install selected GPU"}"><b>${i + 1}</b><span>${part ? (typeof sku === "string" ? "" : "Custom · ") + esc(part.name) : "Drop GPU here"}<small>${part ? part.gb + " GB · " + part.watts + " W · Remove" : "Empty bay"}</small></span></button>`;
      }).join("")}</div>
      <output role="status" id="part-message">Drag a board or choose one, then select a bay.</output>
      <label>GPU catalog · ${Object.keys(cards).length} built-in<input id="find-card" type="search" placeholder="Filter by name, memory or power" maxlength="64"></label>
      <label class="checkline"><input type="checkbox" id="fits-bay">Fits the current chassis and power budget</label>
      <div class="part-list"></div>
      <details id="custom-board"><summary>Custom PCIe board</summary>
        <label>Board name<input id="board-name" maxlength="64"></label>
        <label>Cooling<select id="board-kind"><option value="pcie">Workstation</option><option value="airflow">Forced-air server</option></select></label>
        <div class="pair">${Object.entries({
          gb: "VRAM (GB)",
          watts: "Power (W)",
          length: "Length (mm)",
          width: "Slot width",
          psu: "Minimum PSU (W)",
        })
          .map(
            ([k, v]) =>
              `<label>${v}<input id="board-${k}" type="number" min="${k === "psu" ? 0 : 1}"></label>`,
          )
          .join("")}</div>
        <button id="select-board">Select custom board</button>
      </details><small>Lab power and clearance estimates. Check platform and vendor support separately.</small></section>`;
  }
  function bind(n, nodes, change, bindPlacement) {
    const h = config(n),
      root = $("#parts"),
      msg = $("#part-message");
    let chosen, draft;
    const list = root.querySelector(".part-list");
    const buttons = new Map();
    function choose(id) {
      chosen = id;
      for (const [b, value] of buttons)
        b.setAttribute("aria-pressed", String(value === id));
      msg.textContent = hw.card(id).name + " · Select an empty bay.";
    }
    function commit(make) {
      try {
        const next = hw.settings(n.id, make());
        change(() => Object.assign(n, next), n.id);
      } catch (e) {
        msg.textContent = e.message;
      }
    }
    $("#platform").onchange = (e) =>
      ($("#psu").value = hw.catalog().systems[e.target.value].psu);
    $("#apply-power").onclick = () =>
      commit(() => ({
        ...h,
        chassis: $("#platform").value,
        psu: $("#psu").valueAsNumber,
      }));
    const search = $("#find-card"),
      fits = $("#fits-bay");
    const free = Array.from({ length: hw.system(h).bays }, (_, i) => i).find(
      (i) => h.boards[i] == null,
    );
    function filter() {
      const q = search.value.trim().toLowerCase();
      let count = 0;
      for (const b of buttons.keys()) {
        b.hidden =
          !b.textContent.toLowerCase().includes(q) ||
          (fits.checked && b.dataset.fits !== "true");
        if (!b.hidden) count++;
      }
      msg.textContent = count
        ? `${count} shown · Select a board, then an empty bay.`
        : fits.checked && free === undefined
          ? "All bays occupied. Remove a board first."
          : fits.checked
            ? "No matching boards fit the applied settings."
            : "No match. Enter a custom board below.";
      chosen = undefined;
      for (const b of buttons.keys()) b.setAttribute("aria-pressed", "false");
    }
    search.oninput = filter;
    fits.onchange = filter;
    $("#select-board").onclick = () => {
      const custom = {
        name: $("#board-name").value.trim(),
        kind: $("#board-kind").value,
      };
      for (const k of ["gb", "watts", "length", "width", "psu"])
        custom[k] = $("#board-" + k).valueAsNumber;
      try {
        hw.card(custom);
        if (draft) {
          buttons.delete(draft);
          draft.remove();
        }
        search.value = "";
        fits.checked = false;
        filter();
        draft = option(custom);
        list.prepend(draft);
        choose(custom);
        $("#custom-board").open = false;
        list.scrollTop = 0;
        msg.scrollIntoView({ block: "center" });
      } catch (e) {
        chosen = undefined;
        msg.textContent = e.message;
      }
    };
    function option(id) {
      const p = hw.card(id);
      const b = document.createElement("button");
      const custom = typeof id !== "string";
      // Every bay within a chassis shares the same limits. Use the actual
      // installation validator, including the other boards already present.
      if (free !== undefined) {
        try {
          hw.replaceBoard(h, free, id);
          b.dataset.fits = "true";
        } catch (error) {
          b.title = error.message;
        }
      }
      b.innerHTML = `<b>${custom ? "Custom · " : ""}${esc(p.name)}</b><small>${modes[p.kind]} · ${p.gb} GB · ${p.watts} W${p.width ? " · " + p.width + " slot" + (p.width > 1 ? "s" : "") + " · " + p.length + " mm" : ""}${p.psu ? " · " + p.psu + " W PSU" : ""}</small>`;
      b.setAttribute("aria-pressed", "false");
      buttons.set(b, id);
      b.onclick = () => choose(id);
      bindPlacement(
        b,
        (hit) => (root.contains(hit) ? hit?.closest("[data-bay]") : null),
        (bay) => install(+bay.dataset.bay, id),
      );
      return b;
    }
    const custom = hw.customBoards(nodes);
    list.append(...[...custom, ...Object.keys(hw.catalog().cards)].map(option));
    if (custom.length)
      msg.textContent = "Custom boards in this project appear first.";
    function install(slot, id) {
      if (
        $("#platform").value !== h.chassis ||
        $("#psu").valueAsNumber !== h.psu
      ) {
        msg.textContent = "Apply platform and power changes first.";
        return;
      }
      if (id === undefined) {
        msg.textContent = "Choose a board below first.";
        return;
      }
      commit(() => hw.replaceBoard(h, slot, id));
    }
    for (const b of root.querySelectorAll("[data-bay]")) {
      const slot = +b.dataset.bay;
      b.onclick = () => install(slot, h.boards[slot] ? null : chosen);
    }
  }
  return { render, bind };
})(labHardware);
