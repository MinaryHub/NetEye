// Chart drawing for the dashboard, without knowledge of the snapshot: the activity timeline (SVG),
// the course of a process value (SVG), and the shared tooltip. No library: the page may only load
// the sensor's own files. The SVG strings below are made of numbers and fixed words only; names from
// the network reach the page through `textContent` or `escapeHtml`.

/* exported ChartTip, ActivityChart, trendChart, CHART, timeText, spanText, stepText, compact, rateText */

const CHART = {
  traffic: "#338ced",
  commands: "#00a888",
  // Status colours: always next to the name of the severity.
  severity: [["critical", "Critical", "#dc3c3d"], ["high", "High", "#f18a59"], ["medium", "Medium", "#fbb315"], ["low", "Low", "#8797ad"]],
  // One hue, dark (few) to light (many), on the panel colour.
  ramp: ["#1757ac", "#2370cd", "#338ced", "#6aabf1", "#b6d5f8"],
};

function compact(n) {
  const cut = (v) => Number(v.toFixed(v < 10 ? 1 : 0)).toLocaleString("en-US");
  return n >= 999.5e6 ? `${cut(n / 1e9)}B` : n >= 999.5e3 ? `${cut(n / 1e6)}M` : n >= 1e4 ? `${cut(n / 1e3)}K` : Math.round(n).toLocaleString("en-US");
}

function rateText(n) {
  return n > 0 && n < 10 ? Number(n.toFixed(n < 0.1 ? 2 : 1)).toString() : compact(n);
}

const TIME_FORMATS = new Map();
function timeText(ms, parts) {
  let format = TIME_FORMATS.get(parts);
  if (!format) {
    const date = { month: "short", day: "numeric" };
    const clock = { hour: "2-digit", minute: "2-digit", hourCycle: "h23" };
    const options = { date, clock, seconds: { ...clock, second: "2-digit" }, both: { ...date, ...clock }, full: { year: "numeric", ...date, ...clock } };
    format = new Intl.DateTimeFormat("en-US", options[parts]);
    TIME_FORMATS.set(parts, format);
  }
  return format.format(new Date(ms));
}

/** "Dec 24, 09:00 – 10:30", with the end's date only where it differs. */
function spanText(from, to) {
  const sameDay = new Date(from).toDateString() === new Date(to).toDateString();
  const thisYear = new Date(from).getFullYear() === new Date().getFullYear();
  const clock = to - from < 600000 ? "seconds" : "clock";
  if (sameDay) return `${thisYear ? timeText(from, "date") : timeText(from, "full").replace(/,[^,]*$/, "")}, ${timeText(from, clock)} – ${timeText(to, clock)}`;
  return `${timeText(from, thisYear ? "both" : "full")} – ${timeText(to, thisYear ? "both" : "full")}`;
}

function stepText(ms) {
  const [n, unit] = ms >= 86400000 ? [ms / 86400000, "day"] : ms >= 3600000 ? [ms / 3600000, "hour"] : ms >= 60000 ? [ms / 60000, "min"] : [ms / 1000, "s"];
  return n === 1 && unit !== "s" ? unit : unit === "day" || unit === "hour" ? `${n} ${unit}s` : `${n} ${unit}`;
}

/** The one tooltip of all charts; follows the pointer and stays inside the window. */
const ChartTip = {
  el: null,
  /** rows: [value, name, colour of its key or nothing] */
  show(x, y, title, rows) {
    if (!this.el) {
      this.el = document.createElement("div");
      this.el.className = "chart-tip";
      this.el.setAttribute("role", "status");
      document.body.appendChild(this.el);
    }
    const line = (tag, text, cls) => {
      const el = document.createElement(tag);
      el.textContent = text;
      if (cls) el.className = cls;
      return el;
    };
    this.el.replaceChildren(...(title ? [line("div", title, "chart-tip-title")] : []), ...rows.map(([value, name, color]) => {
      const row = document.createElement("div");
      row.className = "chart-tip-row";
      const key = document.createElement("i");
      if (color) key.style.background = color;
      row.append(key, line("b", value), line("span", name));
      return row;
    }));
    this.el.hidden = false;
    const { offsetWidth: w, offsetHeight: h } = this.el;
    this.el.style.left = `${Math.max(6, x + 16 + w > innerWidth ? x - w - 12 : x + 16)}px`;
    this.el.style.top = `${Math.max(6, y + 18 + h > innerHeight ? y - h - 10 : y + 18)}px`;
  },
  hide() {
    if (this.el) this.el.hidden = true;
  },
};

/** The next round number at or above a value, for the top of an axis. */
function roundUp(value, whole) {
  if (value <= 0) return 1;
  const base = 10 ** Math.floor(Math.log10(value));
  const top = [1, 2, 2.5, 5, 10].map((m) => m * base).find((v) => v >= value * 0.9999);
  return whole ? Math.max(1, Math.ceil(top)) : top;
}

/** Times on the axis at round local times, far enough apart for their labels. */
function timeTicks(from, to, most) {
  const M = 60000, H = 60 * M, D = 24 * H;
  const steps = [10000, 30000, M, 2 * M, 5 * M, 10 * M, 15 * M, 30 * M, H, 2 * H, 3 * H, 6 * H, 12 * H, D, 2 * D, 7 * D, 14 * D, 30 * D];
  const step = steps.find((s) => (to - from) / s <= most) || steps[steps.length - 1];
  const offset = new Date(from).getTimezoneOffset() * M;
  const ticks = [];
  for (let t = Math.ceil((from - offset) / step) * step + offset; t <= to; t += step) {
    const midnight = (t - offset) % D === 0;
    ticks.push([t, step >= D || midnight ? timeText(t, "date") : timeText(t, step < M ? "seconds" : "clock")]);
  }
  return ticks;
}

/**
 * Traffic, device-changing commands and detections on one time axis: three charts, one crosshair.
 * `onPick(from, to, severity)` when a column is chosen, `onZoom(from, to)` when a range is dragged.
 */
class ActivityChart {
  constructor(root, { onPick, onZoom }) {
    Object.assign(this, { root, onPick, onZoom, data: null, columns: [], at: -1, drag: null, width: 0 });
    root.tabIndex = 0;
    new ResizeObserver(() => {
      if (Math.round(root.clientWidth) !== this.width) this.draw();
    }).observe(root);
    root.addEventListener("pointermove", (e) => this.move(e));
    root.addEventListener("pointerleave", () => { if (!this.drag) this.point(-1); });
    root.addEventListener("pointerdown", (e) => {
      const x = this.local(e).x;
      if (e.button !== 0 || !this.columns.length || x < this.left) return;
      this.drag = { x };
      root.setPointerCapture(e.pointerId);
    });
    root.addEventListener("pointerup", (e) => this.release(e));
    root.addEventListener("pointercancel", () => { this.drag = null; this.select(); });
    root.addEventListener("keydown", (e) => this.key(e));
    root.addEventListener("blur", () => this.point(-1));
  }

  update(data) {
    this.data = data;
    // [start, packets, bytes, commands, critical, high, medium, low, observed ms]
    this.columns = data.rows.map(([start, packets, bytes, commands, c, h, m, l, observed]) => ({
      start, end: start + data.step, packets, bytes, commands, alerts: [c, h, m, l], rate: packets / Math.max(1, observed / 1000),
    }));
    this.draw();
  }

  x(time) {
    const { from, to } = this.data;
    return this.left + ((Math.min(to, Math.max(from, time)) - from) / (to - from)) * this.plot;
  }

  time(x) {
    const { from, to } = this.data;
    return from + (Math.min(1, Math.max(0, (x - this.left) / this.plot))) * (to - from);
  }

  draw() {
    this.width = Math.round(this.root.clientWidth);
    if (!this.data || !this.width) return;
    const { data, columns, width } = this;
    const narrow = width < 620;
    this.left = narrow ? 94 : 118;
    this.plot = Math.max(40, width - this.left - 14);
    const right = this.left + this.plot;
    const lanes = { traffic: [10, 76], commands: [106, 146], alerts: 172 };
    const rowHeight = 12, rowGap = 3;
    this.rows = CHART.severity.map((s, i) => lanes.alerts + i * (rowHeight + rowGap));
    const bottom = lanes.alerts + 4 * (rowHeight + rowGap);
    const height = bottom + 22;
    this.bottom = bottom;
    const n = (v) => Number(v.toFixed(1));
    const out = [];

    const ticks = timeTicks(data.from, data.to, Math.max(2, Math.floor(this.plot / 78)));
    out.push(`<g class="grid">${ticks.map(([t]) => `<path d="M${n(this.x(t))} 6V${bottom}"/>`).join("")}</g>`);
    out.push(`<g class="axis">${ticks.map(([t, label]) => {
      const x = this.x(t);
      const anchor = x > right - 24 ? "end" : x < this.left + 18 ? "start" : "middle";
      return `<text x="${n(x)}" y="${bottom + 15}" text-anchor="${anchor}">${label}</text>`;
    }).join("")}</g>`);

    const lane = ([top, base], title, unit, max, format) => {
      out.push(`<text class="lane" x="0" y="${top + 8}">${title}</text><text class="unit" x="0" y="${top + 21}">${unit}</text>`
        + `<g class="axis"><text x="${this.left - 7}" y="${top + 6}" text-anchor="end">${format(max)}</text>`
        + `<text x="${this.left - 7}" y="${base + 1}" text-anchor="end">0</text></g>`
        + `<g class="grid"><path d="M${this.left} ${top}H${right}"/></g><path class="base" d="M${this.left} ${base}H${right}"/>`);
    };

    // Traffic: a stepped area, one step per column; broken where nothing was observed.
    const topRate = roundUp(Math.max(0, ...columns.map((c) => c.rate)), false);
    lane(lanes.traffic, "Traffic", "packets/s", topRate, rateText);
    const [t0, t1] = lanes.traffic;
    const y = (rate) => n(t1 - (rate / topRate) * (t1 - t0));
    let line = "", area = "";
    columns.forEach((c, i) => {
      const joined = i > 0 && columns[i - 1].end === c.start;
      const last = i + 1 >= columns.length || columns[i + 1].start !== c.end;
      const [xa, xb] = [n(this.x(c.start)), n(this.x(c.end))];
      line += joined ? `V${y(c.rate)}H${xb}` : `M${xa} ${y(c.rate)}H${xb}`;
      area += (joined ? "" : `M${xa} ${t1}`) + `V${y(c.rate)}H${xb}` + (last ? `V${t1}Z` : "");
    });
    out.push(`<path class="area" d="${area}"/><path class="line" d="${line}"/>`);

    // Commands: a bar per column.
    const topCommands = roundUp(Math.max(0, ...columns.map((c) => c.commands)), true);
    lane(lanes.commands, "Commands", `per ${stepText(data.step)}`, topCommands, compact);
    const [c0, c1] = lanes.commands;
    const slot = (this.plot * data.step) / (data.to - data.from);
    const bar = Math.min(24, Math.max(1.5, slot - (slot > 5 ? 2 : slot > 3 ? 1 : 0)));
    const round = Math.min(4, bar / 2);
    out.push(`<path class="bars" d="${columns.filter((c) => c.commands).map((c) => {
      const h = Math.max(3, (c.commands / topCommands) * (c1 - c0));
      const r = Math.min(round, h / 2);
      const xa = (this.x(c.start) + this.x(c.end) - bar) / 2;
      return `M${n(xa)} ${c1}v${n(r - h)}q0 ${n(-r)} ${n(r)} ${n(-r)}h${n(bar - 2 * r)}q${n(r)} 0 ${n(r)} ${n(r)}v${n(h - r)}z`;
    }).join("")}"/>`);

    // Detections: one strip per severity, so a single critical one is not lost among many others.
    CHART.severity.forEach(([, label, color], s) => {
      const top = this.rows[s];
      out.push(`<text class="lane small" x="0" y="${top + 10}">${label}</text>`);
      const total = columns.reduce((sum, c) => sum + c.alerts[s], 0);
      out.push(`<g class="axis"><text x="${this.left - 7}" y="${top + 10}" text-anchor="end">${compact(total)}</text></g>`);
      const cells = [[], [], [], [], []];
      for (const c of columns) {
        const count = c.alerts[s];
        const xa = this.x(c.start), w = this.x(c.end) - xa;
        const gap = w > 5 ? 2 : w > 3 ? 1 : 0;
        cells[count ? Math.min(4, 1 + Math.floor(Math.log10(count))) : 0].push(`M${n(xa)} ${top}h${n(Math.max(1.5, w - gap))}v${rowHeight}H${n(xa)}z`);
      }
      out.push(`<path class="observed" d="${cells[0].join("")}"/>`);
      // A single one is already plain to see; more of them are brighter still.
      [0.72, 0.82, 0.91, 1].forEach((opacity, i) => {
        if (cells[i + 1].length) out.push(`<path fill="${color}" opacity="${opacity}" d="${cells[i + 1].join("")}"/>`);
      });
    });
    out.push(`<text class="lane" x="0" y="${lanes.alerts - 8}">Detections</text>`);
    if (!columns.length) out.push(`<text class="none" x="${n(this.left + this.plot / 2)}" y="${(lanes.traffic[0] + bottom) / 2}" text-anchor="middle">Nothing observed in this period</text>`);

    const sum = (f) => columns.reduce((total, c) => total + f(c), 0);
    const summary = `${compact(sum((c) => c.packets))} packets, ${compact(sum((c) => c.commands))} commands and ${compact(sum((c) => c.alerts.reduce((a, b) => a + b, 0)))} detections. Arrow keys read single columns.`;
    this.root.innerHTML = `<svg width="${width}" height="${height}" role="img" aria-label="Activity over time: ${summary}">`
      + `<rect class="selection" y="6" height="${bottom - 6}" width="0"/>${out.join("")}<rect class="cross" y="6" width="1" height="${bottom - 6}" visibility="hidden"/></svg>`;
    this.cross = this.root.querySelector(".cross");
    this.selection = this.root.querySelector(".selection");
    if (this.at >= 0) this.point(Math.min(this.at, columns.length - 1), this.pointer);
  }

  local(event) {
    const box = this.root.getBoundingClientRect();
    return { x: event.clientX - box.left, y: event.clientY - box.top };
  }

  /** Index of the column under or next to a position. */
  nearest(x) {
    const time = this.time(x);
    let best = -1, distance = Infinity;
    this.columns.forEach((c, i) => {
      const d = time < c.start ? c.start - time : time > c.end ? time - c.end : 0;
      if (d < distance) { distance = d; best = i; }
    });
    return best;
  }

  move(event) {
    if (!this.columns.length) return;
    const { x } = this.local(event);
    if (this.drag) this.select(this.drag.x, x);
    this.pointer = { x: event.clientX, y: event.clientY };
    this.point(x < this.left - 4 && !this.drag ? -1 : this.nearest(x), this.pointer);
  }

  point(index, pointer) {
    this.at = index;
    const c = this.columns[index];
    if (!c || !this.cross) {
      this.cross?.setAttribute("visibility", "hidden");
      ChartTip.hide();
      return;
    }
    const x = (this.x(c.start) + this.x(c.end)) / 2;
    this.cross.setAttribute("x", x.toFixed(1));
    this.cross.setAttribute("visibility", "visible");
    const box = this.root.getBoundingClientRect();
    const at = pointer || { x: box.left + x, y: box.top + 40 };
    ChartTip.show(at.x, at.y, spanText(c.start, c.end), [
      [rateText(c.rate), "packets/s", CHART.traffic],
      [compact(c.packets), `packets, ${compact(c.bytes)} bytes`],
      [compact(c.commands), c.commands === 1 ? "command" : "commands", CHART.commands],
      ...CHART.severity.map(([, label, color], i) => [compact(c.alerts[i]), `${label.toLowerCase()} detections`, color]).filter((r, i) => c.alerts[i]),
    ]);
  }

  select(a, b) {
    if (!this.selection) return;
    const [x, w] = a === undefined ? [0, 0] : [Math.max(this.left, Math.min(a, b)), Math.abs(a - b)];
    this.selection.setAttribute("x", x.toFixed(1));
    this.selection.setAttribute("width", w.toFixed(1));
  }

  release(event) {
    if (!this.drag) return;
    const { x, y } = this.local(event);
    const start = this.drag.x;
    this.drag = null;
    this.select();
    if (Math.abs(x - start) > 6) {
      const [from, to] = [this.time(Math.min(x, start)), this.time(Math.max(x, start))];
      const middle = (from + to) / 2, half = Math.max(30000, (to - from) / 2);
      this.onZoom(Math.round(middle - half), Math.round(middle + half));
      return;
    }
    const c = this.columns[this.nearest(x)];
    const row = this.rows.findIndex((top) => y >= top - 1 && y < top + 14);
    if (c) this.onPick(c.start, c.end, row >= 0 && c.alerts[row] ? CHART.severity[row][0] : "");
  }

  key(event) {
    const last = this.columns.length - 1;
    if (last < 0) return;
    const to = { ArrowLeft: this.at < 0 ? last : Math.max(0, this.at - 1), ArrowRight: this.at < 0 ? 0 : Math.min(last, this.at + 1), Home: 0, End: last }[event.key];
    if (to !== undefined) {
      event.preventDefault();
      this.pointer = null;
      this.point(to);
    } else if (event.key === "Enter" && this.at >= 0) {
      event.preventDefault();
      this.onPick(this.columns[this.at].start, this.columns[this.at].end, "");
    } else if (event.key === "Escape") {
      this.point(-1);
    }
  }
}

/** Place of a value's bins in a small chart: { x(time), y(value), top, bottom } */
function trendScale(point, trend, width, height) {
  const bins = trend.bins;
  const band = point.learned > 0 && !point.stateful ? [point.min, point.max] : [];
  const levels = point.learned > 0 && point.stateful ? point.states : [];
  let low = Infinity, high = -Infinity;
  for (const [, min, max] of bins) { low = Math.min(low, min); high = Math.max(high, max); }
  for (const v of [...band, ...levels]) { low = Math.min(low, v); high = Math.max(high, v); }
  if (low === high) { low -= 1; high += 1; }
  const pad = 6, from = bins[0][0], to = bins[bins.length - 1][0];
  return {
    band,
    x: (t) => pad + ((t - from) / Math.max(1, to - from)) * (width - 2 * pad),
    y: (v) => height - pad - ((v - low) / (high - low)) * (height - 2 * pad),
  };
}

/**
 * The course of one process value: extremes per bin as a wash, the value as a line, the learned
 * range behind it. A written value holds until the next write, a measured one is joined directly.
 */
function trendChart(point, trend, width, height, outside) {
  const bins = trend.bins;
  if (bins.length < 2) return "";
  const { band, x, y } = trendScale(point, trend, width, height);
  const n = (v) => Number(v.toFixed(1));
  const holds = point.kind !== "read" || point.stateful;
  const line = bins.map(([t, , , last], i) => i === 0 ? `M${n(x(t))} ${n(y(last))}` : holds ? `H${n(x(t))}V${n(y(last))}` : `L${n(x(t))} ${n(y(last))}`).join("");
  const wash = bins.some(([, min, max]) => min !== max)
    ? `<path class="trend-wash" d="${bins.map(([t, , max], i) => `${i ? "L" : "M"}${n(x(t))} ${n(y(max))}`).join("")}${[...bins].reverse().map(([t, min]) => `L${n(x(t))} ${n(y(min))}`).join("")}Z"/>` : "";
  const [t, , , last] = bins[bins.length - 1];
  const learned = band.length ? `<rect class="trend-band" x="0" width="${width}" y="${n(y(band[1]) - 1)}" height="${n(Math.max(2, y(band[0]) - y(band[1]) + 2))}"/>` : "";
  return `<svg class="trend" width="${width}" height="${height}" aria-hidden="true">${learned}${wash}<path class="trend-line" d="${line}"/>`
    + `<circle class="trend-end${outside ? " outside" : ""}" cx="${n(x(t))}" cy="${n(y(last))}" r="4"/></svg>`;
}
