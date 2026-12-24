// What the charts show: activity over time, rankings, the communication matrix, and the course of
// process values. Loaded before app.js, whose helpers (escapeHtml, setHtml, api, labelOf, ...) and
// latest snapshot are used only once the page is running.

/* exported startInsights, renderInsights, trendFor, isOutsideLearned, alertTime, clearAlertTime, activityImportFinished */

// ------------------------------------------------------------ activity over time
const activityPanel = document.getElementById("section-activity");
const activityRange = document.getElementById("activity-range");
const activityInfo = document.getElementById("activity-info");
const activityTable = document.getElementById("activity-table");
const activityTableToggle = document.getElementById("activity-table-toggle");
const alertTimeChip = document.getElementById("alert-time");

const HOUR_MS = 3600000;
const RELATIVE_RANGES = [[HOUR_MS, "Last hour"], [6 * HOUR_MS, "Last 6 hours"], [24 * HOUR_MS, "Last 24 hours"], [7 * 24 * HOUR_MS, "Last 7 days"], [90 * 24 * HOUR_MS, "Last 90 days"]];

const activity = { range: { last: HOUR_MS }, chosen: false, data: null, request: 0, known: null, followImport: false };
/** Alerts are limited to those active in this time: { from, to } or null. */
let alertTime = null;

const activityChart = new ActivityChart(document.getElementById("activity-chart"), {
  onPick: (from, to, severity) => {
    alertTime = { from, to };
    if (severity) alertSeverity.value = severity;
    alertTimeChip.hidden = false;
    alertTimeChip.textContent = `${spanText(from, to)} ✕`;
    renderAlerts(latestSnapshot.alerts || []);
    document.getElementById("section-alerts").scrollIntoView({ behavior: "smooth", block: "start" });
  },
  onZoom: (from, to) => chooseRange({ from, to, zoomed: true }),
});

function clearAlertTime() {
  alertTime = null;
  alertTimeChip.hidden = true;
}
alertTimeChip.addEventListener("click", () => {
  clearAlertTime();
  renderAlerts(latestSnapshot.alerts || []);
});

function rangeKey(range) {
  return range.last ? `last:${range.last}` : range.zoomed ? "zoom" : `from:${range.from}`;
}

function chooseRange(range) {
  activity.range = range;
  activity.chosen = true;
  loadActivity();
}

function renderRangeOptions() {
  const { data, range } = activity;
  const option = (key, label) => `<option value="${key}">${escapeHtml(label)}</option>`;
  // A period that is still going on has no end yet.
  const periods = data.periods.map(([from, to]) => option(`from:${from}`, data.now - to < 3 * HOUR_MS ? `Since ${timeText(from, "both")}` : spanText(from, to)));
  const shown = range.zoomed ? option("zoom", `Zoomed: ${spanText(range.from, range.to)}`) : "";
  setHtml(activityRange, shown + RELATIVE_RANGES.map(([ms, label]) => option(`last:${ms}`, label)).join("")
    + (periods.length ? `<optgroup label="Recorded periods">${periods.join("")}</optgroup>` : ""));
  activityRange.value = rangeKey(range);
}

activityRange.addEventListener("change", () => {
  const [kind, value] = activityRange.value.split(":");
  if (kind === "last") chooseRange({ last: Number(value) });
  if (kind === "from") chooseRange(periodRange(activity.data.periods.find(([from]) => from === Number(value))));
});

function periodRange([from, to]) {
  // The end is left open while the period goes on.
  return activity.data.now - to < 3 * HOUR_MS ? { from } : { from, to };
}

async function loadActivity() {
  const request = ++activity.request;
  const { last, from, to } = activity.range;
  let data;
  try {
    const response = await api(`/api/history?${last ? `last=${last}` : `from=${from}${to ? `&to=${to}` : ""}`}`);
    if (!response.ok) return;
    data = await response.json();
  } catch {
    return; // the connection is being restored elsewhere
  }
  if (request !== activity.request) return; // a newer choice is on its way
  const imported = activity.followImport && activity.known
    ? data.periods.find(([start]) => !activity.known.has(start)) : null;
  activity.data = data;
  activity.known = new Set(data.periods.map(([start]) => start));
  if (activity.followImport) {
    activity.followImport = false;
    if (imported) {
      activity.range = periodRange(imported);
      loadActivity();
      return;
    }
  }
  if (!activity.chosen && activity.range.last && !data.rows.length && data.periods.length) {
    activity.range = periodRange(data.periods[0]); // nothing recent: show the latest recording
    loadActivity();
    return;
  }
  renderRangeOptions();
  activityChart.update(data);
  renderActivityText(data);
}

function renderActivityText(data) {
  const total = (i) => data.rows.reduce((sum, row) => sum + row[i], 0);
  const detections = [4, 5, 6, 7].reduce((sum, i) => sum + total(i), 0);
  activityInfo.textContent = data.rows.length
    ? `${spanText(data.from, data.to)} · ${compact(total(1))} packets · ${compact(total(3))} device-changing commands · ${compact(detections)} detections`
    : `${spanText(data.from, data.to)} · nothing observed`;
  if (activityTable.hidden) return;
  setHtml(activityTable, `<table class="alerts-table activity-numbers">
    <thead><tr><th>Time (${escapeHtml(stepText(data.step))} each)</th><th>Packets/s</th><th>Packets</th><th>Bytes</th><th>Commands</th>${CHART.severity.map(([, label]) => `<th>${label}</th>`).join("")}</tr></thead>
    <tbody>${[...data.rows].reverse().map(([start, packets, bytes, commands, c, h, m, l, observed]) => `<tr>
      <td class="mono">${timeText(start, data.step < 60000 ? "seconds" : "clock")} <small>${timeText(start, "date")}</small></td>
      <td class="mono">${rateText(packets / Math.max(1, observed / 1000))}</td>
      ${[packets, bytes, commands, c, h, m, l].map((v) => `<td class="mono">${v.toLocaleString("en-US")}</td>`).join("")}</tr>`).join("")
      || '<tr><td colspan="9" class="empty-row">Nothing observed in this period.</td></tr>'}</tbody></table>`);
}

activityTableToggle.addEventListener("click", () => {
  activityTable.hidden = !activityTable.hidden;
  activityTableToggle.setAttribute("aria-pressed", String(!activityTable.hidden));
  if (activity.data) renderActivityText(activity.data);
});

/** A capture file was analysed: show the period it covers, if it is a new one. */
function activityImportFinished() {
  activity.followImport = true;
  loadActivity();
}

// ------------------------------------------------------------ rankings and matrix
const insightPanel = document.getElementById("section-insights");
const matrixPanel = document.getElementById("section-matrix");
const matrixMetric = document.getElementById("matrix-metric");
const matrixBody = document.getElementById("matrix-body");
const matrixInfo = document.getElementById("matrix-info");
const INTERNET = "~internet";
const insights = { visible: new Set(), due: 0, spent: 0, drawnFor: null, timer: 0 };

/** Called by app.js once it is ready: from here on things happen on their own. */
function startInsights() {
  loadActivity();
  setInterval(() => {
    const { last, to } = activity.range;
    if (!document.hidden && (last || !to) && !activityChart.drag) loadActivity();
  }, 10000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) loadActivity(); });

  const seen = new IntersectionObserver((entries) => {
    entries.forEach((e) => insights.visible[e.isIntersecting ? "add" : "delete"](e.target));
    renderInsights();
  }, { rootMargin: "300px" });
  seen.observe(insightPanel);
  seen.observe(matrixPanel);
  let width = 0;
  new ResizeObserver(() => {
    if (matrixBody.clientWidth === width) return; // its height follows from what is drawn
    width = matrixBody.clientWidth;
    renderInsights(true);
  }).observe(matrixBody);
}
matrixMetric.addEventListener("change", () => renderInsights(true));

/** Drawn only while on screen, and on a very large network less often than snapshots arrive. */
function renderInsights(force = false) {
  if (force) insights.drawnFor = null; // also when it is drawn only later, once on screen
  if (!insights.visible.size) return;
  if (!force && insights.drawnFor === latestSnapshot) return;
  const now = performance.now();
  if (!force && now < insights.due) {
    clearTimeout(insights.timer);
    insights.timer = setTimeout(renderInsights, insights.due - now);
    return;
  }
  insights.drawnFor = latestSnapshot;
  drawRankings(latestSnapshot);
  drawMatrix(latestSnapshot);
  insights.due = performance.now() + 20 * (performance.now() - now);
}

/** Text shown by the shared tooltip: a title, then lines of "value|name". */
function tipAttribute(title, lines) {
  return `data-tip="${escapeHtml([title, ...lines.map(([value, name]) => `${value}\t${name}`)].join("\n"))}"`;
}

function nameOf(id) {
  if (id === INTERNET) return "Internet";
  const asset = assetById(id);
  return asset ? displayName(asset) : labelOf(id);
}

/** rows: { name, value, share (0..1), parts: [[share, color]], attributes } */
function barRows(rows, empty) {
  if (!rows.length) return `<p class="insight-empty">${escapeHtml(empty)}</p>`;
  return rows.map((row) => {
    const inner = `<span class="bar-name">${escapeHtml(row.name)}</span><span class="bar-value">${escapeHtml(row.value)}</span>
      <span class="bar-track">${row.parts.map(([share, color]) => `<i style="width:${(share * 100).toFixed(2)}%;background:${color}"></i>`).join("")}</span>`;
    return row.fixed ? `<div class="bar-row" tabindex="0" ${row.attributes}>${inner}</div>` : `<button type="button" class="bar-row" ${row.attributes}>${inner}</button>`;
  }).join("");
}

const TOP = 7;

function drawRankings(snapshot) {
  const protocols = new Map(), senders = new Map();
  for (const link of snapshot.links || []) {
    const p = protocols.get(link.protocol) || { packets: 0, bytes: 0, links: 0 };
    p.packets += link.packets; p.bytes += link.bytes; p.links += 1;
    protocols.set(link.protocol, p);
    if (link.commands) {
      const s = senders.get(link.source) || { commands: 0, targets: new Set(), protocols: new Set() };
      s.commands += link.commands; s.targets.add(link.target); s.protocols.add(link.protocol);
      senders.set(link.source, s);
    }
  }

  const byPackets = [...protocols].sort((a, b) => b[1].packets - a[1].packets);
  const all = byPackets.reduce((sum, [, p]) => sum + p.packets, 0) || 1;
  const rest = byPackets.slice(byPackets.length > TOP + 1 ? TOP : byPackets.length);
  const shown = byPackets.slice(0, byPackets.length - rest.length);
  if (rest.length) {
    shown.push([null, rest.reduce((sum, [, p]) => ({ packets: sum.packets + p.packets, bytes: sum.bytes + p.bytes, links: sum.links + p.links }), { packets: 0, bytes: 0, links: 0 })]);
  }
  const most = Math.max(1, ...shown.map(([, p]) => p.packets));
  const percent = (n) => { const v = (n / all) * 100; return v >= 10 ? `${Math.round(v)}%` : v >= 0.1 ? `${v.toFixed(1)}%` : "<0.1%"; };
  setHtml(document.getElementById("insight-protocols"), barRows(shown.map(([protocol, p]) => ({
    name: protocol ?? `${rest.length} others`, value: percent(p.packets), fixed: protocol === null,
    parts: [[p.packets / most, protocol === null ? "#5f7088" : CHART.traffic]],
    attributes: `${protocol === null ? "" : `data-map-search="${escapeHtml(protocol)}" `}${tipAttribute(protocol ?? rest.slice(0, 12).map(([name]) => name).join(", "), [
      [p.packets.toLocaleString("en-US"), "packets"], [compact(p.bytes), "bytes"], [p.links.toLocaleString("en-US"), p.links === 1 ? "link" : "links"]])}`,
  })), "No communications observed yet."));

  const bySent = [...senders].sort((a, b) => b[1].commands - a[1].commands);
  const mostSent = bySent.length ? bySent[0][1].commands : 1;
  setHtml(document.getElementById("insight-commands"), barRows(bySent.slice(0, TOP + 1).map(([id, s]) => ({
    name: nameOf(id), value: compact(s.commands), parts: [[s.commands / mostSent, CHART.commands]],
    attributes: `data-id="${escapeHtml(id)}" data-show-on-map ${tipAttribute(nameOf(id), [
      [s.commands.toLocaleString("en-US"), "commands"], [String(s.targets.size), s.targets.size === 1 ? "device addressed" : "devices addressed"], [[...s.protocols].slice(0, 4).join(", "), ""]])}`,
  })), "No commands that change a device observed yet."));
  document.getElementById("insight-commands-more").textContent = bySent.length > TOP + 1 ? `${bySent.length - TOP - 1} more senders` : "";

  const origins = new Map();
  const open = (snapshot.alerts || []).filter((a) => a.status === "new");
  for (const alert of open) {
    const counts = origins.get(alert.src) || [0, 0, 0, 0];
    counts[Math.max(0, ["critical", "high", "medium"].indexOf(alert.severity) + 1 || 4) - 1] += 1;
    origins.set(alert.src, counts);
  }
  // Worst first: by the number of critical alerts, then high, and so on.
  const byAlerts = [...origins].sort(([, a], [, b]) => b[0] - a[0] || b[1] - a[1] || b[2] - a[2] || b[3] - a[3]);
  const sum = (counts) => counts.reduce((a, b) => a + b, 0);
  const mostAlerts = Math.max(1, ...byAlerts.map(([, counts]) => sum(counts)));
  setHtml(document.getElementById("insight-alerts"), barRows(byAlerts.slice(0, TOP).map(([id, counts]) => ({
    name: nameOf(id), value: String(sum(counts)),
    parts: counts.map((n, i) => [n / mostAlerts, CHART.severity[i][2]]).filter(([share]) => share > 0),
    attributes: `data-alert-search="${escapeHtml(labelOf(id))}" ${tipAttribute(nameOf(id), counts.map((n, i) => [String(n), CHART.severity[i][1].toLowerCase()]).filter(([n]) => n !== "0"))}`,
  })), "No open alerts."));
  const unseen = ((snapshot.stats || {}).alert_open || 0) - open.length;
  document.getElementById("insight-alerts-more").textContent = [byAlerts.length > TOP ? `${byAlerts.length - TOP} more sources` : "",
    unseen > 0 ? `${open.length} most severe of ${snapshot.stats.alert_open} open alerts` : ""].filter(Boolean).join(" · ");

  const risky = (snapshot.assets || []).filter((a) => a.risk > 0 && (a.vulns || []).some((v) => v.level !== "possible"))
    .sort((a, b) => b.risk - a.risk);
  const colors = Object.fromEntries(CHART.severity.map(([key, , color]) => [key, color]));
  setHtml(document.getElementById("insight-risk"), barRows(risky.slice(0, TOP + 1).map((a) => ({
    name: displayName(a), value: `${a.risk.toFixed(1)} ${CRIT_LABEL[a.risk_level] || ""}`.trim(),
    parts: [[Math.min(1, a.risk / 10), colors[a.risk_level] || colors.low]],
    attributes: `data-id="${escapeHtml(a.id)}" data-show-on-map ${tipAttribute(displayName(a), [
      [a.risk.toFixed(1), "risk of 10"], [String(a.vulns.filter((v) => v.level !== "possible").length), "matching advisories"],
      [String(a.vulns.filter((v) => v.kev && v.level !== "possible").length), "known to be exploited"], [[a.vendor, a.model].filter(Boolean).join(" "), ""]].filter(([value]) => value))}`,
  })), snapshot.vulndb ? "No matching vulnerabilities." : "Upload a vulnerability database to rate assets."));
  document.getElementById("insight-risk-more").textContent = risky.length > TOP + 1 ? `${risky.length - TOP - 1} more assets` : "";
}

/** Order that keeps subnets together: addresses numerically, then hardware addresses, the internet last. */
function matrixOrder(id) {
  const asset = assetById(id);
  return id === INTERNET ? "9" : asset ? ipSortKey(asset) : `1:${id}`;
}

function subnetOf(id) {
  const m = /^(\d+\.\d+\.\d+)\.\d+$/.exec(id);
  return id === INTERNET ? INTERNET : m ? m[1] : "";
}

function drawMatrix(snapshot) {
  const commands = matrixMetric.value === "commands";
  const external = new Map();
  const fold = (id) => {
    let to = external.get(id);
    if (to === undefined) {
      const asset = assetById(id);
      to = NetGraph.isExternal(asset ? asset.ip : id) ? INTERNET : id;
      external.set(id, to);
    }
    return to;
  };
  // First only totals: on a large network most pairs are never drawn.
  const sources = new Map(), targets = new Map();
  const tally = (side, id, count) => {
    const total = side.get(id);
    if (total) total.count += count; else side.set(id, { count, alert: false });
  };
  for (const link of snapshot.links || []) {
    const count = commands ? link.commands : link.packets;
    if (!count) continue;
    const src = fold(link.source), dst = fold(link.target);
    if (src === dst) continue;
    tally(sources, src, count);
    tally(targets, dst, count);
  }
  const alerting = new Set();
  for (const pair of latestAlertPairs) {
    const [a, b] = pair.split("|").map(fold);
    for (const [src, dst] of [[a, b], [b, a]]) {
      if (!sources.has(src) || !targets.has(dst)) continue;
      alerting.add(`${src}|${dst}`);
      sources.get(src).alert = targets.get(dst).alert = true;
    }
  }
  if (!sources.size) {
    matrixInfo.textContent = "Who starts conversations with whom.";
    setHtml(matrixBody, `<p class="insight-empty">${commands ? "No commands that change a device observed yet." : "No communications observed yet."}</p>`);
    return;
  }
  // Where not everything fits, half the places go to the busiest and half to those with alerts, so
  // neither a scan nor normal traffic pushes the other out.
  const width = matrixBody.clientWidth || 900;
  const head = width < 620 ? 104 : 176;
  const pick = (side, most) => {
    const byVolume = [...side].sort(([, a], [, b]) => b.count - a.count);
    const alarmed = byVolume.filter(([, total]) => total.alert).slice(0, Math.ceil(most / 2));
    return [...new Map([...byVolume.slice(0, most - alarmed.length), ...alarmed, ...byVolume.slice(0, most)])].slice(0, most)
      .map(([id]) => id).sort((a, b) => matrixOrder(a).localeCompare(matrixOrder(b)));
  };
  const starts = (list, i) => i > 0 && subnetOf(list[i]) !== subnetOf(list[i - 1]);
  const gaps = (list) => list.filter((_, i) => starts(list, i)).length * 8;
  let columns = pick(targets, Math.max(6, Math.min(40, Math.floor((width - head) / 30))));
  const spare = width - head - columns.length * 30 - gaps(columns);
  if (spare < 0) columns = pick(targets, Math.max(6, columns.length - Math.ceil(-spare / 30)));
  const shown = new Set(columns);
  const cells = new Map(), clients = new Set();
  for (const link of snapshot.links) {
    const dst = fold(link.target), src = fold(link.source);
    if (src === dst || !shown.has(dst) || !(commands ? link.commands : link.packets)) continue;
    const key = `${src}|${dst}`;
    let cell = cells.get(key);
    if (!cell) cells.set(key, cell = { packets: 0, commands: 0, protocols: new Set(), alert: alerting.has(key) });
    cell.packets += link.packets;
    cell.commands += link.commands || 0;
    cell.protocols.add(link.protocol);
    clients.add(src);
  }
  const rows = pick([...sources].filter(([id]) => clients.has(id)), 24);
  columns = columns.filter((dst) => rows.some((src) => cells.has(`${src}|${dst}`)));
  const size = Math.max(28, Math.min(74, Math.floor((width - head - gaps(columns)) / columns.length) - 4));
  const most = [...cells.values()].reduce((max, c) => Math.max(max, commands ? c.commands : c.packets), 1);
  const level = (count) => (most <= 1 ? 4 : Math.min(4, Math.floor((Math.log10(count) / Math.log10(most)) * 5)));
  const heading = (id) => (id === INTERNET ? "Internet" : `<a data-id="${escapeHtml(id)}">${escapeHtml(nameOf(id))}</a>`);
  setHtml(matrixBody, `<table class="matrix" style="--cell:${size}px;--head:${head}px">
    <thead><tr><th class="matrix-corner"><span>Client ↓</span><span>Server →</span></th>${columns.map((id, i) => `<th scope="col" class="${starts(columns, i) ? "apart" : ""}" title="${escapeHtml(nameOf(id))}"><span>${heading(id)}</span></th>`).join("")}</tr></thead>
    <tbody>${rows.map((src, r) => `<tr class="${starts(rows, r) ? "apart" : ""}"><th scope="row" title="${escapeHtml(nameOf(src))}">${heading(src)}</th>${columns.map((dst, i) => {
      const cell = cells.get(`${src}|${dst}`);
      const apart = starts(columns, i) ? "apart" : "";
      if (!cell) return `<td class="${apart}"><i></i></td>`;
      const count = commands ? cell.commands : cell.packets;
      const step = level(count);
      const text = size >= 46 ? compact(count) : "";
      const pair = `${nameOf(src)} → ${nameOf(dst)}`;
      return `<td class="${apart}"><button type="button" class="${step > 2 ? "light" : ""}" style="background:${CHART.ramp[step]}" data-id="${escapeHtml(src === INTERNET ? dst : src)}" data-show-on-map
        aria-label="${escapeHtml(`${pair}: ${count} ${commands ? "commands" : "packets"}${cell.alert ? ", open alert" : ""}`)}"
        ${tipAttribute(pair, [[cell.packets.toLocaleString("en-US"), "packets"], [cell.commands.toLocaleString("en-US"), "commands"],
          [[...cell.protocols].slice(0, 6).join(", "), ""], ...(cell.alert ? [["⚠", "open alert"]] : [])])}>${text}${cell.alert ? '<b class="matrix-alert"></b>' : ""}</button></td>`;
    }).join("")}</tr>`).join("")}</tbody></table>`);
  const hidden = [[sources.size - rows.length, "clients"], [targets.size - columns.length, "servers"]].filter(([n]) => n > 0).map(([n, what]) => `${n} more ${n === 1 ? what.slice(0, -1) : what}`);
  matrixInfo.textContent = `Who starts conversations with whom, ${commands ? "counted in commands that change the server" : "counted in packets both ways"}.`
    + (hidden.length ? ` ${hidden.join(" and ")} with less traffic not shown.` : "");
  document.getElementById("matrix-most").textContent = compact(most);
}

document.addEventListener("click", (event) => {
  const protocol = event.target.closest("[data-map-search]");
  if (protocol) {
    const wanted = protocol.dataset.mapSearch;
    searchInput.value = searchInput.value === wanted ? "" : wanted;
    renderTopologyAndInventory(latestSnapshot, false);
    document.getElementById("section-topology").scrollIntoView({ behavior: "smooth", block: "start" });
    return;
  }
  const origin = event.target.closest("[data-alert-search]");
  if (origin) {
    alertSearch.value = origin.dataset.alertSearch;
    clearAlertTime();
    renderAlerts(latestSnapshot.alerts || []);
    document.getElementById("section-alerts").scrollIntoView({ behavior: "smooth", block: "start" });
  }
});

// ------------------------------------------------------------ course of process values
const courses = { asset: null, at: 0, busy: false, byPoint: new Map() };
const pointKey = (p) => `${p.protocol}|${p.point}|${p.kind}`;

/** The recent course of a point of the selected asset; asks the sensor when there is none yet. */
function trendFor(asset, point) {
  if (courses.asset !== asset.id || Date.now() - courses.at > 5000) loadCourses(asset.id);
  return courses.asset === asset.id ? courses.byPoint.get(pointKey(point)) : undefined;
}

async function loadCourses(id) {
  if (courses.busy) return;
  courses.busy = true;
  try {
    const response = await api(`/api/points?asset=${encodeURIComponent(id)}`);
    const list = response.ok ? await response.json() : [];
    Object.assign(courses, { asset: id, at: Date.now(), byPoint: new Map(list.map((p) => [pointKey(p), p])) });
  } catch {
    Object.assign(courses, { asset: id, at: Date.now(), byPoint: new Map() });
  } finally {
    courses.busy = false;
  }
  if (selectedId) renderAssetDetail(assetById(selectedId));
}

function isOutsideLearned(point) {
  if (!point.learned) return false;
  return point.stateful ? !(point.states || []).includes(point.last) : point.last < point.min || point.last > point.max;
}

document.addEventListener("pointermove", (event) => {
  const course = event.target.closest?.("[data-course]");
  const asset = course && assetById(selectedId);
  const point = asset && (asset.points || []).find((p) => pointKey(p) === course.dataset.course);
  const trend = point && courses.byPoint.get(course.dataset.course);
  if (trend) {
    const box = course.getBoundingClientRect();
    const { bins } = trend;
    const [from, to] = [bins[0][0], bins[bins.length - 1][0]];
    const time = from + (Math.min(1, Math.max(0, (event.clientX - box.left - 6) / (box.width - 12)))) * (to - from);
    const [start, min, max, last] = bins.reduce((a, b) => (Math.abs(b[0] - time) < Math.abs(a[0] - time) ? b : a));
    ChartTip.show(event.clientX, event.clientY, `${timeText(start, "date")}, ${timeText(start, trend.width < 60000 ? "seconds" : "clock")}`, [
      [formatValue(last), point.point, CHART.traffic],
      ...(min !== max ? [[`${formatValue(min)} – ${formatValue(max)}`, `within ${stepText(trend.width)}`]] : []),
      ...(point.learned && !point.stateful ? [[`${formatValue(point.min)} – ${formatValue(point.max)}`, "learned range"]] : []),
    ]);
    ChartTip.owner = course;
    return;
  }
  showTip(event.target.closest?.("[data-tip]"), event.clientX, event.clientY);
});
document.addEventListener("focusin", (event) => {
  const el = event.target.closest?.("[data-tip]");
  if (!el || !el.matches(":focus-visible")) return;
  const box = el.getBoundingClientRect();
  showTip(el, box.left + box.width / 2, box.bottom - 10);
});
document.addEventListener("focusout", () => showTip(null));
document.addEventListener("scroll", () => showTip(null), { passive: true, capture: true });

function showTip(el, x, y) {
  if (!el) {
    if (ChartTip.owner) ChartTip.hide();
    ChartTip.owner = null;
    return;
  }
  const [title, ...lines] = el.dataset.tip.split("\n");
  ChartTip.show(x, y, title, lines.map((line) => line.split("\t")));
  ChartTip.owner = el;
}
