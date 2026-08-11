"""The console markup, kept apart from the routing so both stay readable.

Design notes. The interface is monospace-led because the subject's own world is
packet dumps, fingerprints and registry records, and it reads as an instrument
rather than a terminal. The signature element is the convergence diagram, which
draws the argument literally: many separate-looking sources collapsing into one
entity, while ordinary traffic stays separate.

Every panel says what it is for. An operator should not have to read the source
to understand what they are looking at.

Every value reaches the page through textContent, never innerHTML, because the
data shown here is supplied by attackers by definition.
"""

BODY = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Panopticon Console</title>
<style>
:root {
  --ground: #07080a;
  --panel: #0e1013;
  --panel-2: #131519;
  --rule: #1d2026;
  --ink: #e9e6e1;
  --quiet: #79808c;
  --signal: #f0a52e;
  --steel: #5c8ea8;
  --oxide: #cf4f34;
  --mono: ui-monospace, "SF Mono", "Cascadia Mono", Menlo, Consolas, monospace;
  --sans: system-ui, -apple-system, "Segoe UI", sans-serif;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0; background: var(--ground); color: var(--ink);
  font-family: var(--mono); font-size: 13px; line-height: 1.5;
}

/* ---------- header ---------- */
header {
  display: flex; gap: 12px 16px; align-items: center; flex-wrap: wrap;
  padding: 12px 16px; border-bottom: 1px solid var(--rule); background: var(--panel);
  position: sticky; top: 0; z-index: 10;
}
.brandwrap { display: flex; align-items: center; gap: 11px; margin-right: auto; }
.mark img { display: block; height: 56px; width: 56px; }
.brand { font-weight: 700; letter-spacing: .2em; text-transform: uppercase; font-size: 14px; white-space: nowrap; }
.brand span { color: var(--signal); }
.tagline { color: var(--quiet); font-size: 11px; letter-spacing: .04em; font-family: var(--sans); }

.auth { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.field { display: flex; flex-direction: column; gap: 3px; }
.field label {
  font-size: 9px; letter-spacing: .16em; text-transform: uppercase; color: var(--quiet);
}
input[type=password] {
  font-family: var(--mono); font-size: 12px; border-radius: 3px;
  border: 1px solid var(--rule); padding: 7px 10px; min-width: 190px;
  background: var(--ground); color: var(--ink); letter-spacing: .08em;
}
input:focus-visible, button:focus-visible, tbody tr:focus-visible {
  outline: 2px solid var(--signal); outline-offset: 1px;
}
button {
  font-family: var(--mono); font-size: 11px; border-radius: 3px; border: 0;
  background: var(--signal); color: #0b0c0e; font-weight: 700; cursor: pointer;
  letter-spacing: .1em; text-transform: uppercase; padding: 9px 15px; align-self: flex-end;
}
button:hover { filter: brightness(1.1); }
.status {
  font-size: 11px; color: var(--quiet); display: flex; align-items: center; gap: 7px;
  align-self: flex-end; padding-bottom: 8px; white-space: nowrap;
}
.dot { width: 7px; height: 7px; border-radius: 50%; background: var(--quiet); flex: none; }
.dot.live { background: var(--signal); }
.dot.bad { background: var(--oxide); }

/* ---------- layout ---------- */
main { padding: 16px; display: grid; gap: 16px; max-width: 1440px; margin: 0 auto; }
section { border: 1px solid var(--rule); background: var(--panel); border-radius: 4px; overflow: hidden; }
.head {
  padding: 11px 15px; border-bottom: 1px solid var(--rule);
  display: flex; justify-content: space-between; gap: 10px;
  align-items: baseline; flex-wrap: wrap;
}
.head h2 {
  margin: 0; font-size: 11px; letter-spacing: .16em; text-transform: uppercase;
  color: var(--ink); font-weight: 700;
}
.head .meta { font-size: 11px; color: var(--quiet); }
.explain {
  padding: 10px 15px; color: var(--quiet); font-family: var(--sans); font-size: 12.5px;
  border-bottom: 1px solid var(--rule); background: var(--panel-2);
}
.body { padding: 15px; }

/* ---------- hero verdict ---------- */
.verdict { display: grid; grid-template-columns: 1fr 1fr; }
.verdict > div { padding: 20px 18px; }
.verdict > div:first-child { border-right: 1px solid var(--rule); }
.vlabel { font-size: 10px; letter-spacing: .16em; text-transform: uppercase; color: var(--quiet); }
.vnum { font-size: clamp(38px, 9vw, 58px); font-weight: 700; line-height: 1; margin: 10px 0 5px; letter-spacing: -.03em; }
.vnum.miss { color: var(--quiet); }
.vnum.hit { color: var(--signal); }
.vsub { color: var(--quiet); font-size: 12px; }
.vnote {
  margin-top: 12px; padding-top: 11px; border-top: 1px solid var(--rule);
  font-family: var(--sans); color: var(--quiet); font-size: 12.5px;
}

/* ---------- figures ---------- */
svg { display: block; width: 100%; height: auto; }
.tick { stroke: var(--steel); stroke-width: 2.5; }
.link { fill: none; stroke-opacity: .3; stroke-width: 1; }
.axis { fill: var(--quiet); font-size: 10px; letter-spacing: .14em; text-transform: uppercase; }
@media (max-width: 720px) { .axis { font-size: 17px; letter-spacing: .1em; } }
.grid { stroke: var(--rule); stroke-width: .5; }
.land { fill: #161a20; stroke: #232830; stroke-width: .6; }
@media (prefers-reduced-motion: no-preference) {
  /* The dash values are set per path in JavaScript from its measured length, so
     the stroke always covers the whole curve. A fixed dash here would repeat on
     the longer paths and leave a permanent gap through the middle. */
  .link.animate { animation: draw .9s ease-out forwards; }
}
@keyframes draw { to { stroke-dashoffset: 0; } }
/* pathLength="1" is set on every link so the dash above is a fraction of the
   whole path, whatever its real length. Without it a fixed dash repeats and
   leaves a permanent gap through the middle of the diagram. */
.legend { display: flex; gap: 16px; flex-wrap: wrap; padding: 0 15px 13px; font-size: 11px; color: var(--quiet); }
.legend i { display: inline-block; width: 11px; height: 3px; vertical-align: middle; margin-right: 6px; }

/* ---------- tables ---------- */
.scroll { overflow-x: auto; -webkit-overflow-scrolling: touch; }
table { border-collapse: collapse; width: 100%; font-size: 12px; min-width: 560px; }
th, td { text-align: left; padding: 8px 11px; border-bottom: 1px solid var(--rule);
         font-variant-numeric: tabular-nums; white-space: nowrap; }
th { color: var(--quiet); font-size: 9.5px; letter-spacing: .13em; text-transform: uppercase; font-weight: 700; }
td.wrap { white-space: normal; font-family: var(--sans); color: var(--quiet); min-width: 220px; }
tbody tr { cursor: pointer; }
tbody tr:hover { background: var(--panel-2); }
.risk { font-weight: 700; }
.r-hi { color: var(--oxide); } .r-mid { color: var(--signal); } .r-lo { color: var(--steel); }
.empty { padding: 22px 15px; color: var(--quiet); font-family: var(--sans); }
.two { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }

/* ---------- responsive ---------- */
@media (max-width: 1080px) { .two { grid-template-columns: 1fr; } }
@media (max-width: 720px) {
  main { padding: 11px; gap: 11px; }
  .verdict { grid-template-columns: 1fr; }
  .verdict > div:first-child { border-right: 0; border-bottom: 1px solid var(--rule); }
  header { padding: 10px 12px; gap: 9px; }
  .brandwrap { width: 100%; }
  .auth { width: 100%; }
  input[type=password] { flex: 1; min-width: 0; }
  .status { width: 100%; padding-bottom: 0; }
  .tagline { display: none; }
}
@media (max-width: 420px) {
  .mark img { height: 42px; width: 42px; }
  .brand { font-size: 12px; letter-spacing: .14em; }
  .body { padding: 11px; }
}

/* The sources table carries seven columns, which no phone can show without
   sideways scrolling. Rather than force that, drop the columns that are
   supporting detail first and keep the ones that answer "who, and why".
   Network and type are recoverable by tapping the row. */
@media (max-width: 900px) {
  #sources th:nth-child(5), #sources td:nth-child(5),
  #sources th:nth-child(6), #sources td:nth-child(6) { display: none; }
  #sources { min-width: 0; }
  td.wrap { min-width: 150px; }
}
@media (max-width: 620px) {
  #sources th:nth-child(3), #sources td:nth-child(3),
  #sources th:nth-child(4), #sources td:nth-child(4) { display: none; }
  #clusters th:nth-child(3), #clusters td:nth-child(3) { display: none; }
  #clusters { min-width: 0; }
  table { font-size: 11.5px; }
  th, td { padding: 7px 9px; }
}
</style>
</head>
<body>
<header>
  <div class="brandwrap">
    <div class="mark"><img src="data:image/png;base64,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" alt="Panopticon" width="56" height="56"></div>
    <div>
      <div class="brand">Panop<span>ticon</span></div>
      <div class="tagline">Behavioural Abuse Detection</div>
    </div>
  </div>
  <div class="auth">
    <div class="field">
      <label for="tok">Dashboard Token</label>
      <input id="tok" type="password" autocomplete="off" spellcheck="false"
             placeholder="Paste Token To Connect">
    </div>
    <button id="go" type="button">Connect</button>
  </div>
  <div class="status"><span class="dot" id="dot"></span><span id="status">Not Connected</span></div>
</header>

<main>
  <section>
    <div class="head">
      <h2>The Same Traffic, Two Verdicts</h2>
      <span class="meta" id="window"></span>
    </div>
    <div class="explain">
      Both sides are judging the identical traffic. A rate limiter counts requests per
      address, so work spread thinly across many addresses never breaks its rule.
      Panopticon compares sources to each other instead, so one campaign is counted once
      however many addresses it holds.
    </div>
    <div class="verdict">
      <div>
        <div class="vlabel">Per-IP Rate Limiter</div>
        <div class="vnum miss" id="naiveNum">0</div>
        <div class="vsub" id="naiveSub">Requests Blocked</div>
        <div class="vnote">Counts requests per address. Nobody broke the rule, so nothing
          is stopped.</div>
      </div>
      <div>
        <div class="vlabel">Panopticon</div>
        <div class="vnum hit" id="panNum">0</div>
        <div class="vsub" id="panSub">Sources Identified As Coordinated</div>
        <div class="vnote">Compares behaviour and TLS fingerprints across sources, so a
          rotating campaign collapses into one entity.</div>
      </div>
    </div>
  </section>

  <section id="popSec" hidden>
    <div class="head"><h2>Population Signal</h2><span class="meta">Independent Of Clustering</span></div>
    <div class="explain">
      This catches the attacker who defeats clustering by making every source look
      different. Real visitors share browser fingerprints, because only so many browser
      builds exist. A crowd where everyone is unique is not a real audience.
    </div>
    <div class="body">
      <div class="vnum hit" id="popNum" style="font-size:44px">0</div>
      <div class="vsub" id="popSub"></div>
    </div>
    <div class="scroll"><table id="popReasons"></table></div>
  </section>

  <section>
    <div class="head"><h2>Convergence</h2><span class="meta" id="convMeta"></span></div>
    <div class="explain">
      Each line on the left is one source address. Lines that travel across and meet at a
      circle on the right are the same attacker holding many addresses. Lines that stop
      short belong to ordinary visitors, who match nobody. When there are more sources
      than the figure can separate, it draws a sample of them.
    </div>
    <div class="body"><svg id="conv" viewBox="0 0 900 440" role="img"
      aria-label="Diagram showing individual sources converging into detected entities"></svg></div>
    <div class="legend">
      <span><i style="background:#f0a52e"></i>Coordinated Source</span>
      <span><i style="background:#5c8ea8"></i>Unmatched Source</span>
      <span><i style="background:#f0a52e;height:11px;width:11px;border-radius:50%"></i>Detected Entity</span>
    </div>
  </section>

  <div class="two">
    <section>
      <div class="head"><h2>Detected Entities</h2><span class="meta" id="entMeta"></span></div>
      <div class="explain">
        One row per group of addresses acting as a single attacker, with the signals its
        members share. That shared fingerprint is the evidence they are one operator.
      </div>
      <div class="scroll"><table id="clusters"></table></div>
      <div class="empty" id="clustersEmpty">Nothing coordinated in this window.</div>
    </section>
    <section>
      <div class="head"><h2>Estimated Origins</h2><span class="meta" id="geoNote"></span></div>
      <div class="explain">
        Approximate locations, coloured by entity so one campaign shares one colour. An
        address does not contain a location, so these are estimates from network
        registration, not reported positions.
      </div>
      <div class="body"><svg id="map" viewBox="0 0 720 360" role="img"
        aria-label="Estimated source locations plotted on a world map"></svg></div>
      <div class="empty" id="mapEmpty" hidden></div>
    </section>
  </div>

  <section>
    <div class="head"><h2>Sources</h2><span class="meta" id="srcMeta">Select A Row To See Its Requests</span></div>
    <div class="explain">
      Every address seen in this window, with its risk score and the plain reason for it.
      Selecting a row shows exactly what that source requested, in order, so you can watch
      a scraper walk a catalogue or a bot step through identifiers.
    </div>
    <div class="scroll"><table id="sources"></table></div>
    <div class="empty" id="sourcesEmpty">No traffic recorded yet. Send some with
      <code>python -m panopticon.drive</code>.</div>
  </section>

  <section id="timelineSec" hidden>
    <div class="head"><h2 id="tlTitle">Request Sequence</h2><span class="meta" id="tlMeta"></span></div>
    <div class="explain">
      What this one source actually did, oldest first. Seconds are counted from its first
      request, so a machine-regular gap between rows is visible at a glance.
    </div>
    <div class="scroll"><table id="timeline"></table></div>
  </section>
</main>

<script>
"use strict";
var $ = function (id) { return document.getElementById(id); };
var PALETTE = ["#f0a52e", "#cf4f34", "#c88ae0", "#63c7a6", "#e0b062", "#7fb2d4"];
var token = "";
var timer = null;

function riskClass(r) { return r >= 70 ? "r-hi" : r >= 40 ? "r-mid" : "r-lo"; }

function setStatus(text, state) {
  $("status").textContent = text;
  $("dot").className = "dot" + (state ? " " + state : "");
}

// The API keeps its values lowercase because that is data. The console is a
// reading surface, so it capitalises for display rather than changing the data.
// How many source rows are worth rendering. The full list makes the page many
// screens long on a phone for no benefit, and the rows are ordered by risk, so
// the interesting ones are at the top either way.
function sourceLimit() {
  var w = window.innerWidth;
  return w < 620 ? 25 : w < 1080 ? 60 : 200;
}

var reduceMotion = false;
try {
  reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
} catch (e) { reduceMotion = false; }

// The API uses field names because it is data. A reader needs the plain meaning.
var SIGNAL_NAMES = {
  header_order_hash: "Header Order",
  ja4: "TLS Fingerprint",
  sequence_signature: "Request Pattern",
  connection_type: "Network Type",
  asn: "Network Operator",
  user_agent: "User Agent"
};

function signalName(key) { return SIGNAL_NAMES[key] || key; }

function present(s) {
  if (!s) return "";
  return String(s).charAt(0).toUpperCase() + String(s).slice(1);
}

function fill(el, headers, rows, onRow) {
  el.textContent = "";
  var head = el.createTHead().insertRow();
  headers.forEach(function (h) {
    var th = document.createElement("th");
    th.textContent = h;
    head.appendChild(th);
  });
  var body = el.createTBody();
  rows.forEach(function (r) {
    var tr = body.insertRow();
    if (onRow) {
      tr.tabIndex = 0;
      tr.addEventListener("click", function () { onRow(r); });
      tr.addEventListener("keydown", function (e) { if (e.key === "Enter") onRow(r); });
    }
    r.cells.forEach(function (c) {
      var td = tr.insertCell();
      td.textContent = (c.text === null || c.text === undefined) ? "" : String(c.text);
      if (c.cls) td.className = c.cls;
    });
  });
}

function api(path) {
  return fetch(path, { headers: { Authorization: "Bearer " + token } }).then(function (res) {
    if (!res.ok) throw new Error(String(res.status));
    return res.json();
  });
}

/* ---------- convergence ---------- */
function sampleAcrossEntities(sources, budget) {
  var groups = {}, order = [];
  sources.forEach(function (s) {
    var k = String(s.cluster_id);
    if (!groups[k]) { groups[k] = []; order.push(k); }
    groups[k].push(s);
  });
  var out = [], depth = 0, added = true;
  while (out.length < budget && added) {
    added = false;
    for (var i = 0; i < order.length && out.length < budget; i++) {
      if (groups[order[i]].length > depth) {
        out.push(groups[order[i]][depth]);
        added = true;
      }
    }
    depth += 1;
  }
  // Group the lines by entity so the figure reads as bands rather than a tangle,
  // with the sources that match nobody collected at the bottom.
  return out.sort(function (a, b) {
    var ax = a.cluster_id < 0 ? 1e9 : a.cluster_id;
    var bx = b.cluster_id < 0 ? 1e9 : b.cluster_id;
    return ax - bx;
  });
}

function drawConvergence(sources, clusters) {
  // The figure is scaled to the panel width, so on a phone a wide box shrinks the
  // labels below legibility and packs the ticks into a few pixels each. Narrow
  // screens get a taller box and fewer sampled sources, which reads as the same
  // picture rather than a smear.
  var narrow = window.innerWidth < 720;
  var svg = $("conv"), W = 900, H = narrow ? 620 : 440, NS = "http://www.w3.org/2000/svg";
  svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  svg.textContent = "";
  function add(tag, attrs) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    svg.appendChild(e);
    return e;
  }
  // Taking the highest risk sources drew a node for every entity but lines only
  // for the ones near the top, so smaller entities appeared as circles with
  // nothing joined to them. Take a turn from each entity instead, so every
  // circle the figure draws has the lines that justify it.
  var shown = sampleAcrossEntities(sources, narrow ? 38 : 70);
  if (!shown.length) return;

  var colour = {};
  clusters.forEach(function (c, i) { colour[c.id] = PALETTE[i % PALETTE.length]; });

  var top = 34, bottom = H - 22;
  var step = (bottom - top) / Math.max(shown.length - 1, 1);
  // The label sits to the right of each node. Narrow screens draw the axis type
  // larger so it stays legible when the figure is scaled down, which makes the
  // label wider, so the node moves further left and the wording shortens. Getting
  // this wrong clipped the risk value off the right edge.
  var nodeX = W - (narrow ? 300 : 270), tickX = 46, tickEnd = 104;
  var nodeY = {};
  clusters.forEach(function (c, i) {
    nodeY[c.id] = top + (bottom - top) * (i + 1) / (clusters.length + 1);
  });

  add("text", { x: tickX, y: 20, class: "axis" }).textContent = "Individual Sources";
  add("text", { x: nodeX - 46, y: 20, class: "axis" }).textContent = "Detected Entities";

  shown.forEach(function (s, i) {
    var y = top + i * step;
    var grouped = s.cluster_id >= 0 && nodeY[s.cluster_id] !== undefined;
    var tick = add("line", { x1: tickX, y1: y, x2: tickEnd, y2: y, class: "tick" });
    // Inline style, not setAttribute: the stylesheet sets a stroke on .tick and a
    // rule beats a presentation attribute, so the colour was silently discarded
    // and every source drew the same blue.
    if (grouped) tick.style.stroke = colour[s.cluster_id];
    if (!grouped) return;
    var ty = nodeY[s.cluster_id], mid = (tickEnd + nodeX) / 2;
    var p = add("path", {
      class: "link",
      d: "M" + tickEnd + " " + y + " C " + mid + " " + y + ", " + mid + " " + ty +
         ", " + nodeX + " " + ty
    });
    p.setAttribute("stroke", colour[s.cluster_id]);
    // Measure the curve and dash it by exactly its own length. Anything shorter
    // repeats and leaves a gap; this cannot, whatever the path or the browser.
    // If measuring is unavailable the path simply stays drawn, which is correct.
    var len = 0;
    try { len = p.getTotalLength(); } catch (e) { len = 0; }
    if (len > 0 && !reduceMotion) {
      p.style.strokeDasharray = len;
      p.style.strokeDashoffset = len;
      p.style.animationDelay = (i * 4) + "ms";
      p.classList.add("animate");
    }
  });

  clusters.forEach(function (c) {
    var y = nodeY[c.id], r = Math.min(26, 9 + Math.sqrt(c.size));
    add("circle", { cx: nodeX, cy: y, r: r, fill: colour[c.id] });
    add("text", { x: nodeX + r + 12, y: y + 4, class: "axis" })
      .textContent = narrow
        ? c.size + " / Risk " + c.risk + "/100"
        : c.size + " Sources / Risk " + c.risk + "/100";
  });
}

/* ---------- map ---------- */
/* A deliberately coarse world outline. Enough to place a point in the right part
   of the world, without pretending to cartographic accuracy the data cannot
   support: these positions are estimates from network registration. */
var LANDMASSES = [
  [[-168,66],[-160,71],[-140,70],[-125,70],[-95,73],[-80,73],[-60,60],[-55,52],[-65,45],
   [-70,42],[-75,35],[-81,25],[-97,26],[-105,20],[-115,30],[-125,40],[-135,58]],
  [[-81,10],[-60,12],[-35,-5],[-35,-22],[-48,-25],[-58,-35],[-65,-55],[-75,-50],[-72,-30],
   [-70,-18],[-81,-5]],
  [[-17,15],[0,37],[11,37],[32,31],[43,12],[51,12],[41,-2],[40,-15],[35,-25],[20,-35],
   [15,-25],[12,-6],[9,4],[-8,5]],
  [[-10,36],[-9,44],[-2,49],[2,51],[8,54],[10,58],[25,60],[30,60],[40,48],[30,45],[28,41],
   [20,40],[15,37],[3,42]],
  [[30,60],[60,68],[90,73],[130,73],[160,68],[170,60],[140,45],[125,35],[120,25],[105,10],
   [95,5],[80,8],[70,20],[60,25],[45,30],[35,40],[30,45],[40,48]],
  [[113,-22],[130,-12],[142,-11],[150,-22],[153,-28],[147,-38],[140,-38],[129,-32],[115,-35]],
  [[-55,64],[-30,68],[-20,70],[-25,76],[-45,78],[-58,72]]
];

function drawMap(sources, clusters) {
  var svg = $("map"), W = 720, H = 360, NS = "http://www.w3.org/2000/svg";
  svg.textContent = "";
  function add(tag, attrs) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    svg.appendChild(e);
    return e;
  }
  function px(lon) { return (lon + 180) / 360 * W; }
  function py(lat) { return (90 - lat) / 180 * H; }

  for (var lon = -150; lon <= 150; lon += 30)
    add("line", { x1: px(lon), y1: 0, x2: px(lon), y2: H, class: "grid" });
  for (var lat = -60; lat <= 60; lat += 30)
    add("line", { x1: 0, y1: py(lat), x2: W, y2: py(lat), class: "grid" });

  LANDMASSES.forEach(function (poly) {
    add("polygon", {
      class: "land",
      points: poly.map(function (p) { return px(p[0]) + "," + py(p[1]); }).join(" ")
    });
  });

  var located = sources.filter(function (s) { return s.lat !== null && s.lat !== undefined; });
  $("mapEmpty").hidden = located.length > 0;
  if (!located.length) {
    $("mapEmpty").textContent =
      "No location data available. Set PANOPTICON_DEMO_GEO=true for demonstration " +
      "positions, or configure a MaxMind database. Network ownership is still shown " +
      "in the Sources table.";
    return;
  }
  var ids = clusters.map(function (c) { return c.id; });
  located.forEach(function (s) {
    var grouped = s.cluster_id >= 0 && ids.indexOf(s.cluster_id) >= 0;
    var c = add("circle", {
      cx: px(s.lon), cy: py(s.lat), r: grouped ? 5 : 3.2,
      "fill-opacity": grouped ? .9 : .5,
      fill: grouped ? PALETTE[ids.indexOf(s.cluster_id) % PALETTE.length] : "#5c8ea8"
    });
    var title = document.createElementNS(NS, "title");
    title.textContent = [s.ip, s.city, s.country,
      s.confidence ? s.confidence + " confidence" : null].filter(Boolean).join(" / ");
    c.appendChild(title);
  });
}

/* ---------- timeline ---------- */
function showTimeline(ip) {
  api("/panopticon/api/source?ip=" + encodeURIComponent(ip)).then(function (d) {
    $("timelineSec").hidden = false;
    $("tlTitle").textContent = "Request Sequence";
    $("tlMeta").textContent = d.ip + " / " + d.requests + " Requests";
    fill($("timeline"), ["+Seconds", "Method", "Route", "Path", "Status"],
      d.timeline.map(function (r) {
        return { cells: [
          { text: r.offset.toFixed(2) }, { text: r.method }, { text: r.route },
          { text: r.path }, { text: r.status }] };
      }));
    $("timelineSec").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }).catch(function () { setStatus("No Records For That Source", "bad"); });
}

/* ---------- refresh ---------- */
function refresh() {
  api("/panopticon/api/state").then(function (d) {
    var f = d.defence;
    // The store is a rolling window, so this number stops climbing once the
    // window is full. Saying so stops it looking like a stuck counter.
    var full = f.requests_total >= f.window_capacity;
    setStatus("Connected / " + f.requests_total + (full ? " Requests (Window Full)" : " Requests")
              + " / " + f.sources_total + " Sources", "live");
    $("window").textContent = "Cap Of " + f.naive_limit + " Requests Per Address";
    $("naiveNum").textContent = f.naive_blocked_requests;
    $("naiveSub").textContent = "Requests Blocked, From " + f.naive_blocked_sources + " Sources";
    $("panNum").textContent = f.sources_clustered;
    $("panSub").textContent = "Sources Identified As Coordinated, In " + f.clusters_found +
      (f.clusters_found === 1 ? " Entity" : " Entities");

    var pop = d.population || { score: 0, reasons: [] };
    $("popSec").hidden = pop.score <= 0;
    $("popNum").textContent = pop.score;
    $("popSub").textContent = (pop.unique_ja4_ratio === null || pop.unique_ja4_ratio === undefined)
      ? "Population Risk Score"
      : Math.round(pop.unique_ja4_ratio * 100) + "% Of Sources Carry A Distinct TLS Fingerprint";
    fill($("popReasons"), ["Signal"], pop.reasons.map(function (r) {
      return { cells: [{ text: r.replace(/^\+\d+ /, ""), cls: "wrap" }] };
    }));

    $("convMeta").textContent = f.clusters_found
      ? f.sources_clustered + " Of " + f.sources_total + " Sources Belong To An Entity"
      : "Nothing Coordinated Yet";
    $("entMeta").textContent = f.clusters_found + (f.clusters_found === 1 ? " Entity" : " Entities");
    $("geoNote").textContent = d.synthetic_geo ? "Demonstration Data" : "";

    drawConvergence(d.sources, d.clusters);
    drawMap(d.sources, d.clusters);

    $("clustersEmpty").hidden = d.clusters.length > 0;
    fill($("clusters"), ["Risk /100", "Sources", "Hosting", "Shared Signals"],
      d.clusters.map(function (c) {
        return { cells: [
          { text: c.risk, cls: "risk " + riskClass(c.risk) },
          { text: c.size },
          { text: Math.round(c.hosting_fraction * 100) + "%" },
          { text: Object.keys(c.shared).map(signalName).join(", "), cls: "wrap" }] };
      }));

    $("sourcesEmpty").hidden = d.sources.length > 0;
    fill($("sources"),
      ["Risk /100", "Address", "Entity", "Requests", "Network", "Type", "Why Flagged"],
      d.sources.slice(0, sourceLimit()).map(function (s) {
        return { ip: s.ip, cells: [
          { text: s.risk, cls: "risk " + riskClass(s.risk) },
          { text: s.ip },
          { text: s.cluster_id < 0 ? "" : "#" + s.cluster_id },
          { text: s.requests },
          { text: s.asn_org || (s.asn ? "AS" + s.asn : "") },
          { text: present(s.connection_type) || (s.hosting ? "Hosting" : "") },
          { text: s.reasons.map(function (r) {
                    return present(r.replace(/^\+\d+ /, ""));
                  }).join("; ") || "Nothing Unusual", cls: "wrap" }] };
      }), function (row) { showTimeline(row.ip); });

    var total = d.sources.length, showing = Math.min(total, sourceLimit());
    $("srcMeta").textContent = showing < total
      ? "Highest Risk " + showing + " Of " + total + " / Select A Row"
      : "Select A Row To See Its Requests";
  }).catch(function (e) {
    if (e.message === "401") setStatus("Token Rejected", "bad");
    else if (e.message === "503") setStatus("Dashboard Closed, No Token Set On Server", "bad");
    else setStatus("Cannot Reach The Server", "bad");
  });
}

function connect() {
  token = $("tok").value.trim();
  if (!token) { setStatus("Enter A Token First", "bad"); return; }
  // Keep it for this tab only, so reloading the page does not silently drop the
  // session and leave a console that looks broken. Cleared when the tab closes.
  try { sessionStorage.setItem("panopticon.token", token); } catch (e) { /* private mode */ }
  setStatus("Connecting", null);
  refresh();
  if (!timer) timer = setInterval(refresh, 5000);
}

$("go").addEventListener("click", connect);

// Reconnect automatically on reload if this tab already had a session.
(function () {
  var saved = null;
  try { saved = sessionStorage.getItem("panopticon.token"); } catch (e) { /* ignore */ }
  if (saved) { $("tok").value = saved; connect(); }
})();
$("tok").addEventListener("keydown", function (e) {
  if (e.key === "Enter") $("go").click();
});
</script>
</body>
</html>
"""
