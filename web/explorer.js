/* Devnet explorer -- reads a devnet event log (tools/devnet/events.py, docs/EXPLORER.md) and
 * renders it. Local only: a picked file, or a `?src=` pointing at a relative path on this
 * same page's origin -- never a remote URL. No build step, no dependency; classic script
 * (not a module) so the file picker still works when this page is opened as a plain
 * file:// document, with no server at all.
 */
(function () {
  "use strict";

  // Fixed categorical order, validated for this page's dark surface (dataviz skill).
  var COLORS = ["#338ced", "#e76624", "#00a888", "#d28e05",
                "#e24d8b", "#0aac23", "#9887ef", "#eb6263"];
  var nodeOrder = [];

  function colorFor(node) {
    var i = nodeOrder.indexOf(node);
    if (i === -1) { nodeOrder.push(node); i = nodeOrder.length - 1; }
    return COLORS[i % COLORS.length];
  }

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }
  function el(tag, attrs, text) {
    var node = document.createElement(tag);
    for (var k in attrs || {}) node.setAttribute(k, attrs[k]);
    if (text !== undefined) node.textContent = text;
    return node;
  }

  // -- parsing ---------------------------------------------------------------------------

  function parseEvents(text) {
    var events = [], bad = 0;
    var lines = text.split(/\r?\n/);
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i].trim();
      if (!line) continue;
      try {
        var e = JSON.parse(line);
        if (e && typeof e === "object" && typeof e.type === "string") events.push(e);
        else bad++;
      } catch (err) {
        bad++;
      }
    }
    return { events: events, bad: bad };
  }

  // Only a relative path on this page's own origin: no scheme, no `//host/...`, no
  // cross-origin result. Rejects a remote or absolute URL outright.
  function resolveLocalSrc(src) {
    if (!src || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(src) || src.indexOf("//") === 0) return null;
    try {
      var url = new URL(src, location.href);
      if (url.origin !== location.origin) return null;
      return url;
    } catch (err) {
      return null;
    }
  }

  // -- status line -------------------------------------------------------------------------

  function setStatus(text, cls) {
    var node = $("ex-status");
    node.textContent = text;
    node.className = cls || "";
  }

  // -- rendering ---------------------------------------------------------------------------

  function render(events, badLines) {
    nodeOrder.length = 0;
    var meta = events.find(function (e) { return e.type === "meta"; }) || {};
    renderMeta(meta, events.length, badLines);
    renderCheckpoints(events);
    renderCoopChart(events);
    renderCoopDecisions(events);
    renderSnapshots(events);
    renderSlashes(events);
    renderPeers(events);
  }

  function renderMeta(meta, total, badLines) {
    var box = $("ex-meta");
    box.innerHTML = "";
    var pills = [];
    if (meta.names) pills.push("nodes: " + meta.names.join(", "));
    if ("checkpoints" in meta) pills.push("checkpoints: " + meta.checkpoints);
    if ("coop" in meta) pills.push("coop: " + meta.coop);
    if ("epoch_ms" in meta) pills.push("epoch_ms: " + meta.epoch_ms);
    if ("snapshot_every" in meta) pills.push("snapshot_every: " + meta.snapshot_every);
    pills.push(total + " events" + (badLines ? ", " + badLines + " unparsable line(s) skipped" : ""));
    pills.forEach(function (text) { box.appendChild(el("span", { class: "ex-pill" }, text)); });
  }

  function byType(events, type) {
    return events.filter(function (e) { return e.type === type; });
  }

  function table(container, columns, rows, emptyText) {
    container.innerHTML = "";
    if (!rows.length) {
      container.appendChild(el("p", { class: "ex-empty" }, emptyText));
      return;
    }
    var t = el("table", { class: "ex-table" });
    var thead = el("thead");
    var htr = el("tr");
    columns.forEach(function (c) { htr.appendChild(el("th", {}, c.label)); });
    thead.appendChild(htr);
    t.appendChild(thead);
    var tbody = el("tbody");
    rows.forEach(function (row) {
      var tr = el("tr");
      columns.forEach(function (c) {
        var td = el("td");
        var value = c.render ? c.render(row) : row[c.key];
        if (value instanceof Node) td.appendChild(value);
        else td.textContent = value === undefined || value === null ? "" : String(value);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    t.appendChild(tbody);
    container.appendChild(t);
  }

  function nodeChip(name) {
    var span = el("span", { class: "ex-chip" }, name);
    span.style.background = colorFor(name);
    return span;
  }

  function renderCheckpoints(events) {
    var finals = byType(events, "checkpoint_finalized");
    var votes = byType(events, "vote");
    var voteRows = {};
    votes.forEach(function (v) {
      var row = voteRows[v.epoch] = voteRows[v.epoch] || { epoch: v.epoch, voters: [], t_ms: v.t_ms };
      if (voteRows[v.epoch].voters.indexOf(v.voter) === -1) voteRows[v.epoch].voters.push(v.voter);
      row.t_ms = Math.min(row.t_ms, v.t_ms);
    });
    var rows = Object.keys(voteRows).map(function (k) { return voteRows[k]; })
      .sort(function (a, b) { return a.epoch - b.epoch; });
    table($("ex-votes"), [
      { label: "Epoch", key: "epoch" },
      { label: "Voted by", render: function (r) {
          var box = el("span", { class: "ex-badges" });
          r.voters.sort().forEach(function (n) { box.appendChild(nodeChip(n)); });
          return box;
        } },
      { label: "First seen (ms)", key: "t_ms" },
    ], rows, "No vote events in this log.");

    var finalRows = finals.slice().sort(function (a, b) { return a.t_ms - b.t_ms; });
    table($("ex-finalized"), [
      { label: "t (ms)", key: "t_ms" },
      { label: "Node", render: function (r) { return nodeChip(r.node); } },
      { label: "Finalised epoch", key: "epoch" },
    ], finalRows, "No checkpoint-finalized events in this log.");
  }

  function renderSnapshots(events) {
    var rows = byType(events, "snapshot_held").slice().sort(function (a, b) { return a.t_ms - b.t_ms; });
    table($("ex-snapshots"), [
      { label: "t (ms)", key: "t_ms" },
      { label: "Node", render: function (r) { return nodeChip(r.node); } },
      { label: "Snapshot epoch held", key: "epoch" },
    ], rows, "No snapshot_held events in this log (snapshot_every was probably 0, or no " +
      "epoch was cut yet).");
  }

  function renderSlashes(events) {
    var rows = byType(events, "slash").slice().sort(function (a, b) { return a.t_ms - b.t_ms; });
    table($("ex-slash"), [
      { label: "t (ms)", key: "t_ms" },
      { label: "Observed by", render: function (r) { return nodeChip(r.node); } },
      { label: "Offending key", key: "offender" },
      { label: "Offence", key: "offence" },
    ], rows, "No slash events in this log -- the scenario that produced it did not force an " +
      "equivocation. The finality gadget still detects double and surround votes " +
      "(docs/FINALITY.md); this panel renders them whenever a log carries a \"slash\" event.");
  }

  function renderPeers(events) {
    var rows = events.filter(function (e) { return e.type === "peer_left" || e.type === "peer_joined"; })
      .slice().sort(function (a, b) { return a.t_ms - b.t_ms; });
    table($("ex-peers"), [
      { label: "t (ms)", key: "t_ms" },
      { label: "Node", render: function (r) { return nodeChip(r.node); } },
      { label: "Event", render: function (r) { return r.type === "peer_left" ? "left (crashed)" : "joined (restarted)"; } },
    ], rows, "No peer join/leave events in this log.");
  }

  function renderCoopDecisions(events) {
    var decisions = byType(events, "coop_decision");
    var byNode = {};
    decisions.forEach(function (d) {
      var row = byNode[d.node] = byNode[d.node] || { node: d.node, received: 0, sampled: 0,
        final: 0, rejected: 0, checked: 0, trusted: 0 };
      if (row[d.state] !== undefined) row[d.state] += 1;
      if (d.checked) row.checked += 1; else row.trusted += 1;
    });
    var rows = Object.keys(byNode).map(function (k) { return byNode[k]; })
      .sort(function (a, b) { return a.node < b.node ? -1 : 1; });
    rows.forEach(function (r) {
      var total = r.checked + r.trusted;
      r.ratio = total ? Math.round((r.checked / total) * 100) + "%" : "--";
    });
    table($("ex-coop-records"), [
      { label: "Node", render: function (r) { return nodeChip(r.node); } },
      { label: "Received", key: "received" },
      { label: "Sampled", key: "sampled" },
      { label: "Final", key: "final" },
      { label: "Rejected", key: "rejected" },
      { label: "Checked here", key: "checked" },
      { label: "Trusted (peer/own earlier)", key: "trusted" },
      { label: "Checked / seen", key: "ratio" },
    ], rows, "No coop_decision events in this log (cooperative verification was probably off).");
  }

  // -- the coop work-reduction chart ------------------------------------------------------

  function renderCoopChart(events) {
    var stats = byType(events, "coop_stats");
    var wrap = $("ex-coop-chart");
    wrap.innerHTML = "";
    if (!stats.length) {
      wrap.appendChild(el("p", { class: "ex-empty" },
        "No coop_stats events in this log (cooperative verification was probably off)."));
      return;
    }
    var byNode = {};
    stats.forEach(function (s) {
      (byNode[s.node] = byNode[s.node] || []).push(s);
    });
    var nodes = Object.keys(byNode).sort();
    nodes.forEach(colorFor); // fix the series order before drawing

    var W = 880, H = 220, padL = 34, padR = 70, padT = 10, padB = 24;
    var maxT = 0;
    nodes.forEach(function (n) {
      byNode[n].forEach(function (s) { if (s.t_ms > maxT) maxT = s.t_ms; });
    });
    maxT = Math.max(maxT, 1);
    var x = function (t) { return padL + (t / maxT) * (W - padL - padR); };
    var y = function (ratio) { return padT + (1 - ratio) * (H - padT - padB); };

    var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.setAttribute("class", "ex-chart-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Cooperative-verification checked-ratio per node over time");

    // Thin, recessive gridlines: four horizontal bands, no vertical clutter.
    [0, 0.25, 0.5, 0.75, 1].forEach(function (frac) {
      var ly = y(frac);
      var line = document.createElementNS("http://www.w3.org/2000/svg", "line");
      line.setAttribute("x1", padL); line.setAttribute("x2", W - padR);
      line.setAttribute("y1", ly); line.setAttribute("y2", ly);
      line.setAttribute("class", "ex-gridline");
      svg.appendChild(line);
      var label = document.createElementNS("http://www.w3.org/2000/svg", "text");
      label.setAttribute("x", padL - 6); label.setAttribute("y", ly + 3);
      label.setAttribute("text-anchor", "end");
      label.setAttribute("class", "ex-axis-text");
      label.textContent = Math.round(frac * 100) + "%";
      svg.appendChild(label);
    });
    var xLabel = document.createElementNS("http://www.w3.org/2000/svg", "text");
    xLabel.setAttribute("x", padL); xLabel.setAttribute("y", H - 6);
    xLabel.setAttribute("class", "ex-axis-text");
    xLabel.textContent = "0 ms";
    svg.appendChild(xLabel);
    var xLabel2 = document.createElementNS("http://www.w3.org/2000/svg", "text");
    xLabel2.setAttribute("x", W - padR); xLabel2.setAttribute("y", H - 6);
    xLabel2.setAttribute("text-anchor", "end");
    xLabel2.setAttribute("class", "ex-axis-text");
    xLabel2.textContent = maxT + " ms";
    svg.appendChild(xLabel2);

    nodes.forEach(function (n) {
      var points = byNode[n].slice().sort(function (a, b) { return a.t_ms - b.t_ms; })
        .map(function (s) {
          var ratio = s.cids > 0 ? s.record_checks / s.cids : 0;
          return { t: s.t_ms, ratio: Math.min(1, ratio) };
        });
      var d = points.map(function (p, i) {
        return (i === 0 ? "M" : "L") + x(p.t).toFixed(1) + " " + y(p.ratio).toFixed(1);
      }).join(" ");
      var path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", d);
      path.setAttribute("class", "ex-series-line");
      path.setAttribute("stroke", colorFor(n));
      svg.appendChild(path);
      var last = points[points.length - 1];
      var label = document.createElementNS("http://www.w3.org/2000/svg", "text");
      label.setAttribute("x", x(last.t) + 4);
      label.setAttribute("y", y(last.ratio) + 3);
      label.setAttribute("class", "ex-series-label");
      label.setAttribute("fill", colorFor(n));
      label.textContent = n;
      svg.appendChild(label);
    });

    wrap.appendChild(svg);

    var legend = el("div", { class: "ex-legend" });
    nodes.forEach(function (n) {
      var item = el("span", { class: "ex-legend-item" });
      var sw = el("span", { class: "ex-swatch" });
      sw.style.background = colorFor(n);
      item.appendChild(sw);
      item.appendChild(document.createTextNode(n));
      legend.appendChild(item);
    });
    wrap.appendChild(legend);
  }

  // -- loading -----------------------------------------------------------------------------

  function load(text, label) {
    var parsed = parseEvents(text);
    if (!parsed.events.length) {
      setStatus("Loaded " + label + ", but found no usable event lines.", "ex-bad");
      return;
    }
    render(parsed.events, parsed.bad);
    setStatus("Loaded " + label + ": " + parsed.events.length + " event(s)" +
      (parsed.bad ? ", " + parsed.bad + " line(s) skipped" : "") + ".", "ex-ok");
  }

  function init() {
    $("ex-file").addEventListener("change", function (ev) {
      var file = ev.target.files && ev.target.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function () { load(reader.result, file.name); };
      reader.onerror = function () { setStatus("Could not read " + file.name + ".", "ex-bad"); };
      reader.readAsText(file);
    });

    var q = new URLSearchParams(location.search);
    var src = q.get("src");
    if (!src) {
      setStatus("Pick a devnet events file, or open this page with ?src=<relative-file>.jsonl.");
      return;
    }
    var url = resolveLocalSrc(src);
    if (!url) {
      setStatus("Ignored ?src=" + src + ": only a relative path on this page's own origin is " +
        "allowed (no remote URL, ever).", "ex-bad");
      return;
    }
    setStatus("Loading " + src + " ...");
    fetch(url).then(function (resp) {
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      return resp.text();
    }).then(function (text) {
      load(text, src);
    }).catch(function (err) {
      setStatus("Could not load " + src + " (" + err.message + "). Opening this page " +
        "directly as a file:// document often blocks reading a second local file -- " +
        "use the file picker above, or run `python -m http.server` in web/ and open " +
        "this page over http://.", "ex-bad");
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
