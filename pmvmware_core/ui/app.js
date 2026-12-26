(() => {
  const path = window.location.pathname;
  const scope = path.startsWith("/esx") ? "esx" : path.startsWith("/cluster") ? "cluster" : "fleet";
  const params = new URLSearchParams(window.location.search);
  let wallboard = params.get("mode") === "wallboard";

  const ALLOWED_SLICE_DIMS = ["cluster_id", "hardware_sku", "esxi_build", "nsx_edge", "site", "vcenter_id"];
  const DARK_BUCKET_ORDER = [
    "reporting",
    "lockdown_limited",
    "maintenance",
    "disconnected",
    "not_responding",
    "stale_pmda",
  ];
  const SCOPE_META = {
    esx: {
      title: "pmesx",
      purpose: "Single ESXi host survival: which subsystem is hurting and which VM/LUN is causing it?",
      audience: "Audience: On-call & Platform Engineer",
    },
    cluster: {
      title: "pmvmcluster",
      purpose: "vSphere cluster health: are hosts impaired, is HA/vSAN degraded, and where is impact concentrated?",
      audience: "Audience: On-call & Cluster Owner",
    },
    fleet: {
      title: "pmvmfleet",
      purpose: "Multi-vCenter & NSX estate: how much can we see, are SLOs burning, and which cohort hurts most?",
      audience: "Audience: On-call, Incident Commander & Manager",
    },
  };

  const activeFilters = {};
  ALLOWED_SLICE_DIMS.forEach((dim) => {
    const val = params.get(dim);
    if (val) activeFilters[dim] = val;
  });

  document.getElementById("scope-title").textContent = SCOPE_META[scope].title;
  document.getElementById("meta-purpose").textContent = SCOPE_META[scope].purpose;
  document.getElementById("meta-audience").textContent = SCOPE_META[scope].audience;
  document.querySelectorAll(".scope-nav a").forEach((a) => {
    if (a.dataset.scope === scope) a.classList.add("active");
  });

  const winSelect = document.getElementById("window-select");
  const wallboardBtn = document.getElementById("wallboard-btn");
  const inspectorModal = document.getElementById("inspector-modal");
  const glossaryModal = document.getElementById("glossary-modal");

  function esc(v) {
    return String(v == null ? "" : v)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function num(v, fallback) {
    const n = Number(v);
    return Number.isFinite(n) ? n : fallback;
  }

  function formatDualClock(epochSec) {
    const dt = epochSec ? new Date(epochSec * 1000) : new Date();
    const localTime = dt.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short" });
    const utcTime = dt.toISOString().slice(11, 19) + " UTC";
    return `${localTime} (${utcTime})`;
  }

  function lensClass(state) {
    const s = String(state || "").toLowerCase();
    if (["current", "patched", "sound", "hardened", "diagnosable"].includes(s)) return "lens-ok";
    if (["lagging", "exposed", "fragile", "baseline", "partial"].includes(s)) return "lens-warn";
    if (["end of life", "critically exposed", "hazardous", "weak", "blind"].includes(s)) return "lens-bad";
    return "lens-unk";
  }

  let refreshSeq = 0;
  let activeAbort = null;

  function syncWallboardUi() {
    document.body.classList.toggle("wallboard-mode", wallboard);
    wallboardBtn.classList.toggle("btn-active", wallboard);
    wallboardBtn.setAttribute("aria-pressed", wallboard ? "true" : "false");
  }

  function toggleWallboard() {
    wallboard = !wallboard;
    if (wallboard) {
      Object.keys(activeFilters).forEach((k) => delete activeFilters[k]);
      params.delete("host");
      params.delete("nsx_edge");
      const drawer = document.getElementById("drilldown-drawer");
      drawer.classList.add("hidden");
      drawer.innerHTML = "";
      history.replaceState({}, "", `${window.location.pathname}?mode=wallboard`);
    } else {
      history.replaceState({}, "", window.location.pathname);
    }
    refresh();
  }

  function renderSloStripSvg(series) {
    if (!Array.isArray(series) || series.length === 0) {
      return '<div class="svg-caption"><span>No 20s SLO intervals yet</span></div>';
    }
    const W = 720;
    const H = 22;
    const n = series.length;
    const gap = n > 60 ? 1 : 2;
    const barW = Math.max(2, (W - gap * (n - 1)) / n);
    const rects = series
      .map((pt, idx) => {
        const st = pt.state === "good" || pt.state === "bad" ? pt.state : "unknown";
        const x = (idx * (barW + gap)).toFixed(1);
        const tsLabel = pt.bucket_ts ? new Date(pt.bucket_ts * 1000).toISOString().slice(11, 19) + "Z" : `#${idx + 1}`;
        return `<rect x="${x}" y="2" width="${barW.toFixed(1)}" height="${H - 4}" rx="1" class="slo-tick-${st}"><title>${esc(tsLabel)}: ${esc(st.toUpperCase())}</title></rect>`;
      })
      .join("");
    return `<svg class="viz-svg viz-svg-strip" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="20-second SLO tick history">${rects}</svg><div class="svg-caption"><span>20s Good-Minute ticks (${n} intervals)</span><span>Green=Good · Red=Bad · Grey=Unknown gap (never zero-filled)</span></div>`;
  }

  function renderDarkHostBarSvg(dh) {
    if (!dh || typeof dh !== "object") return "";
    const total = DARK_BUCKET_ORDER.reduce((acc, k) => acc + Math.max(0, num(dh[k], 0)), 0);
    const W = 720;
    const H = 14;
    if (total <= 0) {
      return `<svg class="viz-svg viz-svg-bar" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="No hosts in scope"><rect x="0" y="0" width="${W}" height="${H}" class="dh-empty" /></svg>`;
    }
    let cursor = 0;
    const segs = [];
    DARK_BUCKET_ORDER.forEach((bucket) => {
      const cnt = Math.max(0, num(dh[bucket], 0));
      if (cnt <= 0) return;
      const w = (cnt / total) * W;
      segs.push(
        `<rect x="${cursor.toFixed(1)}" y="0" width="${w.toFixed(1)}" height="${H}" class="dh-${bucket}"><title>${esc(bucket)}: ${cnt}/${total}</title></rect>`
      );
      cursor += w;
    });
    return `<svg class="viz-svg viz-svg-bar" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Dark-Host coverage distribution">${segs.join("")}</svg>`;
  }

  function renderSparklineSvg(series, field, axisMax, warnThreshold, badThreshold, unit) {
    const safeAxis = Math.max(1, num(axisMax, 100));
    const safeWarn = Math.min(safeAxis, Math.max(0, num(warnThreshold, safeAxis * 0.5)));
    const safeBad = Math.min(safeAxis, Math.max(safeWarn, num(badThreshold, safeAxis * 0.8)));
    const u = unit || "%";
    const W = 360;
    const H = 74;
    const padL = 30;
    const padR = 8;
    const padT = 8;
    const padB = 14;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const pts = Array.isArray(series) ? series : [];
    const n = Math.max(1, pts.length);
    const yFor = (val) => {
      const clamped = Math.max(0, Math.min(safeAxis, val));
      return padT + plotH - (clamped / safeAxis) * plotH;
    };

    const yWarn = yFor(safeWarn);
    const yBad = yFor(safeBad);
    const badZoneH = Math.max(0, yBad - padT);
    const warnZoneH = Math.max(0, yWarn - yBad);

    const segments = [];
    let curSeg = [];
    const gapRects = [];
    let lastPt = null;
    let hasOverflow = false;

    pts.forEach((pt, idx) => {
      const x = n === 1 ? padL + plotW / 2 : padL + (idx / (n - 1)) * plotW;
      const rawVal = pt[field];
      if (rawVal == null || !Number.isFinite(Number(rawVal))) {
        if (curSeg.length > 0) {
          segments.push(curSeg);
          curSeg = [];
        }
        const gw = Math.max(4, plotW / n);
        gapRects.push(`<rect x="${(x - gw / 2).toFixed(1)}" y="${padT}" width="${gw.toFixed(1)}" height="${plotH}" class="spark-gap" />`);
      } else {
        const v = Number(rawVal);
        if (v > safeAxis) hasOverflow = true;
        const y = yFor(v);
        curSeg.push(`${x.toFixed(1)},${y.toFixed(1)}`);
        lastPt = { x, y, v };
      }
    });
    if (curSeg.length > 0) segments.push(curSeg);

    const breach = lastPt && lastPt.v >= safeBad;
    const dotCls = breach ? "spark-dot-bad" : "spark-dot";
    const linesHtml = segments
      .filter((seg) => seg.length >= 2)
      .map((seg) => `<polyline points="${seg.join(" ")}" class="spark-line" />`)
      .join("");
    const dotHtml = lastPt
      ? `<circle cx="${lastPt.x.toFixed(1)}" cy="${lastPt.y.toFixed(1)}" r="3.5" class="${dotCls}" />`
      : "";
    const ovHtml = hasOverflow
      ? `<text x="${W - padR}" y="${padT + 9}" text-anchor="end" class="svg-label-warn">OVERFLOW (&gt;${esc(safeAxis)}${esc(u)})</text>`
      : "";

    return `<svg class="viz-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(field)} fixed-axis sparkline with shaded threshold zones">
      <rect x="${padL}" y="${padT}" width="${plotW}" height="${badZoneH.toFixed(1)}" class="svg-bad-zone" />
      <rect x="${padL}" y="${yBad.toFixed(1)}" width="${plotW}" height="${warnZoneH.toFixed(1)}" class="svg-warn-zone" />
      ${gapRects.join("")}
      <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" class="svg-axis" />
      <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" class="svg-axis" />
      <line x1="${padL}" y1="${yWarn.toFixed(1)}" x2="${W - padR}" y2="${yWarn.toFixed(1)}" class="svg-thresh" />
      <line x1="${padL}" y1="${yBad.toFixed(1)}" x2="${W - padR}" y2="${yBad.toFixed(1)}" class="svg-thresh-bad" />
      <text x="${padL - 3}" y="${padT + 4}" text-anchor="end" class="svg-label">${esc(safeAxis)}</text>
      <text x="${padL - 3}" y="${padT + plotH}" text-anchor="end" class="svg-label">0</text>
      <text x="${W - padR}" y="${H - 2}" text-anchor="end" class="svg-label">fixed 0..${esc(safeAxis)}${esc(u)} · warn ${esc(safeWarn)} / imp ${esc(safeBad)}</text>
      ${linesHtml}
      ${dotHtml}
      ${ovHtml}
    </svg>`;
  }

  function renderRibbonSvg(label, r, unit, warnVal, badVal) {
    if (!r || r.p50 == null) {
      return `<div><strong>${esc(label)}</strong>: <em>UNKNOWN</em></div>`;
    }
    const axisMax = Math.max(1, num(r.axis_max, 100));
    const W = 420;
    const H = 54;
    const padL = 12;
    const padR = 14;
    const trackW = W - padL - padR;
    const xFor = (v) => padL + (Math.max(0, Math.min(axisMax, num(v, 0))) / axisMax) * trackW;

    const x50 = xFor(r.p50);
    const x95 = Math.max(x50, xFor(r.p95));
    const x99 = Math.max(x95, xFor(r.p99));
    const xMax = xFor(r.max);
    const xWarn = warnVal != null ? xFor(warnVal) : null;
    const xBad = badVal != null ? xFor(badVal) : null;
    const midX = padL + trackW / 2;
    const midLabel = axisMax % 2 === 0 ? String(axisMax / 2) : (axisMax / 2).toFixed(1);

    const ovBadge = r.overflow ? '<span class="tag-overflow">OVERFLOW</span>' : "";
    const ovCap = r.overflow
      ? `<rect x="${(W - padR - 4).toFixed(1)}" y="11" width="6" height="16" class="ribbon-overflow-cap"><title>Max ${esc(r.max)} exceeds fixed axis ${esc(axisMax)}</title></rect>`
      : "";
    const badZone = xBad != null
      ? `<rect x="${xBad.toFixed(1)}" y="10" width="${Math.max(0, padL + trackW - xBad).toFixed(1)}" height="18" class="svg-bad-zone" />`
      : "";
    const warnLine = xWarn != null
      ? `<line x1="${xWarn.toFixed(1)}" y1="8" x2="${xWarn.toFixed(1)}" y2="30" class="svg-thresh"><title>Degraded threshold ${esc(warnVal)}${esc(unit)}</title></line>`
      : "";
    const badLine = xBad != null
      ? `<line x1="${xBad.toFixed(1)}" y1="8" x2="${xBad.toFixed(1)}" y2="30" class="svg-thresh-bad"><title>Impaired threshold ${esc(badVal)}${esc(unit)}</title></line>`
      : "";

    const svg = `<svg class="viz-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label)} percentile ribbon">
      ${badZone}
      <rect x="${padL}" y="14" width="${trackW}" height="10" rx="2" class="ribbon-track" />
      <rect x="${x50.toFixed(1)}" y="14" width="${Math.max(2, x95 - x50).toFixed(1)}" height="10" class="ribbon-p50-p95" />
      <rect x="${x95.toFixed(1)}" y="15" width="${Math.max(1, x99 - x95).toFixed(1)}" height="8" class="ribbon-p95-p99" />
      <line x1="${x50.toFixed(1)}" y1="11" x2="${x50.toFixed(1)}" y2="27" class="ribbon-p50-mark" />
      ${warnLine}
      ${badLine}
      <circle cx="${xMax.toFixed(1)}" cy="19" r="3.5" class="ribbon-max-mark"><title>Max=${esc(r.max)}${esc(unit)}</title></circle>
      ${ovCap}
      <text x="${padL}" y="44" class="svg-label">0</text>
      <text x="${midX.toFixed(1)}" y="44" text-anchor="middle" class="svg-label">${esc(midLabel)}${esc(unit)}</text>
      <text x="${W - padR}" y="44" text-anchor="end" class="svg-label">${esc(axisMax)}${esc(unit)}</text>
    </svg>`;

    return `<div>
      <div class="kpi-headline"><strong>${esc(label)}</strong><span>${ovBadge}</span></div>
      ${svg}
      <div class="ribbon-stats">
        <span>P50 <strong>${esc(r.p50)}${esc(unit)}</strong></span>
        <span>P95 <strong>${esc(r.p95)}${esc(unit)}</strong></span>
        <span>P99 <strong>${esc(r.p99)}${esc(unit)}</strong></span>
        <span>Max <strong>${esc(r.max)}${esc(unit)}</strong></span>
        <span>(fixed 0..${esc(axisMax)}${esc(unit)})</span>
      </div>
    </div>`;
  }

  function renderNsxEdgesSvg(edges) {
    if (!Array.isArray(edges) || edges.length === 0) {
      return '<div class="kpi-sub">NSX datapath nominal (no active Edge nodes reported)</div>';
    }
    const W = 360;
    const H = 18;
    const warnX = (0.70 * W).toFixed(1);
    const badX = (0.85 * W).toFixed(1);
    const badZoneW = (0.15 * W).toFixed(1);
    return edges
      .map((e) => {
        const maxCore = Math.max(0, Math.min(100, num(e.cpu_max_core_pct, 0)));
        const avgCore = Math.max(0, Math.min(100, num(e.cpu_avg_core_pct, 0)));
        const maxW = ((maxCore / 100) * W).toFixed(1);
        const avgW = ((avgCore / 100) * W).toFixed(1);
        const maxCls = maxCore >= 85 ? "edge-bar-max-bad" : "edge-bar-max-ok";
        return `<div class="edge-row">
          <div class="edge-head">
            <strong>${esc(e.edge_id)}</strong>
            <span>max core <strong>${esc(e.cpu_max_core_pct)}%</strong> · avg ${esc(e.cpu_avg_core_pct)}% · mem ${esc(e.mem_used_pct)}%</span>
          </div>
          <svg class="viz-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="NSX Edge DPDK core utilization">
            <rect x="0" y="2" width="${W}" height="14" rx="2" class="edge-bar-bg" />
            <rect x="${badX}" y="2" width="${badZoneW}" height="14" class="svg-bad-zone" />
            <rect x="0" y="2" width="${maxW}" height="8" class="${maxCls}" />
            <rect x="0" y="10" width="${avgW}" height="6" class="edge-bar-avg" />
            <line x1="${warnX}" y1="0" x2="${warnX}" y2="${H}" class="svg-thresh" />
            <line x1="${badX}" y1="0" x2="${badX}" y2="${H}" class="svg-thresh-bad" />
          </svg>
        </div>`;
      })
      .join("");
  }

  function renderSliceBar(slices) {
    const bar = document.getElementById("slice-bar");
    if (scope !== "fleet" || !slices || typeof slices !== "object") {
      bar.classList.add("hidden");
      bar.innerHTML = "";
      return;
    }
    const groups = [];
    ALLOWED_SLICE_DIMS.forEach((dim) => {
      const vals = Array.isArray(slices[dim]) ? slices[dim].filter((v) => v && v !== "[REDACTED]") : [];
      if (vals.length === 0) return;
      const chips = vals
        .map((val) => {
          const isAct = activeFilters[dim] === val;
          return `<button type="button" class="slice-chip${isAct ? " active" : ""}" data-dim="${esc(dim)}" data-val="${esc(val)}">${esc(val)}</button>`;
        })
        .join("");
      groups.push(`<div class="slice-group"><span class="slice-dim-label">${esc(dim)}</span>${chips}</div>`);
    });
    if (groups.length === 0) {
      bar.classList.add("hidden");
      bar.innerHTML = "";
      return;
    }
    const hasActive = Object.keys(activeFilters).length > 0;
    const clearBtn = hasActive ? '<button type="button" id="slice-clear-btn" class="slice-clear">Clear filters</button>' : "";
    bar.innerHTML = groups.join("") + clearBtn;
    bar.classList.remove("hidden");

    bar.querySelectorAll(".slice-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const d = btn.dataset.dim;
        const v = btn.dataset.val;
        if (!ALLOWED_SLICE_DIMS.includes(d)) return;
        if (activeFilters[d] === v) {
          delete activeFilters[d];
        } else {
          activeFilters[d] = v;
        }
        refresh();
      });
    });
    const clearEl = document.getElementById("slice-clear-btn");
    if (clearEl) {
      clearEl.addEventListener("click", () => {
        Object.keys(activeFilters).forEach((k) => delete activeFilters[k]);
        refresh();
      });
    }
  }

  async function openDrilldown(host) {
    const drawer = document.getElementById("drilldown-drawer");
    drawer.classList.remove("hidden");
    drawer.textContent = `Loading 428 drill-down for ${host}...`;
    const q = new URLSearchParams({ host });
    if (wallboard) q.set("mode", "wallboard");
    const resp = await fetch(`/api/vmware/drilldown?${q.toString()}`);
    const data = await resp.json();
    if (!resp.ok) {
      drawer.innerHTML = `<div class="banner-lockdown">Denied (${esc(resp.status)}): ${esc(data.error)}</div>`;
      return;
    }
    if (data.status === "unavailable_lockdown" || data.status === "error") {
      drawer.innerHTML = `<div class="banner-lockdown">${esc(data.message)}</div>`;
      return;
    }
    const rows = (data.culprits || [])
      .map((c) => `<tr><td>${esc(c.entity_type)}</td><td>${esc(c.entity_id)}</td><td>${esc(c.resource)}</td><td>${esc(c.score)}</td></tr>`)
      .join("");
    drawer.innerHTML = `<strong>Drill-down: ${esc(data.host)}</strong><table><thead><tr><th>Type</th><th>Entity</th><th>Resource</th><th>Score</th></tr></thead><tbody>${rows || '<tr><td colspan="4">No culprits</td></tr>'}</tbody></table>`;
  }

  async function refresh() {
    syncWallboardUi();
    const seq = ++refreshSeq;
    if (activeAbort) {
      activeAbort.abort();
    }
    const ctrl = new AbortController();
    activeAbort = ctrl;

    const win = winSelect.value;
    const q = new URLSearchParams({ window: win });
    if (wallboard) q.set("mode", "wallboard");
    if (!wallboard && params.get("host")) q.set("host", params.get("host"));
    if (params.get("cluster")) q.set("cluster", params.get("cluster"));
    if (scope === "fleet") {
      Object.entries(activeFilters).forEach(([k, v]) => {
        if (v) q.set(k, v);
      });
    }

    const endpoint =
      scope === "esx"
        ? `/api/esx/snapshot?${q}`
        : scope === "cluster"
        ? `/api/cluster/snapshot?${q}`
        : `/api/fleet/summary?${q}`;

    let snapRes;
    let culpRes;
    try {
      [snapRes, culpRes] = await Promise.all([
        fetch(endpoint, { signal: ctrl.signal }),
        fetch(`/api/vmware/culprits?scope=${scope}&k=10${wallboard ? "&mode=wallboard" : ""}`, { signal: ctrl.signal }),
      ]);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      throw err;
    }
    const data = await snapRes.json();
    const culp = await culpRes.json();
    if (seq !== refreshSeq) return;

    const slo = data.slo || data.fleet_slo || {};
    const wd = data.watchdog || {};
    const dh = data.dark_hosts;

    // Band 0 Header: Coverage ("Reporting N of M"), Freshness, Dual Local + UTC Clock
    if (dh && typeof dh === "object") {
      const totalH = DARK_BUCKET_ORDER.reduce((acc, k) => acc + Math.max(0, num(dh[k], 0)), 0);
      const repH = num(dh.reporting, 0) + num(dh.lockdown_limited, 0);
      document.getElementById("meta-coverage").textContent = `Reporting ${repH} of ${totalH} hosts`;
    } else {
      document.getElementById("meta-coverage").textContent = `Host: ${data.host || "single"} (coverage ${slo.coverage_pct ?? 0}%)`;
    }
    document.getElementById("meta-freshness").textContent = `Age: ${wd.snapshot_age_sec != null ? wd.snapshot_age_sec + "s" : "n/a"} · 20s grid`;
    document.getElementById("meta-clock").textContent = formatDualClock(data.ts);

    const verdict = slo.verdict || "UNKNOWN";
    const pill = document.getElementById("verdict-pill");
    pill.textContent = verdict;
    pill.className = `pill pill-${verdict}`;

    const confPill = document.getElementById("confidence-pill");
    confPill.classList.toggle("hidden", !slo.low_confidence);

    const reasons = Array.isArray(slo.latest_breach_reasons) ? slo.latest_breach_reasons : [];
    document.getElementById("breach-summary").textContent = reasons.length ? reasons.slice(0, 3).join(" · ") : "";

    const unkPct = slo.unknown_pct != null ? `${esc(slo.unknown_pct)}%` : "0%";
    document.getElementById("slo-metrics").innerHTML = [
      `<div class="kv-card">Yield: <strong>${slo.yield_pct == null ? "UNKNOWN" : esc(slo.yield_pct) + "%"}</strong></div>`,
      `<div class="kv-card">Good min: <strong>${esc(slo.good_minutes)}</strong></div>`,
      `<div class="kv-card">Bad min: <strong>${esc(slo.bad_minutes)}</strong></div>`,
      `<div class="kv-card">Unknown min: <strong>${esc(slo.unknown_minutes)} (${unkPct})</strong></div>`,
      `<div class="kv-card">Coverage: <strong>${esc(slo.coverage_pct)}%</strong></div>`,
    ].join("");

    document.getElementById("slo-strip").innerHTML = renderSloStripSvg(data.series);

    document.getElementById("dark-host-bar").innerHTML = renderDarkHostBarSvg(dh);
    document.getElementById("dark-host-strip").innerHTML = dh
      ? DARK_BUCKET_ORDER.filter((k) => k in dh)
          .map(
            (k) =>
              `<div class="bucket-chip"><span class="bucket-dot dot-${esc(k)}"></span>${esc(k)}: <strong>${esc(dh[k])}</strong></div>`
          )
          .join("")
      : "";

    const badges = [];
    if (data.ha) badges.push(`HA deficit=${data.ha.failover_deficit} · isolated=${data.ha.isolated_hosts} · hb_ds=${data.ha.heartbeat_datastores}`);
    if (data.vsan && data.vsan.enabled) badges.push(`vSAN=${data.vsan.health_status} · resync=${data.vsan.resync_objects} · cong=${data.vsan.congestion_max}`);
    if (data.nsx) badges.push(`NSX CP=${data.nsx.control_plane_status} · BFD down=${data.nsx.bfd_tunnels_down} · BGP down=${data.nsx.bgp_peers_down}`);
    document.getElementById("control-badges").innerHTML = badges
      .map((b) => `<span class="bucket-chip">${esc(b)}</span>`)
      .join("");

    // Hard-limit headroom (one "all clear" line until a hard limit crosses threshold)
    const hr = data.headroom;
    const hrEl = document.getElementById("headroom-strip");
    if (hr && hr.all_clear) {
      hrEl.className = "headroom-strip";
      const minFreeTxt = hr.min_datastore_free_pct != null ? `${hr.min_datastore_free_pct}% min datastore free` : "datastores ok";
      hrEl.textContent = `Hard-limit headroom: All clear (${minFreeTxt} · max VM snapshot age ${hr.max_snapshot_age_hours}h)`;
    } else if (hr && Array.isArray(hr.warnings)) {
      hrEl.className = "headroom-strip headroom-warn";
      hrEl.textContent = `Hard-limit headroom ALERT: ${hr.warnings.join(" · ")}`;
    } else {
      hrEl.className = "headroom-strip";
      hrEl.textContent = "Hard-limit headroom: awaiting datastore/snapshot telemetry";
    }

    // Bands 2-5 in canonical order: Memory -> CPU -> Storage -> Network
    if (scope === "esx") {
      const psi = data.proxy_psi || {};
      const series = data.series || [];
      const memVal = psi.mem && psi.mem.value != null ? `${esc(psi.mem.value)}%` : "UNKNOWN";
      const cpuVal = psi.cpu && psi.cpu.value != null ? `${esc(psi.cpu.value)}%` : "UNKNOWN";
      const stoVal = psi.storage && psi.storage.value != null ? `${esc(psi.storage.value)}%` : "UNKNOWN";
      const netVal = psi.net && psi.net.value != null ? `${esc(psi.net.value)}%` : "UNKNOWN";

      const pcpuNums = Array.isArray(data.pcpu_skew) ? data.pcpu_skew.map(Number).filter(Number.isFinite) : [];
      const pcpu = pcpuNums.length
        ? `pCPU skew: max ${esc(Math.max(...pcpuNums))}% / min ${esc(Math.min(...pcpuNums))}%`
        : "pCPU skew: n/a";
      const numa = Array.isArray(data.numa_local_pct) && data.numa_local_pct.length
        ? `NUMA local: ${esc(data.numa_local_pct.join("%, "))}%`
        : "NUMA local: n/a";
      const lunMeta = (data.luns || [])
        .slice(0, 3)
        .map(
          (l) =>
            `${esc(l.lun_id)}: R ${esc(l.gavg_read_ms)}ms / W ${esc(l.gavg_write_ms)}ms (mean GAVG; DAVG ${esc(l.davg_read_ms)}/${esc(l.davg_write_ms)}ms; paths=${esc(l.paths_active)}/${esc(l.paths_dead)} dead)`
        )
        .join(" · ");
      const nicMeta = (data.nics || [])
        .map((n) => {
          const spd = n.link_speed_mbps != null ? n.link_speed_mbps : n.speed_mbps;
          return `${esc(n.nic)}: ${n.link_up ? "UP" : "DOWN"}${spd != null ? " " + esc(spd) + "Mbps" : ""}`;
        })
        .join(" · ");

      document.getElementById("mem-panel").innerHTML =
        `<div class="kpi-headline"><span class="kpi-val">${memVal}</span><span class="kpi-sub">${numa}</span></div>` +
        renderSparklineSvg(series, "mem", 25, 5, 10, "%");
      document.getElementById("cpu-panel").innerHTML =
        `<div class="kpi-headline"><span class="kpi-val">${cpuVal}</span><span class="kpi-sub">${pcpu}</span></div>` +
        renderSparklineSvg(series, "cpu", 50, 5, 10, "%");
      document.getElementById("storage-panel").innerHTML =
        `<div class="kpi-headline"><span class="kpi-val">${stoVal}</span><span class="kpi-sub">LUNs: ${esc((data.luns || []).length)} (read/write means)</span></div>` +
        renderSparklineSvg(series, "storage", 100, 30, 50, "%") +
        `<div class="mini-meta">${lunMeta || "No active LUNs"}</div>`;
      document.getElementById("net-panel").innerHTML =
        `<div class="kpi-headline"><span class="kpi-val">${netVal}</span><span class="kpi-sub">NICs: ${esc((data.nics || []).length)}</span></div>` +
        renderSparklineSvg(series, "net", 100, 70, 85, "%") +
        `<div class="mini-meta">${nicMeta || "No NIC telemetry"}</div>`;
    } else {
      const r = data.ribbons || {};
      document.getElementById("mem-panel").innerHTML = renderRibbonSvg("Host Memory Balloon % (across hosts)", r.mem_balloon, "%", 5, 10);
      document.getElementById("cpu-panel").innerHTML = renderRibbonSvg("Host CPU Scheduler Proxy PSI (across hosts)", r.cpu_psi, "%", 5, 10);
      document.getElementById("storage-panel").innerHTML = renderRibbonSvg("Host Storage Latency — GAVG (mean, across hosts)", r.storage_ms, "ms", 15, 25);
      const edges = (data.nsx && data.nsx.edges) || [];
      document.getElementById("net-panel").innerHTML = renderNsxEdgesSvg(edges);
    }

    renderSliceBar(data.slices);

    // Cause-class hypothesis (neutral non-status framing per Guide Finding 1.6)
    const hyp = data.cause_hypothesis;
    const hypEl = document.getElementById("hypothesis-box");
    if (hyp && hyp.cause_class && hyp.cause_class !== "none") {
      hypEl.classList.remove("hidden");
      hypEl.innerHTML = `<strong>Cause-class hypothesis:</strong> <code>${esc(hyp.cause_class)}</code> (confidence: ${esc(hyp.confidence)}) — ${esc(hyp.statement)}`;
    } else {
      hypEl.classList.add("hidden");
      hypEl.innerHTML = "";
    }

    const attr = data.attribution;
    if (attr) {
      const factors = Array.isArray(attr.top_factors) && attr.top_factors.length
        ? `<div class="factor-list">${attr.top_factors
            .slice(0, 4)
            .map(
              (f) =>
                `<span class="factor-chip">${esc(f.attribute)} · ${esc(f.bad_in_slice)}/${esc(attr.bad_count)} (${esc(f.breach_coverage_pct)}%, RR=${esc(f.risk_ratio)})</span>`
            )
            .join("")}</div>`
        : "";
      document.getElementById("attribution-box").innerHTML =
        `<div><strong>${esc(attr.classification)}</strong>: ${esc(attr.summary)}</div>${factors}`;
    } else {
      document.getElementById("attribution-box").innerHTML = `Host: <strong>${esc(data.host)}</strong>`;
    }

    let hostsHtml = "";
    if (scope === "cluster" && Array.isArray(data.hosts)) {
      hostsHtml = `<table><thead><tr><th>Host</th><th>Bucket</th><th>CPU PSI</th><th>Storage (mean ms)</th><th>Action</th></tr></thead><tbody>${data.hosts
        .map(
          (h) =>
            `<tr><td>${esc(h.esxi_host)}</td><td>${esc(h.dark_bucket)}</td><td>${h.cpu_psi == null ? "UNKNOWN" : esc(h.cpu_psi) + "%"}</td><td>${esc(h.storage_gavg_ms)}</td><td>${wallboard ? "<em>Redacted</em>" : `<button type="button" class="drill-btn" data-host="${esc(h.esxi_host)}">Drill-down</button>`}</td></tr>`
        )
        .join("")}</tbody></table>`;
    }
    const culpRows = (culp.items || [])
      .map((c) => `<tr><td>${esc(c.entity_type)}</td><td>${esc(c.entity_id)}</td><td>${esc(c.resource)}</td><td>${esc(c.score)}</td></tr>`)
      .join("");
    document.getElementById("culprits-table").innerHTML = `${hostsHtml}<table><thead><tr><th>Type</th><th>Culprit</th><th>Resource</th><th>Score</th></tr></thead><tbody>${culpRows || '<tr><td colspan="4">None</td></tr>'}</tbody></table>`;
    document.querySelectorAll(".drill-btn").forEach((btn) => {
      btn.addEventListener("click", () => openDrilldown(btn.dataset.host));
    });

    // Band 7: Plain-word Posture Tiles (Lens numbers secondary per Guide Finding 1.2)
    const p = data.posture || data.posture_summary || {};
    const lenses = [
      ["Out of support", "Lens 2 · Software currency", p.lens2_software_state],
      ["Unpatched", "Lens 3 · Patch & KEV", p.lens3_patch_state],
      ["Risky config", "Lens 4 · Configuration", p.lens4_config_state],
      ["Hardening", "Lens 5 · Security", p.lens5_security_state],
      ["Blind spots", "Lens 6 · Observability", p.lens6_observability_state],
    ];
    document.getElementById("posture-grid").innerHTML = lenses
      .map(
        ([plain, sub, val]) =>
          `<div class="lens-card"><div class="lens-title">${esc(plain)}</div><div class="lens-num">${esc(sub)}</div><span class="lens-state ${lensClass(val)}">${esc(val || "UNKNOWN")}</span></div>`
      )
      .join("");

    document.getElementById("watchdog-panel").innerHTML =
      `Poll latency: <strong>${esc(wd.poll_latency_sec)}s</strong> · Snapshot age: <strong>${esc(wd.snapshot_age_sec)}s</strong> · 429 shed: <strong>${wd.host_perf_shed ? "ACTIVE" : "OFF"}</strong>`;

    // Collapsed Context Row (elastic consumption — non-alerting)
    const ctx = data.context || {};
    document.getElementById("context-panel").innerHTML = [
      `<div class="kv-row">`,
      `<div class="kv-card">Max host CPU use (elastic): <strong>${ctx.host_cpu_usage_max_pct == null ? "n/a" : esc(ctx.host_cpu_usage_max_pct) + "%"}</strong></div>`,
      `<div class="kv-card">Max host Mem use (elastic): <strong>${ctx.host_mem_usage_max_pct == null ? "n/a" : esc(ctx.host_mem_usage_max_pct) + "%"}</strong></div>`,
      `<div class="kv-card">Active vMotions: <strong>${esc(ctx.active_vmotions ?? 0)}</strong></div>`,
      `<div class="kv-card">Hosts in scope: <strong>${esc(ctx.host_count ?? 0)}</strong></div>`,
      `</div>`,
      `<p class="panel-subtitle">${esc(ctx.note || "Elastic consumption context only.")}</p>`,
    ].join("");
  }

  async function openInspector() {
    const res = await fetch("/api/vmware/catalog");
    const cat = await res.json();
    const rows = Object.entries(cat.metrics || {})
      .map(
        ([k, v]) =>
          `<tr><td><code>${esc(k)}</code></td><td>${esc(v.pmid)}</td><td>${esc(v.subsystem)}</td><td>${esc(v.units)}</td><td>${v.is_mean ? "MEAN" : v.modelled ? "MODELLED" : "NATIVE"}</td><td>${esc(v.formula)}</td></tr>`
      )
      .join("");
    document.getElementById("inspector-body").innerHTML = `<table><thead><tr><th>Metric</th><th>PMID</th><th>Subsystem</th><th>Units</th><th>Kind</th><th>Formula / Threshold</th></tr></thead><tbody>${rows}</tbody></table>`;
    inspectorModal.showModal();
  }

  winSelect.addEventListener("change", refresh);
  wallboardBtn.addEventListener("click", toggleWallboard);
  document.getElementById("inspector-btn").addEventListener("click", openInspector);
  document.getElementById("inspector-close").addEventListener("click", () => inspectorModal.close());
  document.getElementById("glossary-btn").addEventListener("click", () => glossaryModal.showModal());
  document.getElementById("glossary-close").addEventListener("click", () => glossaryModal.close());

  document.addEventListener("keydown", (e) => {
    if (e.target && (e.target.tagName === "INPUT" || e.target.tagName === "SELECT" || e.target.tagName === "TEXTAREA")) {
      return;
    }
    if (e.key >= "1" && e.key <= "9") {
      const el = document.getElementById(`band-${e.key}`);
      if (el) el.focus();
    } else if (e.key === "t") {
      const opts = ["5m", "15m", "30m", "1h", "3h", "6h", "24h"];
      winSelect.value = opts[(opts.indexOf(winSelect.value) + 1) % opts.length];
      refresh();
    } else if (e.key === "w") {
      toggleWallboard();
    } else if (e.key === "g") {
      glossaryModal.showModal();
    } else if (e.key === "?") {
      openInspector();
    }
  });

  refresh();
  setInterval(refresh, 20000);
})();
