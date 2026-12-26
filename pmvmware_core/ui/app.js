(() => {
  const path = window.location.pathname;
  const scope = path.startsWith("/esx") ? "esx" : path.startsWith("/cluster") ? "cluster" : "fleet";
  const params = new URLSearchParams(window.location.search);
  let wallboard = params.get("mode") === "wallboard";

  const scopeNames = { esx: "pmesx", cluster: "pmvmcluster", fleet: "pmvmfleet" };
  document.getElementById("scope-title").textContent = scopeNames[scope];
  document.querySelectorAll(".scope-nav a").forEach((a) => {
    if (a.dataset.scope === scope) a.classList.add("active");
  });

  const winSelect = document.getElementById("window-select");
  const modal = document.getElementById("inspector-modal");

  function esc(v) {
    return String(v == null ? "" : v)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function ribbonHtml(label, r) {
    if (!r || r.p50 == null) return `<div>${esc(label)}: <em>UNKNOWN</em></div>`;
    const ov = r.overflow ? '<span class="tag-overflow">OVERFLOW</span>' : "";
    return `<div><strong>${esc(label)}</strong> (axis 0..${esc(r.axis_max)}): P50=${esc(r.p50)} · P95=${esc(r.p95)} · P99=${esc(r.p99)} · Max=${esc(r.max)}${ov}</div>`;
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
      drawer.innerHTML = `<div class="banner-lockdown">Denied (${resp.status}): ${esc(data.error)}</div>`;
      return;
    }
    if (data.status === "unavailable_lockdown") {
      drawer.innerHTML = `<div class="banner-lockdown">${esc(data.message)}</div>`;
      return;
    }
    const rows = (data.culprits || [])
      .map((c) => `<tr><td>${esc(c.entity_type)}</td><td>${esc(c.entity_id)}</td><td>${esc(c.resource)}</td><td>${esc(c.score)}</td></tr>`)
      .join("");
    drawer.innerHTML = `<strong>Drill-down: ${esc(data.host)}</strong><table><thead><tr><th>Type</th><th>Entity</th><th>Resource</th><th>Score</th></tr></thead><tbody>${rows || '<tr><td colspan="4">No culprits</td></tr>'}</tbody></table>`;
  }

  async function refresh() {
    const win = winSelect.value;
    const q = new URLSearchParams({ window: win });
    if (wallboard) q.set("mode", "wallboard");
    if (params.get("host")) q.set("host", params.get("host"));
    if (params.get("cluster")) q.set("cluster", params.get("cluster"));

    const endpoint =
      scope === "esx"
        ? `/api/esx/snapshot?${q}`
        : scope === "cluster"
        ? `/api/cluster/snapshot?${q}`
        : `/api/fleet/summary?${q}`;

    const [snapRes, culpRes] = await Promise.all([
      fetch(endpoint),
      fetch(`/api/vmware/culprits?scope=${scope}&k=10${wallboard ? "&mode=wallboard" : ""}`),
    ]);
    const data = await snapRes.json();
    const culp = await culpRes.json();

    const slo = data.slo || data.fleet_slo || {};
    const pill = document.getElementById("verdict-pill");
    pill.textContent = slo.verdict || "UNKNOWN";
    pill.className = `pill pill-${slo.verdict || "UNKNOWN"}`;

    document.getElementById("slo-metrics").innerHTML = [
      `<div class="kv-card">Yield: <strong>${slo.yield_pct == null ? "UNKNOWN" : slo.yield_pct + "%"}</strong></div>`,
      `<div class="kv-card">Good min: <strong>${esc(slo.good_minutes)}</strong></div>`,
      `<div class="kv-card">Bad min: <strong>${esc(slo.bad_minutes)}</strong></div>`,
      `<div class="kv-card">Unknown min: <strong>${esc(slo.unknown_minutes)}</strong></div>`,
      `<div class="kv-card">Coverage: <strong>${esc(slo.coverage_pct)}%</strong></div>`,
    ].join("");

    const dh = data.dark_hosts;
    document.getElementById("dark-host-strip").innerHTML = dh
      ? Object.entries(dh)
          .map(([k, v]) => `<div class="bucket-chip">${esc(k)}: <strong>${esc(v)}</strong></div>`)
          .join("")
      : "";

    const badges = [];
    if (data.ha) badges.push(`HA deficit=${data.ha.failover_deficit} · isolated=${data.ha.isolated_hosts}`);
    if (data.vsan && data.vsan.enabled) badges.push(`vSAN=${data.vsan.health_status} · resync=${data.vsan.resync_objects}`);
    if (data.nsx) badges.push(`NSX CP=${data.nsx.control_plane_status} · BFD down=${data.nsx.bfd_tunnels_down} · BGP down=${data.nsx.bgp_peers_down}`);
    document.getElementById("control-badges").innerHTML = badges
      .map((b) => `<span class="bucket-chip">${esc(b)}</span>`)
      .join("");

    if (scope === "esx") {
      const psi = data.proxy_psi || {};
      document.getElementById("cpu-panel").innerHTML = `CPU Proxy PSI: <strong>${psi.cpu && psi.cpu.value != null ? psi.cpu.value + "%" : "UNKNOWN"}</strong> · NUMA local: ${esc((data.numa_local_pct || []).join("%, "))}%`;
      document.getElementById("mem-panel").innerHTML = `Memory Proxy PSI: <strong>${psi.mem && psi.mem.value != null ? psi.mem.value + "%" : "UNKNOWN"}</strong>`;
      document.getElementById("storage-panel").innerHTML = `Storage Proxy PSI: <strong>${psi.storage && psi.storage.value != null ? psi.storage.value + "%" : "UNKNOWN"}</strong> · LUNs: ${esc((data.luns || []).length)}`;
      document.getElementById("net-panel").innerHTML = `Net Proxy PSI: <strong>${psi.net && psi.net.value != null ? psi.net.value + "%" : "UNKNOWN"}</strong> · NICs: ${esc((data.nics || []).length)}`;
    } else {
      const r = data.ribbons || {};
      document.getElementById("cpu-panel").innerHTML = ribbonHtml("Host CPU Proxy PSI (%)", r.cpu_psi);
      document.getElementById("mem-panel").innerHTML = ribbonHtml("Host Memory Balloon (%)", r.mem_balloon);
      document.getElementById("storage-panel").innerHTML = ribbonHtml("Host Storage Latency (ms)", r.storage_ms);
      const edges = (data.nsx && data.nsx.edges) || [];
      document.getElementById("net-panel").innerHTML = edges.length
        ? edges.map((e) => `<div>${esc(e.edge_id)}: max core <strong>${esc(e.cpu_max_core_pct)}%</strong> (avg ${esc(e.cpu_avg_core_pct)}%)</div>`).join("")
        : "NSX datapath nominal";
    }

    const attr = data.attribution;
    document.getElementById("attribution-box").innerHTML = attr
      ? `<strong>${esc(attr.classification)}</strong>: ${esc(attr.summary)}`
      : `Host: ${esc(data.host)}`;

    let hostsHtml = "";
    if (scope === "cluster" && Array.isArray(data.hosts)) {
      hostsHtml = `<table><thead><tr><th>Host</th><th>Bucket</th><th>CPU PSI</th><th>Storage ms</th><th>Action</th></tr></thead><tbody>${data.hosts
        .map(
          (h) =>
            `<tr><td>${esc(h.esxi_host)}</td><td>${esc(h.dark_bucket)}</td><td>${h.cpu_psi == null ? "UNKNOWN" : esc(h.cpu_psi) + "%"}</td><td>${esc(h.storage_gavg_ms)}</td><td><button type="button" class="drill-btn" data-host="${esc(h.esxi_host)}">Drill-down</button></td></tr>`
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

    const p = data.posture || data.posture_summary || {};
    const lenses = [
      ["Lens 2 · Software", p.lens2_software_state],
      ["Lens 3 · Patch", p.lens3_patch_state],
      ["Lens 4 · Config", p.lens4_config_state],
      ["Lens 5 · Security", p.lens5_security_state],
      ["Lens 6 · Observability", p.lens6_observability_state],
    ];
    document.getElementById("posture-grid").innerHTML = lenses
      .map(([name, val]) => `<div class="kv-card"><div>${esc(name)}</div><strong>${esc(val || "UNKNOWN")}</strong></div>`)
      .join("");

    const wd = data.watchdog || {};
    document.getElementById("watchdog-panel").innerHTML = `Poll latency: <strong>${esc(wd.poll_latency_sec)}s</strong> · Snapshot age: <strong>${esc(wd.snapshot_age_sec)}s</strong> · 429 shed: <strong>${wd.host_perf_shed ? "ACTIVE" : "OFF"}</strong>`;
  }

  async function openInspector() {
    const res = await fetch("/api/vmware/catalog");
    const cat = await res.json();
    const rows = Object.entries(cat.metrics || {})
      .map(([k, v]) => `<tr><td><code>${esc(k)}</code></td><td>${esc(v.pmid)}</td><td>${esc(v.units)}</td><td>${v.modelled ? "MODELLED" : "NATIVE"}</td><td>${esc(v.formula)}</td></tr>`)
      .join("");
    document.getElementById("inspector-body").innerHTML = `<table><thead><tr><th>Metric</th><th>PMID</th><th>Units</th><th>Source</th><th>Formula / Rule</th></tr></thead><tbody>${rows}</tbody></table>`;
    modal.showModal();
  }

  winSelect.addEventListener("change", refresh);
  document.getElementById("wallboard-btn").addEventListener("click", () => {
    wallboard = !wallboard;
    refresh();
  });
  document.getElementById("inspector-btn").addEventListener("click", openInspector);
  document.getElementById("inspector-close").addEventListener("click", () => modal.close());

  document.addEventListener("keydown", (e) => {
    if (e.key >= "1" && e.key <= "9") {
      const el = document.getElementById(`band-${e.key}`);
      if (el) el.focus();
    } else if (e.key === "t") {
      const opts = ["5m", "15m", "1h", "6h", "24h"];
      winSelect.value = opts[(opts.indexOf(winSelect.value) + 1) % opts.length];
      refresh();
    } else if (e.key === "w") {
      wallboard = !wallboard;
      refresh();
    } else if (e.key === "?") {
      openInspector();
    }
  });

  refresh();
  setInterval(refresh, 20000);
})();
