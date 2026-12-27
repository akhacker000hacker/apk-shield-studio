(() => {
  "use strict";

  const STAGES = [
    "uploading",
    "inspecting",
    "extracting",
    "encrypting",
    "generating_runtime",
    "rebuilding",
    "signing",
    "verifying",
    "completed",
  ];

  const state = {
    currentJob: null,
    logs: [],
    eventSource: null,
    pollTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  function fmtBytes(bytes) {
    if (bytes == null || Number.isNaN(bytes)) return "—";
    if (bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const val = bytes / Math.pow(1024, i);
    return `${val < 10 && i > 0 ? val.toFixed(2) : val.toFixed(1)} ${units[i]}`;
  }

  function fmtTime(isoStr) {
    if (!isoStr) return "--:--:--";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return isoStr.slice(11, 19);
    return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function showError(elId, msg) {
    const el = $(elId);
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function stopLiveStream() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, { credentials: "same-origin", ...options });
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    if (!res.ok) {
      const detail = (data && (data.detail || data.message)) || `HTTP ${res.status}`;
      throw new Error(detail);
    }
    return data;
  }

  async function loadHealth() {
    try {
      const data = await apiJson("/api/health");
      const tc = data.toolchain || {};
      const tools = tc.tools || {};
      const required = ["aapt2", "zipalign", "apksigner", "keytool", "d8"];
      const missing = required.filter((k) => !tools[k]);
      const dot = $("toolchain-dot");
      const label = $("toolchain-label");

      if (missing.length === 0 && tc.runtime_stub_ready) {
        dot.className = "status-dot ready";
        label.textContent = `SDK Ready • Stub ${(tc.runtime_stub_size / 1024).toFixed(1)} KB`;
      } else {
        dot.className = "status-dot warn";
        label.textContent = missing.length ? `Missing: ${missing.join(", ")}` : "Runtime stub missing";
      }

      if (data.limits) {
        $("max-size-label").textContent = `Max ${data.limits.max_upload_mb} MB`;
        $("retention-label").textContent = `${data.limits.retention_minutes}`;
      }
    } catch (err) {
      $("toolchain-dot").className = "status-dot warn";
      $("toolchain-label").textContent = "Backend unreachable";
    }
  }

  async function loadJobsList() {
    try {
      const jobs = await apiJson("/api/jobs");
      $("jobs-count").textContent = `${jobs.length}`;
      const list = $("jobs-list");
      list.innerHTML = "";
      if (jobs.length === 0) {
        const empty = document.createElement("div");
        empty.className = "log-empty";
        empty.textContent = "Jobs are isolated to your browser session and deleted automatically after expiration.";
        list.appendChild(empty);
        return;
      }

      for (const job of jobs) {
        const row = document.createElement("div");
        row.className = `job-row${state.currentJob && state.currentJob.job_id === job.job_id ? " selected" : ""}`;
        row.addEventListener("click", () => selectJob(job.job_id));

        const info = document.createElement("div");
        info.className = "job-row-info";
        const name = document.createElement("div");
        name.className = "job-row-name";
        name.textContent = job.original_filename;
        const sub = document.createElement("div");
        sub.className = "job-row-sub";
        sub.textContent = `${job.inspection?.package_name || "unknown"} • ${fmtTime(job.updated_at)}`;
        info.append(name, sub);

        const badge = document.createElement("span");
        badge.className = `status-badge status-${job.status}`;
        badge.textContent = job.status;

        row.append(info, badge);
        list.appendChild(row);
      }
    } catch {
      // Ignore silent refresh error.
    }
  }

  function renderInspection(job) {
    const ins = job.inspection;
    const panel = $("inspection-panel");
    if (!ins) {
      panel.classList.add("hidden");
      return;
    }
    panel.classList.remove("hidden");
    $("inspection-source").textContent = ins.inspection_source || "zip+axml";
    $("apk-package-name").textContent = ins.package_name || "(package unknown)";
    $("apk-filename").textContent = ins.filename;
    $("apk-sha-short").textContent = `SHA-256: ${ins.file_sha256.slice(0, 14)}…`;
    $("apk-sha-short").title = `Input APK SHA-256: ${ins.file_sha256}`;

    $("meta-file-size").textContent = fmtBytes(ins.file_size);
    $("meta-version").textContent =
      ins.version_name || ins.version_code
        ? `${ins.version_name || "?"} (${ins.version_code || "?"})`
        : "—";
    $("meta-sdk").textContent =
      ins.min_sdk != null || ins.target_sdk != null
        ? `min ${ins.min_sdk ?? "?"} / target ${ins.target_sdk ?? "?"}`
        : "—";
    $("meta-dex-count").textContent = `${ins.total_dex_files}`;
    $("meta-dex-size").textContent = fmtBytes(ins.total_dex_size);
    $("meta-abis").textContent = ins.native_abis?.length ? ins.native_abis.join(", ") : "None";
    $("meta-app-class").textContent = ins.resolved_application_class || ins.application_class || "<default Application>";
    $("meta-res-assets").textContent = `${ins.res_count} res / ${ins.asset_count} assets`;

    // Render DEX table dynamically for any count of classes*.dex.
    const tbody = $("dex-table-body");
    tbody.innerHTML = "";
    for (const dex of ins.dex_files || []) {
      const tr = document.createElement("tr");
      const cells = [
        { text: `${dex.index + 1}` },
        { text: dex.name, cls: "dex-name" },
        { text: fmtBytes(dex.size) },
        { text: dex.magic, title: dex.valid_header ? "Valid DEX magic" : "Invalid header" },
        { text: `${dex.sha256.slice(0, 12)}…`, title: dex.sha256 },
      ];
      for (const c of cells) {
        const td = document.createElement("td");
        td.textContent = c.text;
        if (c.cls) td.className = c.cls;
        if (c.title) td.title = c.title;
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }

    // ARSC Analysis Preview (dynamically discovered resource types).
    const arscSec = $("arsc-preview-section");
    const arscPreview = job.arsc_preview;
    if (arscPreview && arscPreview.has_resources_arsc) {
      arscSec.classList.remove("hidden");
      const types =
        (job.arsc_report && job.arsc_report.types_comparison) ||
        arscPreview.types ||
        [];
      $("arsc-preview-meta").textContent = `${types.length} types • ${arscPreview.total_entries} entries`;
      const strip = $("arsc-summary-strip");
      strip.innerHTML = "";
      const chips = [
        `Configs: ${arscPreview.config_count}`,
        `Locales: ${arscPreview.locale_count}`,
        `Res Paths: ${arscPreview.resource_file_path_count}`,
        `Strings Eligible: ${arscPreview.string_analysis?.eligible_strings ?? 0}/${arscPreview.string_analysis?.total_strings ?? 0}`,
        `Framework Refs: ${arscPreview.framework_reference_count}`,
      ];
      if (arscPreview.dynamic_lookup_guard_active) {
        chips.push(`getIdentifier Guard: ON`);
      }
      for (const text of chips) {
        const span = document.createElement("span");
        span.className = "arsc-chip";
        span.textContent = text;
        strip.appendChild(span);
      }

      const tbodyArsc = $("arsc-preview-body");
      tbodyArsc.innerHTML = "";
      for (const t of types) {
        const tr = document.createElement("tr");
        [
          { text: t.type_name, cls: "dex-name" },
          { text: `${t.total_entries}` },
          { text: `${t.eligible_entries}` },
          { text: `${t.protected_entries ?? 0}` },
          { text: `${t.skipped_entries ?? 0}` },
        ].forEach((c) => {
          const td = document.createElement("td");
          td.textContent = c.text;
          if (c.cls) td.className = c.cls;
          tr.appendChild(td);
        });
        tbodyArsc.appendChild(tr);
      }
    } else {
      arscSec.classList.add("hidden");
    }

    // Assets Scan Preview (populated automatically on upload).
    const assetsPrevSec = $("assets-preview-section");
    const assetsPrev = job.assets_preview;
    if (assetsPrev && assetsPrev.has_assets) {
      assetsPrevSec.classList.remove("hidden");
      $("assets-preview-meta").textContent = `${assetsPrev.total_assets} files • ${fmtBytes(assetsPrev.total_size)}`;
      const aStrip = $("assets-summary-strip");
      aStrip.innerHTML = "";
      const aChips = [
        `Empty Dirs: ${assetsPrev.empty_dirs_count}`,
        `Refs Detected: ${assetsPrev.detected_references_count}`,
        `Native Refs: ${assetsPrev.native_referenced_count}`,
        `DEX Refs: ${assetsPrev.dex_referenced_count}`,
      ];
      Object.entries(assetsPrev.by_type || {}).forEach(([t, cnt]) => {
        aChips.push(`${t}: ${cnt}`);
      });
      for (const text of aChips) {
        const span = document.createElement("span");
        span.className = "arsc-chip";
        span.textContent = text;
        aStrip.appendChild(span);
      }
    } else {
      assetsPrevSec.classList.add("hidden");
    }

    // Compatibility warnings.
    const warnings = ins.warnings || [];
    $("warnings-count").textContent = `${warnings.length}`;
    const wList = $("warning-list");
    wList.innerHTML = "";
    for (const w of warnings) {
      const li = document.createElement("li");
      li.className = `warning-item ${w.level}`;
      const pill = document.createElement("span");
      pill.className = `pill pill-${w.level}`;
      pill.textContent = w.level;
      const body = document.createElement("div");
      body.className = "item-body";
      const t = document.createElement("div");
      t.className = "item-title";
      t.textContent = w.title;
      const d = document.createElement("div");
      d.className = "item-detail";
      d.textContent = w.detail;
      body.append(t, d);
      li.append(pill, body);
      wList.appendChild(li);
    }
  }

  function renderProgress(job) {
    const badge = $("job-status-badge");
    const pct = job ? job.progress_percent : 0;
    const status = job ? job.status : "idle";

    badge.className = `status-badge status-${status}`;
    badge.textContent = status;

    $("progress-pct").textContent = `${pct}%`;
    $("progress-fill").style.width = `${pct}%`;
    $("progress-bar-track").setAttribute("aria-valuenow", String(pct));

    if (!job) {
      $("progress-stage-text").textContent = "Upload an APK to begin";
    } else if (job.status === "failed") {
      $("progress-stage-text").textContent = `Failed: ${job.error_message || "Unknown error"}`;
    } else {
      $("progress-stage-text").textContent = job.stage_label || job.stage;
    }

    const activeIdx = job ? STAGES.indexOf(job.stage) : -1;
    const items = document.querySelectorAll("#pipeline-stepper li");
    items.forEach((li) => {
      const stageId = li.getAttribute("data-stage");
      const idx = STAGES.indexOf(stageId);
      li.className = "";
      if (!job) return;
      if (job.status === "completed") {
        li.classList.add("done");
      } else if (job.status === "failed") {
        if (idx < activeIdx) li.classList.add("done");
        else if (idx === activeIdx) li.classList.add("failed");
      } else if (job.status === "inspected") {
        if (idx <= 1) li.classList.add("done");
      } else {
        if (idx < activeIdx) li.classList.add("done");
        else if (idx === activeIdx) li.classList.add("active");
      }
    });

    const canStart =
      job &&
      job.inspection &&
      job.inspection.has_manifest &&
      job.inspection.total_dex_files > 0 &&
      !job.inspection.is_split_apk &&
      job.status !== "queued" &&
      job.status !== "processing";
    $("btn-start-process").disabled = !canStart;
    if (job && (job.status === "queued" || job.status === "processing")) {
      $("btn-start-process").textContent = "Processing...";
    } else if (job && job.status === "completed") {
      $("btn-start-process").textContent = "Rebuild Protected APK";
    } else {
      $("btn-start-process").textContent = "Build Protected APK";
    }
  }

  function renderOutput(job) {
    const panel = $("output-panel");
    if (!job || (!job.verification && !job.key_metadata && !job.arsc_report && !job.assets_report)) {
      panel.classList.add("hidden");
      return;
    }
    panel.classList.remove("hidden");

    const v = job.verification;
    const vBadge = $("verify-badge");
    if (v) {
      vBadge.textContent = v.verified ? "VERIFIED" : "FAILED";
      vBadge.className = `status-badge ${v.verified ? "status-pass" : "status-fail"}`;
      $("out-filename").textContent = v.output_filename || "Output unavailable";
      const schemes = v.signature_schemes?.length ? ` • Schemes: ${v.signature_schemes.join("+")}` : "";
      $("out-meta").textContent =
        v.output_size != null
          ? `${fmtBytes(v.output_size)}${schemes} • SHA-256: ${(v.output_sha256 || "").slice(0, 14)}…`
          : "Verification did not produce a valid file.";
    } else {
      vBadge.textContent = "PENDING";
      vBadge.className = "status-badge";
    }

    const dlBtn = $("btn-download");
    dlBtn.disabled = !job.download_ready;
    dlBtn.dataset.url = job.download_url || "";

    // Key & protection metadata summary (never contains raw encryption keys).
    const kmBox = $("key-meta-box");
    const kmList = $("key-meta-list");
    const entriesWrap = $("meta-entries-wrap");
    const entriesBody = $("meta-entries-body");
    if (job.key_metadata) {
      kmBox.classList.remove("hidden");
      kmList.innerHTML = "";
      const km = job.key_metadata;
      const entries = [
        ["Algorithm", km.algorithm],
        ["Classification", km.security_classification],
        ["Key Mode", km.unique_per_build ? `Unique per build (${km.key_length} bytes)` : `Static (${km.key_length} bytes)`],
        ["Restoration Mode", km.restoration_mode || "none"],
        ["DEX Key ID", km.dex_key_id || "—"],
        ["Manifest Key ID", km.manifest_key_id || "—"],
        ["Protected Entries", `${km.payload_count} payload(s) @ ${fmtBytes(km.chunk_size)} chunks`],
      ];
      for (const [k, val] of entries) {
        const dt = document.createElement("dt");
        dt.textContent = k;
        const dd = document.createElement("dd");
        dd.textContent = val;
        kmList.append(dt, dd);
      }

      const fileEntries = km.entries || [];
      if (fileEntries.length > 0) {
        entriesWrap.classList.remove("hidden");
        $("meta-entries-count").textContent = `${fileEntries.length}`;
        entriesBody.innerHTML = "";
        for (const e of fileEntries) {
          const tr = document.createElement("tr");
          const cells = [
            { text: e.original_filename, cls: "dex-name" },
            { text: e.protected_filename, title: `SHA-256: ${e.integrity_hash}` },
            { text: e.key_id, title: `Encrypted SHA-256: ${e.encrypted_sha256}` },
            { text: e.restoration_method },
          ];
          for (const c of cells) {
            const td = document.createElement("td");
            td.textContent = c.text;
            if (c.cls) td.className = c.cls;
            if (c.title) td.title = c.title;
            tr.appendChild(td);
          }
          entriesBody.appendChild(tr);
        }
      } else {
        entriesWrap.classList.add("hidden");
      }
    } else {
      kmBox.classList.add("hidden");
      entriesWrap.classList.add("hidden");
    }

    // Pre-install Manifest Restoration Card
    const restoreCard = $("manifest-restore-card");
    const restoreResult = $("manifest-restore-result");
    const dlRestoredBtn = $("btn-download-restored");
    if (job.manifest_restore_ready) {
      restoreCard.classList.remove("hidden");
      if (job.manifest_restoration && job.manifest_restoration.restored) {
        const r = job.manifest_restoration;
        restoreResult.classList.remove("hidden");
        restoreResult.textContent = `Restored ${r.output_filename} (${fmtBytes(r.output_size)}) • package=${r.package_name || "?"} • AXML SHA-256=${r.restored_manifest_sha256.slice(0, 12)}…`;
        dlRestoredBtn.classList.remove("hidden");
        dlRestoredBtn.dataset.url = r.download_url || "";
      } else {
        restoreResult.classList.add("hidden");
        dlRestoredBtn.classList.add("hidden");
        dlRestoredBtn.dataset.url = "";
      }
    } else {
      restoreCard.classList.add("hidden");
    }

    // Resource Protection Report (ARSC)
    const arscBox = $("arsc-report-box");
    const arscList = $("arsc-report-list");
    const arscDiffWrap = $("arsc-diff-wrap");
    const arscDiffBody = $("arsc-diff-body");
    if (job.arsc_report) {
      const ar = job.arsc_report;
      arscBox.classList.remove("hidden");
      const badge = $("arsc-report-badge");
      const ok = ar.reference_validation_status === "pass" && ar.failed_transformations === 0;
      badge.textContent = ok ? "VERIFIED" : (ar.reference_validation_status || "INFO").toUpperCase();
      badge.className = ok ? "pill pill-pass" : "pill pill-warn";

      arscList.innerHTML = "";
      const rows = [
        ["Modes Active", (ar.modes_active || []).join(", ") || "none"],
        ["Entries Discovered", `${ar.total_entries_discovered} (${ar.total_resource_types} types)`],
        ["Eligible / Names Obfuscated", `${ar.total_eligible_entries} / ${ar.total_names_obfuscated}`],
        ["Res Paths Obfuscated", `${ar.total_paths_obfuscated}`],
        ["Strings (Analyzed / Eligible / Companion)", `${ar.total_strings_analyzed} / ${ar.total_strings_eligible} / ${ar.total_strings_transformed}`],
        ["Preserved / Failed", `${ar.entries_preserved_count} / ${ar.failed_transformations}`],
        ["ARSC Size", `${fmtBytes(ar.original_arsc_size)} -> ${fmtBytes(ar.rebuilt_arsc_size)}`],
        ["Ref Validation / Rebuild / Sig", `${ar.reference_validation_status} / ${ar.apk_rebuild_status} / ${ar.apk_signature_status}`],
        ["Installation Test", ar.installation_test_status || "not_performed"],
      ];
      if (ar.string_key_id) {
        rows.push(["String Companion Key ID", ar.string_key_id]);
      }
      for (const [k, val] of rows) {
        const dt = document.createElement("dt");
        dt.textContent = k;
        const dd = document.createElement("dd");
        dd.textContent = val;
        arscList.append(dt, dd);
      }

      const samples = ar.before_after_samples || [];
      if (samples.length > 0) {
        arscDiffWrap.classList.remove("hidden");
        $("arsc-diff-count").textContent = `${samples.length}`;
        arscDiffBody.innerHTML = "";
        for (const s of samples) {
          const tr = document.createElement("tr");
          [
            { text: s.kind },
            { text: s.before },
            { text: s.after, cls: "dex-name" },
          ].forEach((c) => {
            const td = document.createElement("td");
            td.textContent = c.text;
            if (c.cls) td.className = c.cls;
            tr.appendChild(td);
          });
          arscDiffBody.appendChild(tr);
        }
      } else {
        arscDiffWrap.classList.add("hidden");
      }
    } else {
      arscBox.classList.add("hidden");
      arscDiffWrap.classList.add("hidden");
    }

    // Assets Protection Report
    const astBox = $("assets-report-box");
    const astList = $("assets-report-list");
    const astMapWrap = $("assets-map-wrap");
    const astMapBody = $("assets-map-body");
    if (job.assets_report) {
      const ar = job.assets_report;
      astBox.classList.remove("hidden");
      const badge = $("assets-report-badge");
      const ok = ar.verification_status === "pass";
      badge.textContent = ok ? "VERIFIED" : (ar.verification_status || "INFO").toUpperCase();
      badge.className = ok ? "pill pill-pass" : "pill pill-info";

      astList.innerHTML = "";
      const rows = [
        ["Assets Found / Protected", `${ar.total_assets_found} / ${ar.total_assets_protected}`],
        ["Originals Replaced / Skipped", `${ar.total_originals_replaced} / ${ar.total_assets_skipped_removal}`],
        ["Original / Protected Size", `${fmtBytes(ar.total_original_size)} -> ${fmtBytes(ar.total_protected_size)}`],
        ["Algorithm", `${ar.algorithm} (${ar.security_classification})`],
        ["Folder Mode", ar.unicode_dirs_used ? "Unicode (NP-Manager style)" : "ASCII compatibility"],
        ["Mapping Status", ar.mapping_status || "generated"],
        ["Refs (Detected / Migrated / Manual)", `${ar.references_detected} / ${ar.references_migrated} / ${ar.references_unsupported_or_manual}`],
        ["Reference Migration Status", ar.reference_migration_status || "—"],
        ["Install / Runtime Test", `${ar.installation_test_status || "not_performed"} / ${ar.runtime_test_status || "not_performed"}`],
      ];
      if (ar.key_id) {
        rows.push(["Asset Key ID", ar.key_id]);
      }
      for (const [k, val] of rows) {
        const dt = document.createElement("dt");
        dt.textContent = k;
        const dd = document.createElement("dd");
        dd.textContent = val;
        astList.append(dt, dd);
      }

      const samples = ar.sample_mappings || [];
      if (samples.length > 0) {
        astMapWrap.classList.remove("hidden");
        $("assets-map-count").textContent = `${samples.length}`;
        astMapBody.innerHTML = "";
        for (const s of samples) {
          const tr = document.createElement("tr");
          [
            { text: s.original_path, cls: "dex-name" },
            { text: s.protected_path },
            { text: s.file_type },
            { text: s.removed_original ? "YES" : "PRESERVED" },
          ].forEach((c) => {
            const td = document.createElement("td");
            td.textContent = c.text;
            if (c.cls) td.className = c.cls;
            tr.appendChild(td);
          });
          astMapBody.appendChild(tr);
        }
      } else {
        astMapWrap.classList.add("hidden");
      }
    } else {
      astBox.classList.add("hidden");
      astMapWrap.classList.add("hidden");
    }

    // Verification checks
    const checks = v?.checks || [];
    $("verify-checks-count").textContent = `${checks.length}`;
    const list = $("verify-checks-list");
    list.innerHTML = "";
    for (const c of checks) {
      const li = document.createElement("li");
      li.className = `check-item ${c.status}`;
      const pill = document.createElement("span");
      pill.className = `pill pill-${c.status}`;
      pill.textContent = c.status.replace("_", " ");
      const body = document.createElement("div");
      body.className = "item-body";
      const t = document.createElement("div");
      t.className = "item-title";
      t.textContent = c.name;
      const d = document.createElement("div");
      d.className = "item-detail";
      d.textContent = c.detail;
      body.append(t, d);
      li.append(pill, body);
      list.appendChild(li);
    }
  }

  function renderLogs() {
    const consoleEl = $("log-console");
    const filter = $("log-filter").value;
    const filtered = state.logs.filter((l) => filter === "ALL" || l.level === filter);
    consoleEl.innerHTML = "";
    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "log-empty";
      empty.textContent = state.logs.length
        ? `No log entries match level ${filter}.`
        : "No logs yet. Upload an APK or compile a test sample to see live backend output.";
      consoleEl.appendChild(empty);
      return;
    }

    for (const entry of filtered) {
      const line = document.createElement("div");
      line.className = "log-line";

      const t = document.createElement("span");
      t.className = "log-time";
      t.textContent = fmtTime(entry.timestamp);

      const lvl = document.createElement("span");
      lvl.className = `log-lvl ${entry.level}`;
      lvl.textContent = entry.level;

      const stage = document.createElement("span");
      stage.className = "log-stage";
      stage.textContent = entry.stage;

      const msg = document.createElement("span");
      msg.className = "log-msg";
      msg.textContent = entry.message;

      line.append(t, lvl, stage, msg);
      consoleEl.appendChild(line);
    }
    consoleEl.scrollTop = consoleEl.scrollHeight;
  }

  function applyJob(job) {
    state.currentJob = job;
    renderInspection(job);
    renderProgress(job);
    renderOutput(job);
  }

  function subscribeJobEvents(jobId) {
    stopLiveStream();
    if (typeof EventSource === "undefined") {
      startPollingFallback(jobId);
      return;
    }
    const es = new EventSource(`/api/jobs/${jobId}/events`, { withCredentials: true });
    state.eventSource = es;

    es.addEventListener("update", (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (data.job) applyJob(data.job);
        if (Array.isArray(data.logs) && data.logs.length) {
          state.logs.push(...data.logs);
          renderLogs();
        }
      } catch {
        // Ignore parse glitches.
      }
    });

    es.addEventListener("done", () => {
      stopLiveStream();
      loadJobsList();
    });

    es.onerror = () => {
      stopLiveStream();
      if (state.currentJob && (state.currentJob.status === "queued" || state.currentJob.status === "processing")) {
        startPollingFallback(jobId);
      }
    };
  }

  function startPollingFallback(jobId) {
    stopLiveStream();
    state.pollTimer = setInterval(async () => {
      try {
        const [job, logResp] = await Promise.all([
          apiJson(`/api/jobs/${jobId}`),
          apiJson(`/api/jobs/${jobId}/logs?offset=${state.logs.length}`),
        ]);
        applyJob(job);
        if (logResp.logs?.length) {
          state.logs.push(...logResp.logs);
          renderLogs();
        }
        if (job.status === "completed" || job.status === "failed") {
          stopLiveStream();
          loadJobsList();
        }
      } catch {
        stopLiveStream();
      }
    }, 600);
  }

  async function selectJob(jobId) {
    stopLiveStream();
    showError("upload-error", "");
    showError("process-error", "");
    try {
      const [job, logResp] = await Promise.all([
        apiJson(`/api/jobs/${jobId}`),
        apiJson(`/api/jobs/${jobId}/logs?offset=0`),
      ]);
      state.logs = logResp.logs || [];
      applyJob(job);
      renderLogs();
      loadJobsList();
      if (job.status === "queued" || job.status === "processing") {
        subscribeJobEvents(jobId);
      }
    } catch (err) {
      showError("upload-error", err.message);
    }
  }

  async function handleApkUpload(file) {
    if (!file) return;
    showError("upload-error", "");
    showError("process-error", "");
    stopLiveStream();
    state.logs = [];
    renderLogs();

    if (!file.name.toLowerCase().endsWith(".apk")) {
      showError("upload-error", "Please select a valid .apk file.");
      return;
    }

    $("progress-stage-text").textContent = "Uploading APK...";
    $("progress-pct").textContent = "10%";
    $("progress-fill").style.width = "10%";

    const form = new FormData();
    form.append("file", file);

    try {
      const job = await apiJson("/api/upload", { method: "POST", body: form });
      const logResp = await apiJson(`/api/jobs/${job.job_id}/logs?offset=0`);
      state.logs = logResp.logs || [];
      applyJob(job);
      renderLogs();
      loadJobsList();
    } catch (err) {
      renderProgress(null);
      showError("upload-error", err.message);
    }
  }

  async function handleSample(sampleType, btn) {
    showError("upload-error", "");
    showError("process-error", "");
    stopLiveStream();
    const origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Building…";
    try {
      const job = await apiJson(`/api/samples/${encodeURIComponent(sampleType)}`, { method: "POST" });
      const logResp = await apiJson(`/api/jobs/${job.job_id}/logs?offset=0`);
      state.logs = logResp.logs || [];
      applyJob(job);
      renderLogs();
      loadJobsList();
    } catch (err) {
      showError("upload-error", err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = origText;
    }
  }

  async function handleStartProcess() {
    if (!state.currentJob) return;
    showError("process-error", "");
    showError("restore-error", "");

    const enableDex = $("opt-enable-dex").checked;
    const enableManifest = $("opt-enable-manifest").checked;
    const enableArsc = $("opt-enable-arsc").checked;
    const arscFull = $("opt-arsc-full").checked;
    const arscNames = arscFull || $("opt-arsc-names").checked;
    const arscStrings = arscFull || $("opt-arsc-strings").checked;
    const arscMetadata = arscFull || $("opt-arsc-metadata").checked;
    const apkSigning = $("opt-signing").checked;
    const signingMode = $("mode-custom").checked ? "custom_keystore" : "test_keystore";
    const ackWarning = $("opt-ack-signing").checked;

    if (enableArsc && !(arscNames || arscStrings || arscMetadata)) {
      showError("process-error", "Select at least one RESOURCES.ARSC protection mode.");
      return;
    }

    if (apkSigning && !ackWarning) {
      showError(
        "process-error",
        "Please acknowledge the APK signing identity warning before building."
      );
      return;
    }

    const settings = {
      enable_dex_protection: enableDex,
      enable_manifest_protection: enableManifest,
      enable_arsc_protection: enableArsc,
      arsc_name_obfuscation: arscNames,
      arsc_string_obfuscation: arscStrings,
      arsc_metadata_obfuscation: arscMetadata,
      arsc_full_safe: arscFull,
      enable_assets_protection: $("opt-enable-assets").checked,
      assets_unreadable_dirs: $("opt-assets-dirs").checked,
      assets_randomize_names: $("opt-assets-names").checked,
      assets_encrypt_contents: $("opt-assets-encrypt").checked,
      assets_runtime_decryption: $("opt-assets-runtime").checked,
      assets_secure_temp_cache: $("opt-assets-cache").checked,
      assets_verify_integrity: $("opt-assets-verify").checked,
      assets_unicode_dirs: $("opt-assets-unicode").checked,
      assets_ascii_compat_mode: $("opt-assets-ascii").checked,
      assets_algorithm: $("opt-assets-algo").value || "aes-256-gcm-chunked-v1",
      algorithm: "xor-repeating-v1",
      key_length: parseInt($("opt-key-length").value, 10) || 32,
      unique_key_per_build: $("opt-unique-key").checked,
      runtime_integrity_verification: $("opt-integrity").checked,
      apk_signing: apkSigning,
      signing_mode: signingMode,
      debug_logging: $("opt-debug-logs").checked,
      output_verification: $("opt-verify-output").checked,
      acknowledge_signing_warning: ackWarning,
      keystore_alias: $("ks-alias").value.trim() || null,
      keystore_password: $("ks-store-pass").value || null,
      key_password: $("ks-key-pass").value || null,
    };

    const form = new FormData();
    form.append("settings_json", JSON.stringify(settings));

    if (apkSigning && signingMode === "custom_keystore") {
      const ksInput = $("ks-file");
      if (!ksInput.files || ksInput.files.length === 0) {
        showError("process-error", "Please select a keystore file for custom keystore signing.");
        return;
      }
      if (!settings.keystore_alias || !settings.keystore_password) {
        showError("process-error", "Keystore alias and store password are required.");
        return;
      }
      form.append("keystore_file", ksInput.files[0]);
    }

    try {
      state.logs = [];
      renderLogs();
      $("btn-start-process").disabled = true;
      const job = await apiJson(`/api/jobs/${state.currentJob.job_id}/process`, {
        method: "POST",
        body: form,
      });
      // Wipe password inputs immediately after submission.
      $("ks-store-pass").value = "";
      $("ks-key-pass").value = "";
      applyJob(job);
      subscribeJobEvents(job.job_id);
      loadJobsList();
    } catch (err) {
      $("btn-start-process").disabled = false;
      showError("process-error", err.message);
    }
  }

  async function handleRestoreManifest() {
    if (!state.currentJob) return;
    showError("restore-error", "");
    const btn = $("btn-restore-manifest");
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Restoring…";
    try {
      const report = await apiJson(`/api/jobs/${state.currentJob.job_id}/restore-manifest`, {
        method: "POST",
      });
      const updated = await apiJson(`/api/jobs/${state.currentJob.job_id}`);
      const logResp = await apiJson(`/api/jobs/${state.currentJob.job_id}/logs?offset=${state.logs.length}`);
      if (logResp.logs?.length) {
        state.logs.push(...logResp.logs);
        renderLogs();
      }
      updated.manifest_restoration = report;
      applyJob(updated);
    } catch (err) {
      showError("restore-error", err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  }

  function wireUi() {
    const dropzone = $("dropzone");
    const fileInput = $("apk-file-input");

    $("btn-upload-trigger").addEventListener("click", (e) => {
      e.stopPropagation();
      fileInput.click();
    });
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) {
        handleApkUpload(fileInput.files[0]);
        fileInput.value = "";
      }
    });

    ["dragenter", "dragover"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.add("dragover");
      });
    });
    ["dragleave", "drop"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove("dragover");
      });
    });
    dropzone.addEventListener("drop", (e) => {
      const f = e.dataTransfer?.files?.[0];
      if (f) handleApkUpload(f);
    });

    document.querySelectorAll("#sample-buttons button[data-sample]").forEach((btn) => {
      btn.addEventListener("click", () => handleSample(btn.dataset.sample, btn));
    });

    $("btn-toggle-dex").addEventListener("click", () => {
      const wrap = $("dex-table-wrap");
      const hidden = wrap.classList.toggle("hidden");
      $("btn-toggle-dex").textContent = hidden ? "Expand" : "Collapse";
    });

    $("btn-clear-job").addEventListener("click", () => {
      stopLiveStream();
      state.currentJob = null;
      state.logs = [];
      $("inspection-panel").classList.add("hidden");
      $("output-panel").classList.add("hidden");
      showError("upload-error", "");
      showError("process-error", "");
      renderProgress(null);
      renderLogs();
      loadJobsList();
    });

    const syncSettingsVisibility = () => {
      const dexOn = $("opt-enable-dex").checked;
      const manifestOn = $("opt-enable-manifest").checked;
      const arscOn = $("opt-enable-arsc").checked;
      const arscFull = $("opt-arsc-full").checked;

      $("arsc-modes-box").classList.toggle("hidden", !arscOn);
      if (arscFull) {
        $("opt-arsc-names").checked = true;
        $("opt-arsc-strings").checked = true;
        $("opt-arsc-metadata").checked = true;
      }
      const arscBadge = $("arsc-protection-badge");
      if (!arscOn) {
        arscBadge.textContent = "Disabled";
        arscBadge.className = "pill pill-not_performed";
      } else if (arscFull || ($("opt-arsc-names").checked && $("opt-arsc-strings").checked && $("opt-arsc-metadata").checked)) {
        arscBadge.textContent = "Full Safe (A+B+C)";
        arscBadge.className = "pill pill-pass";
      } else {
        const active = [];
        if ($("opt-arsc-names").checked) active.push("A");
        if ($("opt-arsc-strings").checked) active.push("B");
        if ($("opt-arsc-metadata").checked) active.push("C");
        arscBadge.textContent = active.length ? `Mode ${active.join("+")}` : "Select mode";
        arscBadge.className = active.length ? "pill pill-info" : "pill pill-warn";
      }

      const assetsOn = $("opt-enable-assets").checked;
      $("assets-modes-box").classList.toggle("hidden", !assetsOn);
      const assetsBadge = $("assets-protection-badge");
      if (!assetsOn) {
        assetsBadge.textContent = "Disabled";
        assetsBadge.className = "pill pill-not_performed";
      } else {
        const algoLabel = $("opt-assets-algo").value === "xor-repeating-v1" ? "XOR" : "AES-GCM";
        const dirLabel = $("opt-assets-unicode").checked && !$("opt-assets-ascii").checked ? "Unicode" : "ASCII";
        assetsBadge.textContent = $("opt-assets-encrypt").checked ? `${algoLabel} • ${dirLabel}` : `Hide • ${dirLabel}`;
        assetsBadge.className = "pill pill-pass";
      }

      const anyXor = dexOn || manifestOn || (arscOn && $("opt-arsc-strings").checked);
      $("key-length-row").classList.toggle("hidden", !anyXor);
      $("xor-manifest-compat-note").classList.toggle("hidden", !manifestOn);

      const badge = $("xor-protection-badge");
      let statusText = "Unprotected (Normal APK)";
      let restoreText = "None";
      let badgeCls = "pill pill-not_performed";

      if (dexOn && manifestOn) {
        statusText = "DEX + Manifest XOR";
        restoreText = "Runtime ClassLoader + Pre-install rebuild";
        badgeCls = "pill pill-pass";
      } else if (dexOn) {
        statusText = "DEX XOR Only";
        restoreText = "Runtime ClassLoader";
        badgeCls = "pill pill-pass";
      } else if (manifestOn) {
        statusText = "Manifest XOR Only";
        restoreText = "Pre-install rebuild";
        badgeCls = "pill pill-info";
      }

      badge.textContent = statusText;
      badge.className = badgeCls;
      $("xor-stat-status").textContent = statusText;
      $("xor-stat-restore").textContent = restoreText;
      $("xor-stat-keymode").textContent = $("opt-unique-key").checked ? "Unique per build" : "Static";
      $("xor-stat-integrity").textContent = $("opt-integrity").checked ? "Enabled" : "Disabled";

      const signOn = $("opt-signing").checked;
      $("signing-box").classList.toggle("hidden", !signOn);
      $("custom-ks-fields").classList.toggle("hidden", !$("mode-custom").checked);
    };
    [
      "opt-enable-dex",
      "opt-enable-manifest",
      "opt-enable-arsc",
      "opt-arsc-names",
      "opt-arsc-strings",
      "opt-arsc-metadata",
      "opt-arsc-full",
      "opt-enable-assets",
      "opt-assets-algo",
      "opt-assets-dirs",
      "opt-assets-names",
      "opt-assets-encrypt",
      "opt-assets-runtime",
      "opt-assets-cache",
      "opt-assets-verify",
      "opt-assets-unicode",
      "opt-assets-ascii",
      "opt-unique-key",
      "opt-integrity",
      "opt-signing",
      "mode-test",
      "mode-custom",
    ].forEach((id) => {
      $(id).addEventListener("change", (ev) => {
        const tid = ev.target && ev.target.id;
        if (["opt-arsc-names", "opt-arsc-strings", "opt-arsc-metadata"].includes(tid) && !ev.target.checked) {
          $("opt-arsc-full").checked = false;
        }
        // Keep Unicode and ASCII modes mutually exclusive so users never get ambiguous output.
        if (tid === "opt-assets-unicode" && ev.target.checked) {
          $("opt-assets-ascii").checked = false;
        } else if (tid === "opt-assets-ascii" && ev.target.checked) {
          $("opt-assets-unicode").checked = false;
        }
        syncSettingsVisibility();
      });
    });
    syncSettingsVisibility();

    $("btn-start-process").addEventListener("click", handleStartProcess);
    $("btn-restore-manifest").addEventListener("click", handleRestoreManifest);

    $("btn-download").addEventListener("click", () => {
      const url = $("btn-download").dataset.url;
      if (!url) return;
      window.location.href = url;
    });

    $("btn-download-restored").addEventListener("click", () => {
      const url = $("btn-download-restored").dataset.url;
      if (!url) return;
      window.location.href = url;
    });

    $("log-filter").addEventListener("change", renderLogs);
    $("btn-copy-logs").addEventListener("click", async () => {
      const text = state.logs
        .map((l) => `${l.timestamp} [${l.level}] [${l.stage}] ${l.message}`)
        .join("\n");
      try {
        await navigator.clipboard.writeText(text);
        const btn = $("btn-copy-logs");
        btn.textContent = "Copied";
        setTimeout(() => (btn.textContent = "Copy"), 1500);
      } catch {
        // Clipboard permission unavailable.
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    wireUi();
    loadHealth();
    loadJobsList();
  });
})();
