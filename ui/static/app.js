(() => {
  const UI_HEADERS = { "Content-Type": "application/json", "X-NeuroPwn-UI": "1" };

  const TAB_META = {
    launch: ["Launch & Live Console", "Run authorized multi-agent scans locally with human-in-the-loop approvals."],
    tools: ["Quick Scan (Direct MCP Tools)", "Execute a single sandboxed Docker tool directly through the MCP pipeline."],
    approvals: ["Out-of-Band Human Approvals", "Approve or deny paused LOUD scans and write HTTP requests."],
    findings: ["Findings, Leads & Executions", "Read-only view of persisted engagement state from data/findings.db."],
    reports: ["Engagement Reports", "Safely inspect and download generated Markdown executive reports and archives."],
    scope: ["Scope & System Settings", "Monitor Docker/Ollama status and edit the validated scope.json."],
  };

  let eventCursor = 0;
  let pollTimer = null;
  let toolsCatalog = [];
  let providersMeta = {};
  let ollamaModels = [];
  let initializedProvider = false;
  let currentReportRaw = "";
  let showRawReport = false;
  let activeReportPath = null;

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      ...opts,
      headers: opts.body ? { ...UI_HEADERS, ...(opts.headers || {}) } : { "X-NeuroPwn-UI": "1", ...(opts.headers || {}) },
    });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const j = await res.json();
        detail = j.detail || JSON.stringify(j);
      } catch {}
      throw new Error(detail);
    }
    const ct = res.headers.get("content-type") || "";
    return ct.includes("application/json") ? res.json() : res.text();
  }

  function setMsg(el, text, isErr = false) {
    el.textContent = text || "";
    el.className = "form-msg " + (text ? (isErr ? "err" : "ok") : "");
  }

  function switchTab(tab) {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
    const meta = TAB_META[tab] || ["NeuroPwn", ""];
    $("page-title").textContent = meta[0];
    $("page-subtitle").textContent = meta[1];
    if (tab === "approvals") loadApprovals();
    if (tab === "findings") loadFindings();
    if (tab === "reports") loadReports();
    if (tab === "scope") { loadStatus(); loadScope(); }
    if (tab === "tools" && !toolsCatalog.length) loadTools();
  }

  function showLanding() {
    $("landing-view").classList.remove("hidden");
    $("console-shell").classList.add("hidden");
    window.history.replaceState(null, "", "#home");
  }

  function enterConsole(tab = "launch") {
    $("landing-view").classList.add("hidden");
    $("console-shell").classList.remove("hidden");
    switchTab(tab);
    window.history.replaceState(null, "", `#${tab}`);
  }

  $("land-start-scan").addEventListener("click", () => enterConsole("launch"));
  $("land-nav-launch").addEventListener("click", () => enterConsole("launch"));
  $("land-quick-tools").addEventListener("click", () => enterConsole("tools"));
  $("land-reports-btn").addEventListener("click", () => enterConsole("reports"));
  $("brand-home-btn").addEventListener("click", showLanding);

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.dataset.tab);
      window.history.replaceState(null, "", `#${btn.dataset.tab}`);
    });
  });
  $("banner-open-approvals").addEventListener("click", () => switchTab("approvals"));
  $("refresh-all-btn").addEventListener("click", () => {
    loadStatus(); loadApprovals(); loadFindings(); loadReports(); loadHistory();
  });

  // Status
  async function loadStatus() {
    try {
      const s = await api("/api/status");
      providersMeta = s.providers || {};

      const dOk = s.docker && s.docker.running;
      $("mini-docker").textContent = dOk ? s.docker.version : "down";
      $("mini-docker").className = "pill " + (dOk ? "ok" : "red");

      const oOk = s.ollama && s.ollama.running;
      const oModels = (s.ollama && s.ollama.models) || [];
      ollamaModels = oModels;
      $("mini-ollama").textContent = oOk ? `${oModels.length} model(s)` : "off";
      $("mini-ollama").className = "pill " + (oOk ? "ok" : "warn");
      if (!initializedProvider) {
        initializedProvider = true;
        const defMode = (s.default_llm_mode || "").toLowerCase();
        if (defMode && providersMeta[defMode] && (s.configured_api_providers || []).includes(defMode)) {
          $("run-llm-mode").value = defMode;
          $("run-llm-url").value = providersMeta[defMode].base_url;
          $("run-llm-model").value = providersMeta[defMode].default_model;
        }
        const defRag = (s.default_rag_mode || "").toLowerCase();
        if (defRag && $("run-rag-mode").querySelector(`option[value="${defRag}"]`)) {
          $("run-rag-mode").value = defRag;
        }
      }
      const modeVal = $("run-llm-mode").value;
      if ((modeVal === "local" || modeVal === "ollama") && oModels.length) {
        if (!$("run-llm-model").value.trim()) {
          $("run-llm-model").value = oModels[0];
        }
        if (!$("run-llm-url").value.trim()) {
          $("run-llm-url").value = "http://localhost:11434/v1";
        }
      }

      // Mirror runtime status on the landing page
      if ($("land-docker-val")) {
        $("land-docker-val").textContent = dOk ? "Online" : "Offline";
      }
      if ($("land-live-dot") && $("land-status-text")) {
        $("land-live-dot").className = "live-dot " + (dOk ? "ok" : "warn");
        $("land-status-text").textContent = dOk
          ? `Docker ${s.docker.version} • ${oOk ? oModels[0] || "Ollama ready" : "LLM standby"}`
          : "Docker offline (mock mode ready)";
      }

      $("mini-rag").textContent = $("run-rag-mode").value || s.default_rag_mode || "disabled";
      $("mini-run").textContent = s.run_status || "idle";
      $("mini-run").className = "pill " + (s.run_status === "running" ? "red" : (s.run_status === "complete" ? "ok" : ""));

      const sc = s.scope || {};
      $("top-scope-chip").textContent = sc.valid
        ? `scope: ${sc.engagement} (${(sc.in_scope || []).slice(0, 3).join(", ")})`
        : "scope: invalid";

      const pend = s.pending_approvals || 0;
      const badge = $("nav-approval-count");
      badge.textContent = String(pend);
      badge.classList.toggle("hidden", pend === 0);
      $("approval-banner").classList.toggle("hidden", pend === 0);
      if (pend > 0) {
        $("banner-approval-text").textContent = `${pend} tool execution(s) awaiting your explicit approval.`;
      }

      if (!$("run-target").value && sc.in_scope && sc.in_scope.length) {
        $("run-target").placeholder = `http://${sc.in_scope[0]}:3000`;
      }

      const rows = [
        ["Docker Engine", dOk ? `Running (${s.docker.version})` : `Unavailable (${s.docker.error || "stopped"})`],
        ["Ollama Local LLM", oOk ? `Online — ${oModels.join(", ") || "no models pulled"}` : "Offline (start `ollama serve`)"],
        ["Configured Env API Keys", (s.configured_api_providers || []).join(", ") || "None (using local/in-memory key)"],
        ["Active Scope File", sc.path || "—"],
        ["Allowed Targets", (sc.in_scope || []).join(", ") || "—"],
        ["Excluded Targets", (sc.out_of_scope || []).join(", ") || "—"],
        ["Allow Private IPs", String(Boolean(sc.allow_private_ips))],
        ["Max Rate (RPS)", String(sc.max_rate_rps ?? "—")],
        ["Enabled MCP Tools", String((sc.allowed_tools || []).length)],
        ["Default RAG Mode", s.default_rag_mode || "disabled"],
      ];
      $("system-details").innerHTML = rows.map(
        ([k, v]) => `<div class="kv-row"><span class="kv-key">${esc(k)}</span><span class="kv-val">${esc(v)}</span></div>`
      ).join("");
    } catch (err) {
      $("system-details").textContent = `Failed to load status: ${err.message}`;
    }
  }

  // Provider defaults helper
  $("run-llm-mode").addEventListener("change", () => {
    const mode = $("run-llm-mode").value;
    if (mode === "local" || mode === "ollama") {
      $("run-llm-url").value = "http://localhost:11434/v1";
      $("run-llm-model").value = ollamaModels[0] || "qwen2.5:7b";
    } else if (mode === "lmstudio") {
      $("run-llm-url").value = "http://localhost:1234/v1";
      $("run-llm-model").value = "";
    } else if (mode === "vllm") {
      $("run-llm-url").value = "http://localhost:8000/v1";
      $("run-llm-model").value = "";
    } else if (providersMeta[mode]) {
      $("run-llm-url").value = providersMeta[mode].base_url;
      $("run-llm-model").value = providersMeta[mode].default_model;
    } else {
      $("run-llm-url").value = "";
      $("run-llm-model").value = "";
    }
  });
  $("run-rag-mode").addEventListener("change", () => {
    $("mini-rag").textContent = $("run-rag-mode").value;
  });

  // Launch run
  $("launch-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    setMsg($("launch-msg"), "");
    const body = {
      target: $("run-target").value.trim(),
      run_name: $("run-name").value.trim() || null,
      task: $("run-task").value.trim() || null,
      llm_mode: $("run-llm-mode").value,
      llm_model: $("run-llm-model").value.trim() || null,
      llm_base_url: $("run-llm-url").value.trim() || null,
      llm_api_key: $("run-llm-key").value.trim() || null,
      rag_mode: $("run-rag-mode").value,
      max_cycles: Number($("run-max-cycles").value || 6),
      mock_mcp: $("run-mock-mcp").checked,
    };
    try {
      const res = await api("/api/runs/start", { method: "POST", body: JSON.stringify(body) });
      eventCursor = 0;
      $("live-terminal").innerHTML = "";
      appendLine("cycle", `Started engagement ${res.run_id} -> ${res.target} (llm=${res.llm_mode}/${res.llm_model}, rag=${res.rag_mode})`);
      setMsg($("launch-msg"), `Started ${res.run_id}.`);
      $("start-run-btn").disabled = true;
      $("stop-run-btn").disabled = false;
      startPolling();
    } catch (err) {
      setMsg($("launch-msg"), err.message, true);
    }
  });

  $("stop-run-btn").addEventListener("click", async () => {
    try {
      await api("/api/runs/stop", { method: "POST", body: JSON.stringify({}) });
      setMsg($("launch-msg"), "Cancellation requested.");
    } catch (err) {
      setMsg($("launch-msg"), err.message, true);
    }
  });

  $("clear-console-btn").addEventListener("click", () => {
    $("live-terminal").innerHTML = '<div class="term-line dim">Console cleared.</div>';
  });

  function appendLine(cls, text, ts = "") {
    const el = document.createElement("div");
    el.className = `term-line ${cls}`;
    if (ts) {
      const tspan = document.createElement("span");
      tspan.className = "ts";
      tspan.textContent = ts.slice(11, 19);
      el.appendChild(tspan);
    }
    el.appendChild(document.createTextNode(text));
    const term = $("live-terminal");
    term.appendChild(el);
    term.scrollTop = term.scrollHeight;
  }

  async function pollCurrent() {
    try {
      const snap = await api(`/api/runs/current?since=${eventCursor}`);
      eventCursor = snap.next_index || eventCursor;
      $("live-status").textContent = snap.status || "idle";
      $("live-status").className = "pill " + (snap.status === "running" ? "red" : (snap.status === "complete" ? "ok" : (snap.status === "error" || snap.status === "blocked" ? "warn" : "")));
      $("live-phase").textContent = `phase: ${snap.phase || "—"}`;
      $("live-cycle").textContent = `cycle: ${snap.cycle || 0}/${snap.max_cycles || 0}`;
      $("live-target-label").textContent = snap.target ? `Target: ${snap.target} | Reports: ${snap.report_output_dir || "—"}` : "No active target";

      const running = snap.status === "running";
      $("start-run-btn").disabled = running;
      $("stop-run-btn").disabled = !running;
      $("mini-run").textContent = snap.status || "idle";
      $("mini-run").className = "pill " + (running ? "red" : (snap.status === "complete" ? "ok" : ""));

      (snap.events || []).forEach((ev) => {
        const t = ev.type;
        if (t === "cycle_start") appendLine("cycle", `=== Cycle ${ev.cycle}/${ev.max_cycles} (phase=${ev.phase}) ===`, ev.ts);
        else if (t === "agent_start") appendLine("dim", `[${ev.agent}] start: ${ev.task}`, ev.ts);
        else if (t === "tool_call") appendLine("call", `[${ev.agent}] -> ${ev.tool} ${JSON.stringify(ev.arguments || {})}`, ev.ts);
        else if (t === "tool_result") {
          const c = ev.status === "success" || ev.status === "deduplicated" ? "ok" : (ev.status === "approval_required" ? "warn" : "err");
          appendLine(c, `[${ev.agent}] <- ${ev.tool} status=${ev.status}${ev.approval_id ? " id=" + ev.approval_id : ""}${ev.evidence_file ? " ev=" + ev.evidence_file : ""}`, ev.ts);
        } else if (t === "approval_required") {
          appendLine("warn", `!! HUMAN APPROVAL REQUIRED: ${ev.approval_id} (${ev.tool}) — open Approvals tab`, ev.ts);
          loadStatus();
        } else if (t === "approval_wait") {
          appendLine("warn", `[approval] ${ev.message}`, ev.ts);
          loadStatus();
        } else if (t === "approval_resolved") {
          const c = ev.state === "approved" ? "ok" : "warn";
          appendLine(c, `[approval] ${ev.message}`, ev.ts);
          loadStatus();
        } else if (t === "agent_done") appendLine(ev.status === "success" ? "ok" : "warn", `[${ev.agent}] done (${ev.status}): ${ev.summary}`, ev.ts);
        else if (t === "run_complete") {
          appendLine("cycle", `=== Run finished: status=${ev.status}, phase=${ev.phase}, cycles=${ev.cycles} ===`, ev.ts);
          const finalSummary = snap.result && snap.result.operator_final && snap.result.operator_final.summary;
          if (ev.status !== "complete" && (finalSummary || snap.error)) {
            appendLine("err", `Reason: ${finalSummary || snap.error}`, ev.ts);
          }
          loadHistory(); loadReports(); loadFindings(); loadStatus();
        } else if (t === "error") appendLine("err", `ERROR: ${ev.message}`, ev.ts);
        else if (ev.message && !ev.message.startsWith("[")) appendLine("dim", ev.message, ev.ts);
      });
    } catch {}
  }

  function startPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollCurrent();
    pollTimer = setInterval(pollCurrent, 1500);
  }

  async function loadHistory() {
    try {
      const data = await api("/api/runs/history");
      const runs = data.runs || [];
      if (!runs.length) {
        $("runs-history").innerHTML = '<div class="empty-state">No runs recorded in this UI session yet.</div>';
        return;
      }
      $("runs-history").innerHTML = `<table><thead><tr><th>Run ID</th><th>Target</th><th>LLM</th><th>RAG</th><th>Status</th><th>Phase</th><th>Reports</th></tr></thead><tbody>${
        runs.map((r) => `<tr><td><code>${esc(r.run_id)}</code></td><td>${esc(r.target)}</td><td>${esc(r.llm_mode)}/${esc(r.llm_model)}</td><td>${esc(r.rag_mode)}</td><td><span class="pill ${r.status === "complete" ? "ok" : (r.status === "error" ? "red" : "warn")}">${esc(r.status)}</span></td><td>${esc(r.phase)}</td><td><code>${esc(r.report_output_dir)}</code></td></tr>`).join("")
      }</tbody></table>`;
    } catch {}
  }

  // Quick scan tools
  async function loadTools() {
    try {
      const data = await api("/api/tools");
      toolsCatalog = data.tools || [];
      const sel = $("tool-select");
      sel.innerHTML = toolsCatalog.map(
        (t) => `<option value="${esc(t.name)}">${esc(t.name)} [${esc(t.opsec)}]</option>`
      ).join("");
      renderToolFields();
    } catch (err) {
      $("tool-desc").textContent = `Failed to load tools: ${err.message}`;
    }
  }

  function renderToolFields() {
    const t = toolsCatalog.find((x) => x.name === $("tool-select").value);
    if (!t) return;
    $("tool-desc").textContent = `${t.description} (OPSEC: ${t.opsec}${t.approval === "required" || t.opsec === "LOUD" ? " — requires human approval" : ""})`;
    const parts = [];
    if (t.profiles && t.profiles.length) {
      const alias = t.profile_alias || "profile";
      parts.push(`<label>${esc(alias)}<select data-arg="${esc(alias)}">${t.profiles.map((p) => `<option value="${esc(p)}"${p === t.default_profile ? " selected" : ""}>${esc(p)}</option>`).join("")}</select></label>`);
    }
    (t.inputs || []).forEach((inp) => {
      const req = inp.required ? " *" : "";
      const def = inp.default !== null && inp.default !== undefined ? (Array.isArray(inp.default) ? inp.default.join(",") : String(inp.default)) : "";
      if (inp.type === "enum" && inp.values) {
        parts.push(`<label>${esc(inp.name)}${req}<select data-arg="${esc(inp.name)}" data-type="enum">${inp.values.map((v) => `<option value="${esc(v)}"${v === inp.default ? " selected" : ""}>${esc(v)}</option>`).join("")}</select></label>`);
      } else if (inp.type === "bool") {
        parts.push(`<label class="checkbox-row"><input type="checkbox" data-arg="${esc(inp.name)}" data-type="bool"${inp.default ? " checked" : ""}>${esc(inp.name)} — ${esc(inp.description)}</label>`);
      } else if (inp.type === "enum_list") {
        parts.push(`<label>${esc(inp.name)}${req} (comma-separated: ${esc((inp.values || []).join(", "))})<input type="text" data-arg="${esc(inp.name)}" data-type="enum_list" value="${esc(def)}" placeholder="${esc(inp.description)}"></label>`);
      } else if (inp.type === "headers") {
        parts.push(`<label>${esc(inp.name)} (JSON object)<textarea rows="2" data-arg="${esc(inp.name)}" data-type="json" placeholder='{"Accept":"application/json"}'></textarea></label>`);
      } else {
        parts.push(`<label>${esc(inp.name)}${req}<input type="text" data-arg="${esc(inp.name)}" data-type="${esc(inp.type)}" value="${esc(def)}" placeholder="${esc(inp.description)}"></label>`);
      }
    });
    $("tool-dynamic-fields").innerHTML = parts.join("");
  }
  $("tool-select").addEventListener("change", renderToolFields);

  $("tool-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    setMsg($("tool-msg"), "Executing via MCP server...");
    $("tool-run-btn").disabled = true;
    const t = toolsCatalog.find((x) => x.name === $("tool-select").value);
    const args = {};
    try {
      document.querySelectorAll("#tool-dynamic-fields [data-arg]").forEach((el) => {
        const name = el.dataset.arg;
        const dtype = el.dataset.type || "text";
        if (dtype === "bool") { args[name] = el.checked; return; }
        const val = el.value.trim();
        if (!val) return;
        if (dtype === "int") args[name] = Number(val);
        else if (dtype === "enum_list") {
          const inpDef = (t.inputs || []).find((i) => i.name === name);
          const isNum = inpDef && inpDef.values && typeof inpDef.values[0] === "number";
          args[name] = val.split(",").map((s) => s.trim()).filter(Boolean).map((s) => (isNum ? Number(s) : s));
        } else if (dtype === "json") args[name] = JSON.parse(val);
        else args[name] = val;
      });
      const res = await api("/api/tools/run", {
        method: "POST",
        body: JSON.stringify({ tool: t.name, arguments: args, mock: $("tool-mock").checked }),
      });
      $("tool-result-status").textContent = res.status || "—";
      $("tool-result-status").className = "pill " + (res.status === "success" || res.status === "deduplicated" ? "ok" : (res.status === "approval_required" ? "warn" : "red"));
      $("tool-result-view").textContent = JSON.stringify(res, null, 2);
      setMsg($("tool-msg"), res.status === "approval_required" ? `Approval required: ${res.approval?.approval_id || "see Approvals tab"}` : `Done (${res.status}).`, res.status === "denied" || res.status === "error");
      loadStatus();
    } catch (err) {
      setMsg($("tool-msg"), err.message, true);
    } finally {
      $("tool-run-btn").disabled = false;
    }
  });

  // Approvals
  async function loadApprovals() {
    try {
      const showAll = $("show-all-approvals").checked;
      const data = await api(`/api/approvals?all=${showAll ? "true" : "false"}`);
      const items = data.approvals || [];
      if (!items.length) {
        $("approvals-list").innerHTML = '<div class="empty-state">No matching approval requests.</div>';
        return;
      }
      $("approvals-list").innerHTML = items.map((row) => {
        const pending = row.state === "pending";
        const pillCls = row.state === "approved" ? "ok" : (row.state === "denied" ? "red" : "warn");
        return `<div class="appr-item">
          <div class="appr-top">
            <div><code>${esc(row.approval_id)}</code> &nbsp;<strong>${esc(row.tool)}</strong> &nbsp;<span class="pill ${pillCls}">${esc(row.state)}</span></div>
            ${pending ? `<div class="btn-row compact">
              <button class="btn primary small" data-appr-action="approve" data-id="${esc(row.approval_id)}">Approve</button>
              <button class="btn ghost small" data-appr-action="deny" data-id="${esc(row.approval_id)}">Deny</button>
            </div>` : `<span class="muted">by ${esc(row.decided_by || "—")}</span>`}
          </div>
          <div class="appr-meta">engagement=${esc(row.engagement_id)} &nbsp;|&nbsp; expires=${esc(row.expires_at)}${row.consumed_at ? " | consumed=" + esc(row.consumed_at) : ""}</div>
          <div class="appr-inputs">${esc(row.inputs_json)}</div>
        </div>`;
      }).join("");
      document.querySelectorAll("[data-appr-action]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const action = btn.dataset.apprAction;
          const id = btn.dataset.id;
          try {
            await api(`/api/approvals/${encodeURIComponent(id)}/${action}`, {
              method: "POST",
              body: JSON.stringify({ decided_by: "ui-operator" }),
            });
            loadApprovals();
            loadStatus();
          } catch (err) {
            alert(`Failed to ${action}: ${err.message}`);
          }
        });
      });
    } catch (err) {
      $("approvals-list").textContent = `Error: ${err.message}`;
    }
  }
  $("show-all-approvals").addEventListener("change", loadApprovals);
  $("refresh-approvals-btn").addEventListener("click", loadApprovals);

  // Findings
  async function loadFindings() {
    try {
      const data = await api("/api/findings");
      const execs = data.executions || [];
      const finds = data.findings || [];
      const leads = data.leads || [];
      $("stat-exec").textContent = String(execs.length);
      $("stat-findings").textContent = String(finds.length);
      $("stat-proven").textContent = String(finds.filter((f) => f.verdict === "PROVEN").length);
      $("stat-leads").textContent = String(leads.filter((l) => l.status === "open" || l.status === "investigating").length);

      $("findings-table").innerHTML = finds.length
        ? `<table><thead><tr><th>ID</th><th>Verdict</th><th>Target</th><th>Tool</th><th>Summary</th><th>PoC</th></tr></thead><tbody>${
            finds.map((f) => `<tr><td><code>${esc(f.finding_id)}</code></td><td><span class="pill ${f.verdict === "PROVEN" ? "red" : "subtle"}">${esc(f.verdict || "CANDIDATE")}</span></td><td>${esc(f.target)}</td><td><code>${esc(f.tool_name)}</code></td><td>${esc(f.result_summary)}</td><td><code>${esc(f.poc_bundle_path || "—")}</code></td></tr>`).join("")
          }</tbody></table>`
        : "No findings persisted in <code>data/findings.db</code> yet.";

      $("leads-table").innerHTML = leads.length
        ? `<table><thead><tr><th>Lead</th><th>Status</th><th>Priority</th><th>Target</th><th>Summary</th><th>Agent</th></tr></thead><tbody>${
            leads.map((l) => `<tr><td><code>${esc(l.lead_id)}</code></td><td><span class="pill">${esc(l.status)}</span></td><td>${esc(l.priority)}</td><td>${esc(l.target)}</td><td>${esc(l.summary)}</td><td>${esc(l.suggested_agent || l.source_agent)}</td></tr>`).join("")
          }</tbody></table>`
        : "No leads recorded yet.";

      $("executions-table").innerHTML = execs.length
        ? `<table><thead><tr><th>Time</th><th>Agent</th><th>Tool</th><th>Status</th><th>Target</th><th>Summary</th></tr></thead><tbody>${
            execs.map((x) => `<tr><td>${esc(String(x.executed_at || "").replace("T", " ").slice(0, 19))}</td><td>${esc(x.source_agent)}</td><td><code>${esc(x.tool_name)}</code></td><td><span class="pill ${x.tool_status === "success" || x.tool_status === "deduplicated" ? "ok" : "warn"}">${esc(x.tool_status)}</span></td><td>${esc(x.target)}</td><td>${esc(x.result_summary)}</td></tr>`).join("")
          }</tbody></table>`
        : "No executions recorded yet.";
    } catch {}
  }

  // Safe minimal Markdown renderer (strictly escapes HTML before formatting)
  function renderMarkdownSafe(md) {
    const lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
    const out = [];
    let inCode = false;
    let codeBuf = [];
    let inTable = false;
    let tableRows = [];

    const inlineFmt = (s) => esc(s)
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");

    const flushTable = () => {
      if (!inTable) return;
      if (tableRows.length) {
        const hdr = tableRows[0];
        const body = tableRows.slice(1).filter((r) => !r.every((c) => /^[-: ]+$/.test(c)));
        out.push(`<table><thead><tr>${hdr.map((c) => `<th>${inlineFmt(c)}</th>`).join("")}</tr></thead><tbody>${
          body.map((r) => `<tr>${r.map((c) => `<td>${inlineFmt(c)}</td>`).join("")}</tr>`).join("")
        }</tbody></table>`);
      }
      inTable = false;
      tableRows = [];
    };

    for (const line of lines) {
      if (line.trim().startsWith("```")) {
        flushTable();
        if (!inCode) { inCode = true; codeBuf = []; }
        else { inCode = false; out.push(`<pre>${esc(codeBuf.join("\n"))}</pre>`); }
        continue;
      }
      if (inCode) { codeBuf.push(line); continue; }
      if (line.trim().startsWith("|") && line.trim().endsWith("|")) {
        inTable = true;
        tableRows.push(line.trim().slice(1, -1).split("|").map((c) => c.trim()));
        continue;
      }
      flushTable();
      if (line.startsWith("### ")) out.push(`<h3>${inlineFmt(line.slice(4))}</h3>`);
      else if (line.startsWith("## ")) out.push(`<h2>${inlineFmt(line.slice(3))}</h2>`);
      else if (line.startsWith("# ")) out.push(`<h1>${inlineFmt(line.slice(2))}</h1>`);
      else if (/^[-*] /.test(line)) out.push(`<div>&bull; ${inlineFmt(line.slice(2))}</div>`);
      else if (/^\d+\. /.test(line)) out.push(`<div>${inlineFmt(line)}</div>`);
      else if (line.trim() === "") out.push('<div style="height:8px"></div>');
      else out.push(`<p>${inlineFmt(line)}</p>`);
    }
    flushTable();
    if (inCode) out.push(`<pre>${esc(codeBuf.join("\n"))}</pre>`);
    return out.join("");
  }

  async function loadReports() {
    try {
      const data = await api("/api/reports");
      const items = data.reports || [];
      if ($("land-reports-val")) $("land-reports-val").textContent = String(items.length);
      if (!items.length) {
        $("reports-list").innerHTML = '<div class="empty-state">No Markdown reports found yet.</div>';
        return;
      }
      $("reports-list").innerHTML = items.map((r) => `
        <button class="report-item${r.path === activeReportPath ? " active" : ""}" data-path="${esc(r.path)}">
          <span class="r-name">${esc(r.name)}</span>
          <span class="r-meta">${esc(r.group)} &bull; ${Math.round(r.bytes / 1024 * 10) / 10} KB</span>
        </button>`).join("");
      document.querySelectorAll(".report-item").forEach((btn) => {
        btn.addEventListener("click", () => openReport(btn.dataset.path));
      });
    } catch {}
  }

  async function openReport(path) {
    try {
      const text = await api(`/api/reports/file?path=${encodeURIComponent(path)}`);
      activeReportPath = path;
      currentReportRaw = text;
      $("report-view-title").textContent = path;
      const dl = $("report-download-link");
      dl.href = `/api/reports/file?path=${encodeURIComponent(path)}`;
      dl.setAttribute("download", path.split("/").pop());
      dl.classList.remove("hidden");
      renderCurrentReport();
      document.querySelectorAll(".report-item").forEach((b) => b.classList.toggle("active", b.dataset.path === path));
    } catch (err) {
      $("report-content").textContent = `Error: ${err.message}`;
    }
  }

  function renderCurrentReport() {
    if (!currentReportRaw) return;
    $("report-content").innerHTML = showRawReport
      ? `<pre>${esc(currentReportRaw)}</pre>`
      : renderMarkdownSafe(currentReportRaw);
  }
  $("report-raw-toggle").addEventListener("click", () => {
    showRawReport = !showRawReport;
    $("report-raw-toggle").textContent = showRawReport ? "Rendered View" : "Raw Markdown";
    renderCurrentReport();
  });
  $("refresh-reports-btn").addEventListener("click", loadReports);

  // Scope editor
  async function loadScope() {
    try {
      const data = await api("/api/scope");
      $("scope-path-label").textContent = data.path;
      $("scope-editor").value = JSON.stringify(data.scope, null, 2);
      setMsg($("scope-msg"), "");
    } catch (err) {
      setMsg($("scope-msg"), err.message, true);
    }
  }
  $("save-scope-btn").addEventListener("click", async () => {
    try {
      const parsed = JSON.parse($("scope-editor").value);
      const res = await api("/api/scope", { method: "PUT", body: JSON.stringify({ scope: parsed }) });
      setMsg($("scope-msg"), `Saved scope '${res.engagement}' (${res.allowed_targets.length} target(s)).`);
      loadStatus();
    } catch (err) {
      setMsg($("scope-msg"), err.message, true);
    }
  });
  $("reload-scope-btn").addEventListener("click", loadScope);
  $("refresh-system-btn").addEventListener("click", loadStatus);

  // Initial load & hash routing
  const initHash = (window.location.hash || "").replace(/^#/, "");
  if (initHash && initHash !== "home" && TAB_META[initHash]) {
    enterConsole(initHash);
  }
  loadStatus();
  loadTools();
  loadReports();
  startPolling();
})();
