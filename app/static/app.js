const state = {
  modelInfo: null,
  ollamaStatus: null,
  presets: [],
  inputMode: "raw", // "raw" (multi-line logs box 1) | "unit" (single-line form box 3)
  parsedLineCount: 0,
  currentMetadata: null,
  currentGroundTruth: null,
  lastAnalysis: null,
  lastLlmMarkdown: "",
  activeAbortController: null,
  history: [],
};

const els = {
  rfStatusPill: document.getElementById("rfStatusPill"),
  ollamaStatusPill: document.getElementById("ollamaStatusPill"),
  ollamaModelSelect: document.getElementById("ollamaModelSelect"),
  schemaNoticeBanner: document.getElementById("schemaNoticeBanner"),
  schemaNoticeText: document.getElementById("schemaNoticeText"),
  actionFieldGroup: document.getElementById("actionFieldGroup"),

  accRawLogs: document.getElementById("accRawLogs"),
  accPresets: document.getElementById("accPresets"),
  accUnitTest: document.getElementById("accUnitTest"),
  accHistory: document.getElementById("accHistory"),

  rawLineCountBadge: document.getElementById("rawLineCountBadge"),
  unitSummaryBadge: document.getElementById("unitSummaryBadge"),
  historyCountBadge: document.getElementById("historyCountBadge"),

  rawLogInput: document.getElementById("rawLogInput"),
  parseLogBtn: document.getElementById("parseLogBtn"),
  clearRawLogBtn: document.getElementById("clearRawLogBtn"),
  parseStatusMsg: document.getElementById("parseStatusMsg"),
  blueHighlightsSection: document.getElementById("blueHighlightsSection"),
  skippedLinesBadge: document.getElementById("skippedLinesBadge"),
  extractedMetadataBox: document.getElementById("extractedMetadataBox"),

  presetsContainer: document.getElementById("presetsContainer"),
  groundTruthBadge: document.getElementById("groundTruthBadge"),

  featureForm: document.getElementById("featureForm"),
  featAction: document.getElementById("feat_action"),
  featDirection: document.getElementById("feat_direction"),
  featProtocol: document.getElementById("feat_protocol"),
  featDstPort: document.getElementById("feat_dst_port"),
  featTcpFlags: document.getElementById("feat_tcp_flags"),
  featTtl: document.getElementById("feat_ttl"),
  featLength: document.getElementById("feat_length"),
  featDataLength: document.getElementById("feat_data_length"),

  modeBatchBtn: document.getElementById("modeBatchBtn"),
  modeUnitBtn: document.getElementById("modeUnitBtn"),
  modeRawCount: document.getElementById("modeRawCount"),

  analyzeFullBtn: document.getElementById("analyzeFullBtn"),
  predictOnlyBtn: document.getElementById("predictOnlyBtn"),
  stopStreamBtn: document.getElementById("stopStreamBtn"),

  emptyStateCard: document.getElementById("emptyStateCard"),
  resultsContainer: document.getElementById("resultsContainer"),
  verdictCard: document.getElementById("verdictCard"),
  verdictLabel: document.getElementById("verdictLabel"),
  severityBadge: document.getElementById("severityBadge"),
  rfLatencyBadge: document.getElementById("rfLatencyBadge"),
  probBarCaption: document.getElementById("probBarCaption"),
  anomalyProbText: document.getElementById("anomalyProbText"),
  anomalyProbBar: document.getElementById("anomalyProbBar"),
  stat1Label: document.getElementById("stat1Label"),
  stat2Label: document.getElementById("stat2Label"),
  stat3Label: document.getElementById("stat3Label"),
  treeVotesText: document.getElementById("treeVotesText"),
  legitProbText: document.getElementById("legitProbText"),
  baseValueText: document.getElementById("baseValueText"),
  modelFileText: document.getElementById("modelFileText"),

  batchLinesCard: document.getElementById("batchLinesCard"),
  batchLinesSubtitle: document.getElementById("batchLinesSubtitle"),
  batchLinesBody: document.getElementById("batchLinesBody"),

  contributionsChart: document.getElementById("contributionsChart"),
  rulesTableBody: document.getElementById("rulesTableBody"),
  promptPreviewCode: document.getElementById("promptPreviewCode"),

  llmSubtitle: document.getElementById("llmSubtitle"),
  llmTimingBadge: document.getElementById("llmTimingBadge"),
  llmErrorBox: document.getElementById("llmErrorBox"),
  llmOutput: document.getElementById("llmOutput"),
  copyReportBtn: document.getElementById("copyReportBtn"),

  historyList: document.getElementById("historyList"),
  clearHistoryBtn: document.getElementById("clearHistoryBtn"),

  openSkillBtn: document.getElementById("openSkillBtn"),
  closeSkillBtn: document.getElementById("closeSkillBtn"),
  skillModal: document.getElementById("skillModal"),
  skillMarkdownViewer: document.getElementById("skillMarkdownViewer"),
};

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderInlineMarkdown(text) {
  let html = escapeHtml(text);
  html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
  html = html.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  html = html.replace(/\*([^*]+)\*/g, "<em>$1</em>");
  return html;
}

function renderMarkdown(md) {
  if (!md || !md.trim()) return "";
  const lines = md.replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let inList = false;

  const closeList = () => {
    if (inList) {
      out.push("</ul>");
      inList = false;
    }
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      closeList();
      continue;
    }

    const hMatch = line.match(/^#{1,4}\s+(.*)$/);
    if (hMatch) {
      closeList();
      out.push(`<h3>${renderInlineMarkdown(hMatch[1])}</h3>`);
      continue;
    }

    const liMatch = line.match(/^[-*]\s+(.*)$/);
    if (liMatch) {
      if (!inList) {
        out.push("<ul>");
        inList = true;
      }
      out.push(`<li>${renderInlineMarkdown(liMatch[1])}</li>`);
      continue;
    }

    const numMatch = line.match(/^\d+\.\s+(.*)$/);
    if (numMatch) {
      if (!inList) {
        out.push("<ul>");
        inList = true;
      }
      out.push(`<li>${renderInlineMarkdown(numMatch[1])}</li>`);
      continue;
    }

    closeList();
    out.push(`<p>${renderInlineMarkdown(line)}</p>`);
  }

  closeList();
  return out.join("\n");
}

/* ACCORDION CONTROLS */
function setAccordionOpen(cardEl, isOpen) {
  cardEl.classList.toggle("open", isOpen);
  const trigger = cardEl.querySelector(".accordion-trigger");
  if (trigger) trigger.setAttribute("aria-expanded", String(isOpen));
}

document.querySelectorAll("[data-accordion]").forEach((card) => {
  const trigger = card.querySelector(".accordion-trigger");
  trigger.addEventListener("click", () => {
    const willOpen = !card.classList.contains("open");
    setAccordionOpen(card, willOpen);
  });
});

function setInputMode(mode) {
  state.inputMode = mode;
  els.modeBatchBtn.classList.toggle("active", mode === "raw");
  els.modeUnitBtn.classList.toggle("active", mode === "unit");
}

els.modeBatchBtn.addEventListener("click", () => {
  setInputMode("raw");
  setAccordionOpen(els.accRawLogs, true);
  setAccordionOpen(els.accUnitTest, false);
});

els.modeUnitBtn.addEventListener("click", () => {
  setInputMode("unit");
  setAccordionOpen(els.accUnitTest, true);
  setAccordionOpen(els.accRawLogs, false);
});

function updateRawLineCounter() {
  const nonEmpty = els.rawLogInput.value
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean).length;
  state.parsedLineCount = nonEmpty;
  els.modeRawCount.textContent = String(nonEmpty);
  els.rawLineCountBadge.textContent = nonEmpty === 1 ? "1 linha" : `${nonEmpty} linhas`;
  els.rawLineCountBadge.classList.toggle("active", nonEmpty > 0);
}

function updateUnitBadge() {
  const proto = els.featProtocol.value.toUpperCase();
  const port = els.featDstPort.value;
  const dir = els.featDirection.value.toUpperCase();
  els.unitSummaryBadge.textContent = `${dir} · ${proto}:${port}`;
}

function setStatusPill(el, online, text) {
  el.classList.remove("loading", "online", "offline");
  el.classList.add(online ? "online" : "offline");
  el.innerHTML = `<span class="dot"></span><span>${escapeHtml(text)}</span>`;
}

async function initDashboard() {
  updateRawLineCounter();
  updateUnitBadge();
  try {
    const [healthResp, presetsResp] = await Promise.all([
      fetch("/api/health"),
      fetch("/api/presets"),
    ]);
    const health = await healthResp.json();
    const presetsData = await presetsResp.json();

    state.modelInfo = health.model;
    state.ollamaStatus = health.ollama;
    state.presets = presetsData.presets || [];

    setStatusPill(
      els.rfStatusPill,
      true,
      `RF: ${health.model.model_file} (${health.model.n_estimators} árvores)`
    );
    const pipelineRfPill = document.getElementById("pipelineRfPill");
    if (pipelineRfPill) {
      pipelineRfPill.textContent = `2. Random Forest (${health.model.n_estimators} árvores)`;
    }

    if (health.ollama.online) {
      const models = health.ollama.available_models || [];
      if (models.length > 0) {
        els.ollamaModelSelect.innerHTML = models
          .map(
            (m) =>
              `<option value="${escapeHtml(m)}" ${
                m === health.ollama.default_model ? "selected" : ""
              }>${escapeHtml(m)}</option>`
          )
          .join("");
      }
      setStatusPill(
        els.ollamaStatusPill,
        true,
        `Ollama Online (${els.ollamaModelSelect.value})`
      );
    } else {
      setStatusPill(els.ollamaStatusPill, false, "Ollama Offline (localhost:11434)");
    }

    if (health.model.uses_action) {
      els.actionFieldGroup.classList.remove("hidden");
      if (health.model.schema_notice) {
        els.schemaNoticeText.innerHTML = renderInlineMarkdown(health.model.schema_notice);
        els.schemaNoticeBanner.classList.remove("hidden");
      }
    }

    renderPresets();
  } catch (err) {
    setStatusPill(els.rfStatusPill, false, "Erro ao conectar API");
    setStatusPill(els.ollamaStatusPill, false, "API indisponível");
    console.error(err);
  }
}

function renderPresets() {
  els.presetsContainer.innerHTML = state.presets
    .map((p) => {
      const catLow = p.category.toLowerCase();
      const cls = catLow.includes("misto")
        ? "mixed"
        : catLow.includes("legítimo")
        ? "legit"
        : "anom";
      return `
        <button class="preset-btn" type="button" data-preset-id="${escapeHtml(p.id)}" title="${escapeHtml(p.description)}">
          <span class="preset-cat ${cls}">${escapeHtml(p.category)}</span>
          <span class="preset-title">${escapeHtml(p.title)}</span>
        </button>
      `;
    })
    .join("");

  els.presetsContainer.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const preset = state.presets.find((p) => p.id === btn.dataset.presetId);
      if (!preset) return;

      if (preset.mode === "unit" && preset.features) {
        applyFeaturesToForm(preset.features);
        els.rawLogInput.value = preset.raw_log || "";
        updateRawLineCounter();
        state.currentGroundTruth = null;
        updateGroundTruthBadge();
        setInputMode("unit");
        setAccordionOpen(els.accPresets, false);
        setAccordionOpen(els.accRawLogs, false);
        setAccordionOpen(els.accUnitTest, true);
        if (preset.raw_log) await parseRawLogs(true);
      } else {
        els.rawLogInput.value = preset.raw_log || "";
        updateRawLineCounter();
        state.currentGroundTruth = null;
        updateGroundTruthBadge();
        setInputMode("raw");
        setAccordionOpen(els.accPresets, false);
        setAccordionOpen(els.accUnitTest, false);
        setAccordionOpen(els.accRawLogs, true);
        await parseRawLogs(false);
      }
    });
  });
}

function applyFeaturesToForm(f) {
  if (f.action && els.featAction) els.featAction.value = f.action;
  if (f.direction) els.featDirection.value = f.direction;
  if (f.protocol) els.featProtocol.value = f.protocol;
  if (f.dst_port !== undefined) els.featDstPort.value = f.dst_port;
  if (f.tcp_flags) els.featTcpFlags.value = f.tcp_flags;
  if (f.ttl !== undefined) els.featTtl.value = f.ttl;
  if (f.length !== undefined) els.featLength.value = f.length;
  if (f.data_length !== undefined) els.featDataLength.value = f.data_length;
  updateUnitBadge();
}

function updateGroundTruthBadge() {
  if (state.currentGroundTruth === null || state.currentGroundTruth === undefined) {
    els.groundTruthBadge.classList.add("hidden");
    return;
  }
  const label = state.currentGroundTruth === 1 ? "Rótulo real: ANOMALIA (1)" : "Rótulo real: LEGÍTIMO (0)";
  els.groundTruthBadge.textContent = label;
  els.groundTruthBadge.classList.remove("hidden");
}

function renderBlueHighlights(highlights, skipped = []) {
  if (!highlights || !highlights.chips || highlights.chips.length === 0) {
    els.blueHighlightsSection.classList.add("hidden");
    els.extractedMetadataBox.innerHTML = "";
    return;
  }

  if (skipped && skipped.length > 0) {
    els.skippedLinesBadge.textContent = `${skipped.length} linha(s) ignorada(s) (ex.: IPv6/inválida)`;
    els.skippedLinesBadge.classList.remove("hidden");
  } else {
    els.skippedLinesBadge.classList.add("hidden");
  }

  els.extractedMetadataBox.innerHTML = highlights.chips
    .map((chip) => {
      const isWide = String(chip.value).length > 34;
      return `
        <div class="blue-highlight-card ${isWide ? "wide" : ""}">
          <span class="bh-label">${escapeHtml(chip.label)}</span>
          <span class="bh-value">${escapeHtml(chip.value)}</span>
        </div>
      `;
    })
    .join("");
  els.blueHighlightsSection.classList.remove("hidden");
}

async function parseRawLogs(silent = false) {
  const raw = els.rawLogInput.value.trim();
  els.parseStatusMsg.className = "inline-msg";
  updateRawLineCounter();
  if (!raw) {
    if (!silent) {
      els.parseStatusMsg.textContent = "Cole 1 ou mais linhas de log do pfSense primeiro.";
      els.parseStatusMsg.classList.add("err");
    }
    els.blueHighlightsSection.classList.add("hidden");
    return false;
  }

  try {
    const resp = await fetch("/api/parse-log", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw_log: raw }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      throw new Error(data.detail || "Falha ao interpretar log.");
    }
    applyFeaturesToForm(data.features);
    state.currentMetadata = data.metadata;
    renderBlueHighlights(data.highlights, data.skipped);

    const n = data.highlights.total_lines;
    els.rawLineCountBadge.textContent = n === 1 ? "1 linha IPv4" : `${n} linhas IPv4`;
    els.rawLineCountBadge.classList.add("active");
    els.modeRawCount.textContent = String(n);

    if (!silent) {
      els.parseStatusMsg.textContent =
        n === 1
          ? "1 linha IPv4 extraída com sucesso!"
          : `${n} linhas IPv4 extraídas prontas para análise em lote!`;
      els.parseStatusMsg.classList.add("ok");
      setInputMode("raw");
    }
    return true;
  } catch (err) {
    if (!silent) {
      els.parseStatusMsg.textContent = err.message;
      els.parseStatusMsg.classList.add("err");
    }
    els.blueHighlightsSection.classList.add("hidden");
    return false;
  }
}

els.parseLogBtn.addEventListener("click", () => parseRawLogs(false));

els.rawLogInput.addEventListener("input", () => {
  updateRawLineCounter();
  if (els.rawLogInput.value.trim()) {
    setInputMode("raw");
  }
});

els.clearRawLogBtn.addEventListener("click", () => {
  els.rawLogInput.value = "";
  els.parseStatusMsg.textContent = "";
  state.currentMetadata = null;
  els.blueHighlightsSection.classList.add("hidden");
  updateRawLineCounter();
});

// Unit test form edits switch mode to "unit" automatically
els.featureForm.addEventListener("input", () => {
  setInputMode("unit");
  updateUnitBadge();
});

els.featProtocol.addEventListener("change", () => {
  const proto = els.featProtocol.value;
  if (proto === "icmp" || proto === "igmp") {
    els.featDstPort.value = 0;
    els.featDataLength.value = 0;
    els.featTcpFlags.value = "none";
  } else if (proto === "udp") {
    els.featTcpFlags.value = "none";
  } else if (proto === "tcp" && els.featTcpFlags.value === "none") {
    els.featTcpFlags.value = "S";
  }
  setInputMode("unit");
  updateUnitBadge();
});

// Dataset random sample buttons -> populate Unit Test Box 3
document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const label = btn.dataset.sample;
    btn.disabled = true;
    try {
      const resp = await fetch(`/api/random-sample?label=${encodeURIComponent(label)}`);
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "Erro ao sortear amostra.");
      applyFeaturesToForm(data.sample);
      state.currentMetadata = null;
      state.currentGroundTruth = data.sample.ground_truth;
      updateGroundTruthBadge();
      setInputMode("unit");
      setAccordionOpen(els.accPresets, false);
      setAccordionOpen(els.accRawLogs, false);
      setAccordionOpen(els.accUnitTest, true);
    } catch (err) {
      alert(err.message);
    } finally {
      btn.disabled = false;
    }
  });
});

function collectUnitPayload() {
  const payload = {
    direction: els.featDirection.value,
    ttl: Number(els.featTtl.value),
    protocol: els.featProtocol.value,
    length: Number(els.featLength.value),
    dst_port: Number(els.featDstPort.value),
    data_length: Number(els.featDataLength.value),
    tcp_flags: els.featTcpFlags.value,
    raw_log: null,
    log_metadata: null,
    ollama_model: els.ollamaModelSelect.value || "llama3.1:8b",
  };
  if (state.modelInfo?.uses_action) {
    payload.action = els.featAction.value;
  }
  return payload;
}

function renderPredictionResult(data) {
  state.lastAnalysis = data;
  els.emptyStateCard.classList.add("hidden");
  els.resultsContainer.classList.remove("hidden");

  const pred = data.prediction;
  const xai = data.xai;
  const isAnom = pred.is_anomaly;
  const isBatch = data.mode === "batch";

  if (data.highlights) {
    renderBlueHighlights(data.highlights, data.skipped_lines || []);
  }

  els.verdictCard.classList.remove("is-anomaly", "is-legit");
  els.verdictCard.classList.add(isAnom ? "is-anomaly" : "is-legit");

  els.verdictLabel.textContent = pred.label;
  els.severityBadge.textContent = pred.severity.level;
  els.severityBadge.className = `severity-badge ${pred.severity.code}`;
  els.rfLatencyBadge.textContent = `${pred.inference_time_ms} ms`;

  els.probBarCaption.textContent = isBatch
    ? "Probabilidade Média de Anomalia no Lote"
    : "Probabilidade de Anomalia";
  els.anomalyProbText.textContent = `${pred.anomaly_probability_pct.toFixed(2)}%`;
  els.anomalyProbBar.style.width = `${Math.max(1, Math.min(100, pred.anomaly_probability_pct))}%`;
  els.anomalyProbBar.className = `prob-fill ${isAnom ? "anom" : "legit"}`;

  if (isBatch) {
    const bs = data.batch_summary;
    els.stat1Label.textContent = "Linhas Anômalas";
    els.treeVotesText.textContent = `${bs.anomaly_count} / ${bs.total_lines} (${bs.anomaly_ratio_pct}%)`;
    els.stat2Label.textContent = "Prob. Máxima";
    els.legitProbText.textContent = `${bs.max_anomaly_prob_pct.toFixed(2)}%`;
    els.stat3Label.textContent = "Modo";
    els.baseValueText.textContent = `Lote (${bs.total_lines} pkt)`;
  } else {
    els.stat1Label.textContent = "Consenso RF";
    els.treeVotesText.textContent = `${xai.tree_votes.anomaly} / ${xai.tree_votes.total}`;
    els.stat2Label.textContent = "Prob. Legítimo";
    els.legitProbText.textContent = `${pred.legitimate_probability_pct.toFixed(2)}%`;
    els.stat3Label.textContent = "Modo";
    els.baseValueText.textContent = "Unitário (1 pkt)";
  }
  els.modelFileText.textContent = data.model_context.model_file;

  // Batch per-line breakdown table
  if (isBatch && data.line_results && data.line_results.length > 0) {
    const bs = data.batch_summary;
    els.batchLinesSubtitle.textContent = `${bs.total_lines} pacotes analisados: ${bs.anomaly_count} anomalia(s) e ${bs.legitimate_count} legítimo(s).`;
    els.batchLinesBody.innerHTML = data.line_results
      .map((row) => {
        const f = row.features;
        const src = row.src_ip ? `${row.src_ip}${row.src_port ? ":" + row.src_port : ""}` : "—";
        const dst = row.dst_ip ? `${row.dst_ip}:${f.dst_port}` : `porta ${f.dst_port}`;
        return `
          <tr>
            <td>${row.line_number}</td>
            <td><code>${escapeHtml(row.timestamp || "—")}</code></td>
            <td><code>${escapeHtml(src)} → ${escapeHtml(dst)}</code></td>
            <td><code>${escapeHtml(f.direction.toUpperCase())} ${escapeHtml(f.protocol.toUpperCase())} ${escapeHtml(f.tcp_flags)}</code></td>
            <td><code>${f.length}B / ${f.data_length}B</code></td>
            <td><span class="line-verdict-pill ${row.is_anomaly ? "anom" : "legit"}">${escapeHtml(row.label)}</span></td>
            <td><strong>${row.anomaly_probability_pct.toFixed(1)}%</strong></td>
          </tr>
        `;
      })
      .join("");
    els.batchLinesCard.classList.remove("hidden");
  } else {
    els.batchLinesCard.classList.add("hidden");
  }

  // Diverging contributions chart
  const contribs = xai.feature_contributions || [];
  const maxAbs = Math.max(5, ...contribs.map((c) => Math.abs(c.contribution_pct)));

  els.contributionsChart.innerHTML = contribs
    .map((c) => {
      const pct = c.contribution_pct;
      const widthHalf = Math.min(50, (Math.abs(pct) / maxAbs) * 50);
      const cls = pct > 0.01 ? "pos" : pct < -0.01 ? "neg" : "zero";
      const sign = pct > 0 ? "+" : "";
      const barHtml =
        cls === "zero"
          ? ""
          : `<div class="contrib-bar ${cls}" style="width: ${widthHalf.toFixed(2)}%"></div>`;

      return `
        <div class="contrib-row">
          <div class="contrib-label" title="${escapeHtml(c.feature)} = ${escapeHtml(c.value)}">
            <strong>${escapeHtml(c.feature)}</strong>
            <span class="contrib-val-tag">=${escapeHtml(c.value)}</span>
          </div>
          <div class="contrib-bar-wrap">
            <div class="contrib-center-line"></div>
            ${barHtml}
          </div>
          <div class="contrib-num ${cls}">${sign}${pct.toFixed(2)}%</div>
        </div>
      `;
    })
    .join("");

  // Optional internal RF rules tab
  const rules = xai.top_decision_rules || [];
  els.rulesTableBody.innerHTML = rules
    .map((r) => {
      const sign = r.mean_impact_pct > 0 ? "+" : "";
      const cls = r.mean_impact_pct >= 0 ? "pos" : "neg";
      return `
        <tr>
          <td><code>${escapeHtml(r.condition)}</code></td>
          <td><code>${escapeHtml(r.feature)}</code></td>
          <td>${r.trees_triggered} (${r.trees_pct}%)</td>
          <td class="contrib-num ${cls}" style="text-align:left">${sign}${r.mean_impact_pct.toFixed(2)}%</td>
        </tr>
      `;
    })
    .join("");

  els.promptPreviewCode.textContent = data.llm_prompt_preview || "";
}

function addToHistory(analysis, llmMarkdown) {
  const entry = {
    id: Date.now(),
    time: new Date().toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
    analysis,
    llmMarkdown,
  };
  state.history.unshift(entry);
  if (state.history.length > 20) state.history.pop();
  renderHistory();
}

function renderHistory() {
  els.historyCountBadge.textContent = String(state.history.length);
  if (state.history.length === 0) {
    els.historyList.innerHTML = `<p class="empty-hint">Nenhuma análise realizada nesta sessão.</p>`;
    return;
  }
  els.historyList.innerHTML = state.history
    .map((item) => {
      const p = item.analysis.prediction;
      const isAnom = p.is_anomaly;
      let summary = "";
      if (item.analysis.mode === "batch") {
        const bs = item.analysis.batch_summary;
        summary = `${item.time} · LOTE (${bs.anomaly_count}/${bs.total_lines} anom.)`;
      } else {
        const f = item.analysis.input_features;
        summary = `${item.time} · ${f.direction.toUpperCase()} ${f.protocol.toUpperCase()}:${f.dst_port} flags=${f.tcp_flags}`;
      }
      return `
        <div class="history-item" data-hist-id="${item.id}">
          <span class="history-main" title="${escapeHtml(summary)}">${escapeHtml(summary)}</span>
          <span class="history-tag ${isAnom ? "anom" : "legit"}">${p.anomaly_probability_pct.toFixed(0)}%</span>
        </div>
      `;
    })
    .join("");

  els.historyList.querySelectorAll(".history-item").forEach((el) => {
    el.addEventListener("click", () => {
      const found = state.history.find((h) => String(h.id) === el.dataset.histId);
      if (!found) return;
      renderPredictionResult(found.analysis);
      state.lastLlmMarkdown = found.llmMarkdown || "";
      els.llmErrorBox.classList.add("hidden");
      if (state.lastLlmMarkdown) {
        els.llmOutput.innerHTML = renderMarkdown(state.lastLlmMarkdown);
        els.llmSubtitle.textContent = "Parecer recuperado do histórico da sessão.";
      } else {
        els.llmOutput.innerHTML = `<p class="empty-hint">Esta entrada foi executada apenas no Random Forest.</p>`;
        els.llmSubtitle.textContent = "Sem parecer LLM gerado.";
      }
    });
  });
}

els.clearHistoryBtn.addEventListener("click", () => {
  state.history = [];
  renderHistory();
});

function setRunning(running) {
  els.analyzeFullBtn.disabled = running;
  els.predictOnlyBtn.disabled = running;
  els.stopStreamBtn.classList.toggle("hidden", !running);
}

function resolveRequestTarget(withLlm) {
  const model = els.ollamaModelSelect.value || "llama3.1:8b";
  if (state.inputMode === "raw") {
    const rawText = els.rawLogInput.value.trim();
    if (!rawText) {
      throw new Error(
        "A caixa de Logs Brutos está vazia. Cole 1 ou mais linhas do pfSense, carregue um exemplo na janela 2 ou alterne para o modo 'Teste Unitário'."
      );
    }
    return {
      url: withLlm ? "/api/analyze-batch/stream" : "/api/predict-batch",
      body: { raw_logs: rawText, ollama_model: model },
      model,
    };
  }
  return {
    url: withLlm ? "/api/analyze/stream" : "/api/predict",
    body: collectUnitPayload(),
    model,
  };
}

// Predict Only (Random Forest without calling Ollama)
els.predictOnlyBtn.addEventListener("click", async () => {
  let req;
  try {
    req = resolveRequestTarget(false);
  } catch (err) {
    alert(err.message);
    return;
  }

  setRunning(true);
  try {
    const resp = await fetch(req.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(req.body),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || "Erro ao executar Random Forest.");
    renderPredictionResult(data);
    state.lastLlmMarkdown = "";
    els.llmErrorBox.classList.add("hidden");
    els.llmTimingBadge.classList.add("hidden");
    els.llmSubtitle.textContent = "Apenas classificação RF executada.";
    els.llmOutput.innerHTML = `<p class="empty-hint">Classificação do Random Forest concluída em ${data.prediction.inference_time_ms} ms. Clique em "Classificar + Explicar com Analyst LLM" para obter o parecer de segurança de redes.</p>`;
    addToHistory(data, "");
  } catch (err) {
    alert(err.message);
  } finally {
    setRunning(false);
  }
});

// Full Pipeline: Random Forest + Streaming Ollama SOC Analyst Explanation (SSE)
async function runFullAnalysis() {
  let req;
  try {
    req = resolveRequestTarget(true);
  } catch (err) {
    alert(err.message);
    return;
  }

  if (state.activeAbortController) {
    state.activeAbortController.abort();
  }

  const controller = new AbortController();
  state.activeAbortController = controller;

  setRunning(true);
  els.llmErrorBox.classList.add("hidden");
  els.llmTimingBadge.classList.add("hidden");
  els.llmSubtitle.textContent = `Consultando ${req.model} com skills/soc_analyst_skill.md...`;
  els.llmOutput.innerHTML = `<p class="empty-hint streaming-cursor">Analisando comportamento de rede e gerando parecer SOC...</p>`;
  state.lastLlmMarkdown = "";

  let predictionData = null;

  try {
    const resp = await fetch(req.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(req.body),
      signal: controller.signal,
    });

    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      throw new Error(errData.detail || `Erro HTTP ${resp.status}`);
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";

    const handleSseBlock = (block) => {
      const lines = block.split("\n");
      let eventName = "message";
      const dataLines = [];
      for (const line of lines) {
        if (line.startsWith("event:")) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trim());
        }
      }
      if (dataLines.length === 0) return;
      const parsed = JSON.parse(dataLines.join("\n"));

      if (eventName === "prediction") {
        predictionData = parsed;
        renderPredictionResult(parsed);
      } else if (eventName === "token") {
        state.lastLlmMarkdown += parsed.token;
        els.llmOutput.innerHTML =
          renderMarkdown(state.lastLlmMarkdown) + `<span class="streaming-cursor"></span>`;
      } else if (eventName === "done") {
        els.llmOutput.innerHTML = renderMarkdown(state.lastLlmMarkdown);
        const sec = (parsed.llm_time_ms / 1000).toFixed(1);
        els.llmTimingBadge.textContent = `${parsed.model} · ${sec}s`;
        els.llmTimingBadge.classList.remove("hidden");
        els.llmSubtitle.textContent = `Parecer de segurança de redes gerado por ${parsed.model}.`;
        if (predictionData) {
          addToHistory(predictionData, state.lastLlmMarkdown);
        }
      } else if (eventName === "error") {
        els.llmErrorBox.textContent = parsed.error;
        els.llmErrorBox.classList.remove("hidden");
        els.llmSubtitle.textContent = "Falha na comunicação com o Ollama local.";
        els.llmOutput.innerHTML = state.lastLlmMarkdown
          ? renderMarkdown(state.lastLlmMarkdown)
          : `<p class="empty-hint">Verifique se o serviço Ollama está ativo em <code>http://localhost:11434</code> e se o modelo <code>llama3.1:8b</code> está instalado.</p>`;
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const blocks = buffer.split("\n\n");
      buffer = blocks.pop() || "";
      for (const block of blocks) {
        if (block.trim()) handleSseBlock(block);
      }
    }
  } catch (err) {
    if (err.name === "AbortError") {
      els.llmOutput.innerHTML = state.lastLlmMarkdown
        ? renderMarkdown(state.lastLlmMarkdown)
        : `<p class="empty-hint">Geração interrompida pelo usuário.</p>`;
      els.llmSubtitle.textContent = "Geração interrompida.";
    } else {
      els.llmErrorBox.textContent = err.message;
      els.llmErrorBox.classList.remove("hidden");
      els.llmSubtitle.textContent = "Erro ao executar análise.";
    }
  } finally {
    state.activeAbortController = null;
    setRunning(false);
  }
}

els.analyzeFullBtn.addEventListener("click", runFullAnalysis);
els.featureForm.addEventListener("submit", (e) => {
  e.preventDefault();
  setInputMode("unit");
  runFullAnalysis();
});

els.stopStreamBtn.addEventListener("click", () => {
  if (state.activeAbortController) {
    state.activeAbortController.abort();
  }
});

// XAI Tabs
document.querySelectorAll("[data-xai-tab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("[data-xai-tab]").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    const target = btn.dataset.xaiTab;
    document.getElementById("xaiTabContribs").classList.toggle("hidden", target !== "contribs");
    document.getElementById("xaiTabRules").classList.toggle("hidden", target !== "rules");
    document.getElementById("xaiTabPrompt").classList.toggle("hidden", target !== "prompt");
  });
});

// Copy report
els.copyReportBtn.addEventListener("click", async () => {
  if (!state.lastLlmMarkdown) return;
  try {
    await navigator.clipboard.writeText(state.lastLlmMarkdown);
    const prev = els.copyReportBtn.textContent;
    els.copyReportBtn.textContent = "Copiado!";
    setTimeout(() => (els.copyReportBtn.textContent = prev), 1600);
  } catch {
    alert("Não foi possível copiar para a área de transferência.");
  }
});

// Skill Modal
els.openSkillBtn.addEventListener("click", async () => {
  els.skillModal.classList.remove("hidden");
  els.skillMarkdownViewer.textContent = "Carregando skills/soc_analyst_skill.md...";
  try {
    const resp = await fetch("/api/skill");
    const data = await resp.json();
    els.skillMarkdownViewer.textContent = data.content || "";
  } catch (err) {
    els.skillMarkdownViewer.textContent = `Erro ao carregar skill: ${err.message}`;
  }
});

els.closeSkillBtn.addEventListener("click", () => {
  els.skillModal.classList.add("hidden");
});

els.skillModal.addEventListener("click", (e) => {
  if (e.target === els.skillModal) {
    els.skillModal.classList.add("hidden");
  }
});

els.ollamaModelSelect.addEventListener("change", () => {
  if (state.ollamaStatus?.online) {
    setStatusPill(
      els.ollamaStatusPill,
      true,
      `Ollama Online (${els.ollamaModelSelect.value})`
    );
  }
});

initDashboard();
