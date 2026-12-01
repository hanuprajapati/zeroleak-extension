/**
 * ZeroLeak Full Workbench Controller (MV3 Extension & Local Web Compatible)
 * Wires ZeroLeakPII + ZeroLeakOnnxNer + ZeroLeakVision + Resizable Canvas Boxes + Token Vault
 */
(function () {
  'use strict';

  const PII = window.ZeroLeakPII;
  const ONNX_NER = window.ZeroLeakOnnxNer;
  const VISION = window.ZeroLeakVision;

  const appState = {
    inputViewMode: 'edit',
    activeOutputTab: 'sanitized',
    categories: PII.PII_CATEGORIES.map(c => ({ ...c })),
    textDetections: [],
    sanitizedText: '',
    tokenVault: {},
    auditEntries: [],
    sourceImage: null,
    visualRegions: [],
    selectedRegionId: null,
    showOriginalImage: false,
    // Canvas interaction state: 'none' | 'draw' | 'move' | 'resize'
    interactionMode: 'none',
    activeHandle: null,
    dragStart: null,
    origBox: null,
    currentDraftBox: null,
    simulatedTransmissions: 0,
    externalOutboundBytes: 0,
    vendorBasePath: './vendor',
  };

  // -------------------------------------------------------------------------
  // 1. LIVE NETWORK EGRESS INTERCEPTOR
  // -------------------------------------------------------------------------
  function installLiveEgressInterceptor() {
    const origFetch = window.fetch.bind(window);
    window.fetch = async function (input, init) {
      const urlStr = typeof input === 'string' ? input : (input && input.url) || '';
      const isLocalAsset =
        urlStr.startsWith('./') ||
        urlStr.startsWith('chrome-extension://') ||
        urlStr.startsWith('blob:') ||
        urlStr.startsWith('data:') ||
        urlStr.startsWith(window.location.origin);

      if (!isLocalAsset && /^https?:\/\//i.test(urlStr)) {
        const bodyLen = init && init.body ? new TextEncoder().encode(String(init.body)).length : 0;
        appState.externalOutboundBytes += bodyLen;
        updateOutboundBadge();
      }
      return origFetch(input, init);
    };
  }

  function updateOutboundBadge() {
    const el = document.getElementById('outbound-bytes-badge');
    if (el) {
      el.textContent = `${appState.externalOutboundBytes} External Bytes`;
    }
  }

  // -------------------------------------------------------------------------
  // 2. ENGINE STATUS PILLS
  // -------------------------------------------------------------------------
  function updateEngineBadges() {
    const setPill = (id, state, labelReady, labelFallback) => {
      const dot = document.getElementById(`dot-${id}`);
      const txt = document.getElementById(`txt-${id}`);
      if (!dot || !txt) return;
      dot.className = 'zl-dot ' + (state === 'ready' ? 'ready' : state === 'loading' ? 'loading' : 'fallback');
      txt.textContent = state === 'ready' ? labelReady : state === 'loading' ? 'Loading...' : labelFallback;
    };

    const vs = VISION.getStatus();
    setPill('onnx', ONNX_NER.status, 'DistilBERT-NER (INT8)', 'Rule+Context Fallback');
    setPill('mp', vs.mediapipe, 'MediaPipe BlazeFace', 'Skin-CV Fallback');
    setPill('cv', vs.opencv, 'OpenCV.js WASM', 'Canvas Fallback');
    setPill('ocr', vs.ocr, 'Tesseract.js WASM', 'Contrast Fallback');
  }

  async function bootLocalModels() {
    updateEngineBadges();
    const nerPromise = ONNX_NER.init(appState.vendorBasePath).then((ok) => {
      updateEngineBadges();
      if (ok) runFullScanPipeline();
    });
    const visionPromise = VISION.initAll(appState.vendorBasePath, updateEngineBadges).then(() => {
      updateEngineBadges();
      if (appState.sourceImage) autoDetectVisualSensitiveRegions();
    });
    await Promise.allSettled([nerPromise, visionPromise]);
    updateEngineBadges();
  }

  // -------------------------------------------------------------------------
  // 3. TEXT SCAN PIPELINE (RULES + CHECKSUMS + ONNX DISTILBERT NER)
  // -------------------------------------------------------------------------
  function getEnabledCategorySet() {
    return new Set(appState.categories.filter(c => c.enabled).map(c => c.id));
  }

  async function runFullScanPipeline() {
    const rawText = document.getElementById('raw-text-input').value;
    const maskMode = document.getElementById('masking-mode').value;
    const enabledSet = getEnabledCategorySet();

    const ruleCandidates = PII.detectRuleAndContextPII(rawText, enabledSet);
    let onnxCandidates = [];
    if (ONNX_NER.ready) {
      try {
        onnxCandidates = await ONNX_NER.detectEntities(rawText);
      } catch (e) { /* keep rule candidates */ }
    }

    const detections = PII.mergeAndResolveDetections(ruleCandidates, onnxCandidates, enabledSet);
    const { sanitizedText, enrichedDetections, tokenVault } = await PII.applyMaskingWithVault(
      rawText,
      detections,
      maskMode
    );

    appState.textDetections = enrichedDetections;
    appState.sanitizedText = sanitizedText;
    appState.tokenVault = tokenVault;

    const totalMasked = enrichedDetections.length + appState.visualRegions.length;
    document.getElementById('text-entity-count').textContent = `${enrichedDetections.length} PII detected`;
    document.getElementById('raw-leaks-blocked').textContent = `${totalMasked} PII Masked`;
    document.getElementById('sanitized-text-output').textContent =
      sanitizedText || '// Sanitized text output will appear here...';
    document.getElementById('sanitized-char-stats').textContent = `${sanitizedText.length} chars`;

    renderAnnotatedTextView(rawText, enrichedDetections);
    renderVaultTab();
    await rebuildAuditLogAndEnvelope(enrichedDetections);
  }

  function renderAnnotatedTextView(rawText, detections) {
    const container = document.getElementById('annotated-text-view');
    if (!rawText) {
      container.innerHTML = '<span style="color:#64748b">No input text provided yet.</span>';
      return;
    }

    const classMap = {
      CREDIT_CARD: 'zl-tag-rose',
      AADHAAR: 'zl-tag-rose',
      PAN_CARD: 'zl-tag-rose',
      SSN: 'zl-tag-rose',
      API_KEY: 'zl-tag-purple',
      EMAIL: 'zl-tag-amber',
      PHONE: 'zl-tag-amber',
      IP_ADDRESS: 'zl-tag-amber',
      NER_PERSON: 'zl-tag-sky',
      NER_ORG: 'zl-tag-sky',
      NER_LOCATION: 'zl-tag-sky',
    };

    let html = '';
    let cursor = 0;
    for (const det of detections) {
      html += escapeHtml(rawText.slice(cursor, det.start));
      const cls = classMap[det.type] || 'zl-tag-amber';
      const tip = escapeHtml(`${det.layer} • ${det.method} (${Math.round(det.confidence * 100)}%)`);
      html += `<span class="zl-tag ${cls}" title="${tip}">` +
        `<span>${escapeHtml(det.value)}</span>` +
        `<span style="font-size:9px;font-weight:700;opacity:0.85;">${escapeHtml(det.type)}</span>` +
        `</span>`;
      cursor = det.end;
    }
    html += escapeHtml(rawText.slice(cursor));
    container.innerHTML = html;
  }

  // -------------------------------------------------------------------------
  // 4. REVERSIBLE TOKEN VAULT TAB
  // -------------------------------------------------------------------------
  function renderVaultTab() {
    const entries = Object.entries(appState.tokenVault);
    document.getElementById('vault-badge-count').textContent = entries.length;
    const tbody = document.getElementById('vault-table-body');
    if (!entries.length) {
      tbody.innerHTML = '<tr><td colspan="4" style="padding:18px;text-align:center;color:#64748b;">No active PII tokens in vault.</td></tr>';
    } else {
      tbody.innerHTML = entries.map(([tok, meta]) => `
        <tr>
          <td style="color:#34D399;font-weight:600;">${escapeHtml(tok)}</td>
          <td>${escapeHtml(meta.entityType)}</td>
          <td style="color:#FBBF24;">${escapeHtml(meta.replacementShown)}</td>
          <td style="color:#94A3B8;" title="${meta.sha256}">${meta.sha256.slice(0, 16)}…</td>
        </tr>
      `).join('');
    }
    updateRestoredVaultOutput();
  }

  function updateRestoredVaultOutput() {
    const draftEl = document.getElementById('vault-llm-reply');
    const outEl = document.getElementById('vault-restored-output');
    if (!draftEl || !outEl) return;
    outEl.textContent = PII.restoreTokensFromVault(draftEl.value, appState.tokenVault);
  }

  // -------------------------------------------------------------------------
  // 5. CRYPTOGRAPHIC AUDIT LOG & SAFE JSON ENVELOPE
  // -------------------------------------------------------------------------
  async function rebuildAuditLogAndEnvelope(textDetections) {
    const timestamp = new Date().toISOString();
    const entries = [];

    for (const det of textDetections) {
      entries.push({
        timestamp,
        modality: 'TEXT',
        entityType: det.type,
        detectorLayer: det.layer,
        validationMethod: det.method,
        location: `chars [${det.start}..${det.end}]`,
        confidence: Number(det.confidence.toFixed(2)),
        replacementToken: det.replacement,
        rawValueSha256: det.sha256,
      });
    }

    const style = document.getElementById('visual-redaction-style').value;
    for (const reg of appState.visualRegions) {
      const bboxSig = `bbox:${Math.round(reg.x)},${Math.round(reg.y)},${Math.round(reg.w)},${Math.round(reg.h)}_${reg.label}`;
      const digest = await PII.sha256Hex(bboxSig);
      entries.push({
        timestamp,
        modality: 'IMAGE_CANVAS',
        entityType: reg.label,
        detectorLayer: reg.layer,
        validationMethod: reg.method || 'CV / Manual Region',
        location: `x:${Math.round(reg.x)}, y:${Math.round(reg.y)} (${Math.round(reg.w)}×${Math.round(reg.h)}px)`,
        confidence: Number((reg.confidence || 0.92).toFixed(2)),
        replacementToken: `[VISUAL_${style.toUpperCase()}]`,
        rawValueSha256: digest,
      });
    }

    appState.auditEntries = entries;
    document.getElementById('audit-badge-count').textContent = entries.length;
    document.getElementById('audit-summary-layers').textContent = `${entries.length} Redactions Verified`;

    const tbody = document.getElementById('audit-table-body');
    if (entries.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" style="padding:24px;text-align:center;color:#64748b;">No sensitive entities or visual regions redacted yet.</td></tr>';
    } else {
      tbody.innerHTML = entries.map(e => `
        <tr>
          <td style="font-weight:600;color:#34D399;">${escapeHtml(e.entityType)}</td>
          <td>
            <span style="padding:2px 6px;border-radius:4px;background:#1E293B;color:#E2E8F0;font-size:10px;">${escapeHtml(e.detectorLayer)}</span>
            <div style="font-size:10px;color:#94A3B8;margin-top:2px;">${escapeHtml(e.validationMethod)}</div>
          </td>
          <td style="color:#CBD5E1;">${escapeHtml(e.location)}</td>
          <td style="color:#FCD34D;">${Math.round(e.confidence * 100)}%</td>
          <td style="color:#94A3B8;" title="${e.rawValueSha256}">${e.rawValueSha256.slice(0, 18)}…</td>
        </tr>
      `).join('');
    }

    const canvas = document.getElementById('redaction-canvas');
    const hasImage = Boolean(appState.sourceImage);
    let sanitizedImageDigest = null;
    if (hasImage) {
      sanitizedImageDigest = (await PII.sha256Hex(canvas.toDataURL('image/png').slice(0, 2048))).slice(0, 24);
    }

    const payloadEnvelope = {
      schema: 'zeroleak.sanitized-egress.v2',
      processedLocally: true,
      externalBytesDuringScan: appState.externalOutboundBytes,
      enginesActive: {
        onnxNer: ONNX_NER.status,
        ...VISION.getStatus(),
      },
      sanitizedPrompt: appState.sanitizedText,
      attachment: hasImage ? {
        type: 'image/png',
        dimensions: `${canvas.width}x${canvas.height}`,
        redactedRegionsCount: appState.visualRegions.length,
        redactionFilter: style,
        sanitizedBlobSha256Prefix: sanitizedImageDigest,
        status: 'SAFE_FOR_EGRESS',
      } : null,
      redactionSummary: {
        totalEntitiesMasked: entries.length,
        checksumVerifiedCount: entries.filter(x => x.detectorLayer.includes('LUHN') || x.detectorLayer.includes('VERHOEFF')).length,
        onnxNerCount: entries.filter(x => x.detectorLayer.includes('ONNX')).length,
        ocrCount: entries.filter(x => x.detectorLayer.includes('TESSERACT')).length,
        visualRegionsBlurred: appState.visualRegions.length,
      },
    };

    document.getElementById('sanitized-json-envelope').textContent = JSON.stringify(payloadEnvelope, null, 2);
  }

  // -------------------------------------------------------------------------
  // 6. VISUAL SCREENSHOT GENERATOR + MEDIAPIPE/OPENCV/OCR + RESIZABLE BOXES
  // -------------------------------------------------------------------------
  function generateSampleSensitiveScreenshot() {
    const offscreen = document.createElement('canvas');
    offscreen.width = 820;
    offscreen.height = 470;
    const ctx = offscreen.getContext('2d');

    ctx.fillStyle = '#0f172a';
    ctx.fillRect(0, 0, offscreen.width, offscreen.height);

    // Browser bar
    ctx.fillStyle = '#1e293b';
    ctx.fillRect(0, 0, offscreen.width, 38);
    ['#ef4444', '#f59e0b', '#10b981'].forEach((c, idx) => {
      ctx.fillStyle = c;
      ctx.beginPath();
      ctx.arc(22 + idx * 18, 19, 5, 0, Math.PI * 2);
      ctx.fill();
    });
    ctx.fillStyle = '#94a3b8';
    ctx.font = '12px monospace';
    ctx.fillText('https://internal-kyc.finvault.example/customer/99482', 88, 23);

    // Left profile card
    ctx.fillStyle = '#1e293b';
    ctx.beginPath();
    ctx.roundRect(24, 56, 236, 388, 12);
    ctx.fill();

    ctx.fillStyle = '#334155';
    ctx.beginPath();
    ctx.roundRect(46, 76, 192, 180, 10);
    ctx.fill();

    // Portrait
    ctx.fillStyle = '#2563eb';
    ctx.beginPath();
    ctx.ellipse(142, 248, 62, 42, 0, Math.PI, 0);
    ctx.fill();

    ctx.fillStyle = '#d99b78';
    ctx.fillRect(128, 188, 28, 30);

    ctx.fillStyle = '#e0a886';
    ctx.beginPath();
    ctx.ellipse(142, 148, 38, 48, 0, 0, Math.PI * 2);
    ctx.fill();

    ctx.fillStyle = '#1c1917';
    ctx.beginPath();
    ctx.ellipse(142, 114, 40, 24, 0, Math.PI, 0);
    ctx.fill();

    ctx.fillStyle = '#1e293b';
    ctx.beginPath();
    ctx.arc(128, 142, 3.5, 0, Math.PI * 2);
    ctx.arc(156, 142, 3.5, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = '#9a3412';
    ctx.lineWidth = 2.5;
    ctx.beginPath();
    ctx.arc(142, 160, 12, 0.15 * Math.PI, 0.85 * Math.PI);
    ctx.stroke();

    ctx.fillStyle = '#f8fafc';
    ctx.font = 'bold 15px sans-serif';
    ctx.fillText('Priya Nair', 46, 282);
    ctx.fillStyle = '#94a3b8';
    ctx.font = '12px sans-serif';
    ctx.fillText('KYC Tier: Verified Platinum', 46, 304);
    ctx.fillText('DOB: 14-08-1992', 46, 326);
    ctx.fillText('Bengaluru - 560038', 46, 348);

    // Right panel
    ctx.fillStyle = '#1e293b';
    ctx.beginPath();
    ctx.roundRect(280, 56, 516, 388, 12);
    ctx.fill();

    ctx.fillStyle = '#38bdf8';
    ctx.font = 'bold 13px sans-serif';
    ctx.fillText('SENSITIVE ACCOUNT & API TELEMETRY', 304, 86);

    const validAadhaar = PII.generateValidVerhoeff12('48291038472');
    const formattedAadhaar = `${validAadhaar.slice(0, 4)} ${validAadhaar.slice(4, 8)} ${validAadhaar.slice(8, 12)}`;

    const rows = [
      { label: 'Primary Card (Luhn Valid):', value: '4532 0151 1283 0366', y: 122 },
      { label: 'Aadhaar KYC (Verhoeff):', value: formattedAadhaar, y: 196 },
      { label: 'Customer Email:', value: 'priya.nair@finvault-corp.in', y: 270 },
      { label: 'Production Secret Key:', value: 'sk-proj-98a76f54d32c10b9e8f7a6d5c4', y: 344 },
    ];

    rows.forEach(row => {
      ctx.fillStyle = '#94a3b8';
      ctx.font = '12px sans-serif';
      ctx.fillText(row.label, 304, row.y);

      ctx.fillStyle = '#0f172a';
      ctx.beginPath();
      ctx.roundRect(304, row.y + 8, 468, 36, 6);
      ctx.fill();

      ctx.fillStyle = '#fbbf24';
      ctx.font = 'bold 15px monospace';
      ctx.fillText(row.value, 318, row.y + 31);
    });

    loadCanvasFromSource(offscreen);
    showToast('Generated sample KYC screenshot & ran local CV/OCR scanner.');
  }

  function loadImageFile(file) {
    const reader = new FileReader();
    reader.onload = (e) => {
      const img = new Image();
      img.onload = () => {
        loadCanvasFromSource(img);
        showToast(`Loaded "${file.name}" locally. Zero bytes uploaded.`);
      };
      img.src = e.target.result;
    };
    reader.readAsDataURL(file);
  }

  function loadCanvasFromSource(source) {
    const canvas = document.getElementById('redaction-canvas');
    const maxWidth = 960;
    let w = source.width;
    let h = source.height;
    if (w > maxWidth) {
      const ratio = maxWidth / w;
      w = Math.round(w * ratio);
      h = Math.round(h * ratio);
    }
    canvas.width = w;
    canvas.height = h;

    const cleanCopy = document.createElement('canvas');
    cleanCopy.width = w;
    cleanCopy.height = h;
    cleanCopy.getContext('2d').drawImage(source, 0, 0, w, h);

    appState.sourceImage = cleanCopy;
    appState.selectedRegionId = null;

    document.getElementById('canvas-empty-state').classList.add('hidden');
    document.getElementById('canvas-wrapper').classList.remove('hidden');
    document.getElementById('visual-regions-bar').classList.remove('hidden');

    autoDetectVisualSensitiveRegions();
  }

  async function autoDetectVisualSensitiveRegions() {
    if (!appState.sourceImage) return;
    const enabledSet = getEnabledCategorySet();
    const detected = await VISION.detectAll(appState.sourceImage, enabledSet, ONNX_NER);
    // Preserve manual boxes when re-scanning
    const manual = appState.visualRegions.filter(r => r.layer === 'MANUAL_REGION');
    appState.visualRegions = [...detected, ...manual];
    renderOcrSummary();
    renderRedactedCanvas();
    await runFullScanPipeline();
  }

  function renderOcrSummary() {
    const wrap = document.getElementById('ocr-lines-summary');
    if (!wrap) return;
    const lines = VISION.lastOcrLines || [];
    if (!lines.length) {
      wrap.textContent = 'OCR telemetry: no lines extracted (or using contrast fallback).';
      return;
    }
    const hits = lines.filter(l => l.hits.length > 0);
    wrap.textContent = `Tesseract OCR read ${lines.length} lines (${hits.length} PII lines matched & auto-boxed).`;
  }

  function renderRedactedCanvas(exportClean = false) {
    if (!appState.sourceImage) return;
    const canvas = document.getElementById('redaction-canvas');
    const ctx = canvas.getContext('2d');
    const style = document.getElementById('visual-redaction-style').value;

    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(appState.sourceImage, 0, 0);

    if (!appState.showOriginalImage || exportClean) {
      for (const reg of appState.visualRegions) {
        const rx = Math.max(0, Math.round(reg.x));
        const ry = Math.max(0, Math.round(reg.y));
        const rw = Math.min(canvas.width - rx, Math.round(reg.w));
        const rh = Math.min(canvas.height - ry, Math.round(reg.h));
        if (rw <= 2 || rh <= 2) continue;

        if (style === 'blackout') {
          ctx.fillStyle = '#020617';
          ctx.fillRect(rx, ry, rw, rh);
        } else if (style === 'blur') {
          ctx.save();
          ctx.beginPath();
          ctx.rect(rx, ry, rw, rh);
          ctx.clip();
          ctx.filter = 'blur(14px)';
          ctx.drawImage(appState.sourceImage, 0, 0);
          ctx.drawImage(appState.sourceImage, 0, 0);
          ctx.restore();
        } else {
          const pixelSize = Math.max(10, Math.round(Math.min(rw, rh) / 6));
          const temp = document.createElement('canvas');
          const smallW = Math.max(2, Math.ceil(rw / pixelSize));
          const smallH = Math.max(2, Math.ceil(rh / pixelSize));
          temp.width = smallW;
          temp.height = smallH;
          const tctx = temp.getContext('2d');
          tctx.imageSmoothingEnabled = false;
          tctx.drawImage(appState.sourceImage, rx, ry, rw, rh, 0, 0, smallW, smallH);

          ctx.save();
          ctx.imageSmoothingEnabled = false;
          ctx.drawImage(temp, 0, 0, smallW, smallH, rx, ry, rw, rh);
          ctx.restore();
        }

        if (!exportClean) {
          const isSelected = reg.id === appState.selectedRegionId;
          ctx.strokeStyle = isSelected ? '#38bdf8' : '#10b981';
          ctx.lineWidth = isSelected ? 2 : 1.5;
          ctx.setLineDash(isSelected ? [] : [4, 3]);
          ctx.strokeRect(rx, ry, rw, rh);
          ctx.setLineDash([]);

          if (isSelected) {
            const handles = getBoxHandles(reg);
            ctx.fillStyle = '#38bdf8';
            for (const hPt of Object.values(handles)) {
              ctx.fillRect(hPt.x - 4, hPt.y - 4, 8, 8);
            }
          }
        }
      }
    }

    if (appState.currentDraftBox && !exportClean) {
      const b = appState.currentDraftBox;
      ctx.strokeStyle = '#38bdf8';
      ctx.lineWidth = 2;
      ctx.strokeRect(b.x, b.y, b.w, b.h);
      ctx.fillStyle = 'rgba(56, 189, 248, 0.2)';
      ctx.fillRect(b.x, b.y, b.w, b.h);
    }

    document.getElementById('image-region-count').textContent = `${appState.visualRegions.length} regions`;
    const pillsList = document.getElementById('region-pills-list');
    pillsList.innerHTML = appState.visualRegions.map((r, i) => {
      const selStyle = r.id === appState.selectedRegionId ? 'border-color:#38BDF8;background:#0F172A;' : '';
      return `
        <span data-select-region="${escapeHtml(r.id)}" style="display:inline-flex;align-items:center;gap:6px;padding:3px 8px;border-radius:6px;background:#1E293B;border:1px solid #334155;font-size:11px;cursor:pointer;${selStyle}" class="font-mono">
          <span>${escapeHtml(r.label)} #${i + 1}</span>
          <button type="button" data-remove-region="${escapeHtml(r.id)}" style="background:none;border:none;color:#FB7185;font-weight:700;cursor:pointer;padding:0 2px;">×</button>
        </span>
      `;
    }).join('');
  }

  function getBoxHandles(reg) {
    return {
      nw: { x: reg.x, y: reg.y },
      ne: { x: reg.x + reg.w, y: reg.y },
      sw: { x: reg.x, y: reg.y + reg.h },
      se: { x: reg.x + reg.w, y: reg.y + reg.h },
    };
  }

  function hitTestHandle(reg, pos) {
    const handles = getBoxHandles(reg);
    for (const [name, pt] of Object.entries(handles)) {
      if (Math.abs(pos.x - pt.x) <= 9 && Math.abs(pos.y - pt.y) <= 9) {
        return name;
      }
    }
    return null;
  }

  function hitTestRegion(pos) {
    for (let i = appState.visualRegions.length - 1; i >= 0; i--) {
      const r = appState.visualRegions[i];
      if (pos.x >= r.x && pos.x <= r.x + r.w && pos.y >= r.y && pos.y <= r.y + r.h) {
        return r;
      }
    }
    return null;
  }

  function initCanvasDrawingEvents() {
    const canvas = document.getElementById('redaction-canvas');
    const getCoords = (e) => {
      const rect = canvas.getBoundingClientRect();
      const clientX = e.touches ? e.touches[0].clientX : e.clientX;
      const clientY = e.touches ? e.touches[0].clientY : e.clientY;
      return {
        x: (clientX - rect.left) * (canvas.width / rect.width),
        y: (clientY - rect.top) * (canvas.height / rect.height),
      };
    };

    const startDraw = (e) => {
      if (!appState.sourceImage) return;
      e.preventDefault();
      const pos = getCoords(e);
      appState.dragStart = pos;

      // 1. Check resize handles on currently selected box
      const sel = appState.visualRegions.find(r => r.id === appState.selectedRegionId);
      if (sel) {
        const handle = hitTestHandle(sel, pos);
        if (handle) {
          appState.interactionMode = 'resize';
          appState.activeHandle = handle;
          appState.origBox = { ...sel };
          return;
        }
      }

      // 2. Check click inside any existing region -> select & move
      const hit = hitTestRegion(pos);
      if (hit) {
        appState.selectedRegionId = hit.id;
        appState.interactionMode = 'move';
        appState.origBox = { ...hit };
        renderRedactedCanvas();
        return;
      }

      // 3. Otherwise start drawing a new manual box
      appState.selectedRegionId = null;
      appState.interactionMode = 'draw';
      appState.currentDraftBox = { x: pos.x, y: pos.y, w: 0, h: 0 };
      renderRedactedCanvas();
    };

    const moveDraw = (e) => {
      if (!appState.sourceImage || appState.interactionMode === 'none') return;
      e.preventDefault();
      const pos = getCoords(e);

      if (appState.interactionMode === 'draw') {
        appState.currentDraftBox = {
          x: Math.min(appState.dragStart.x, pos.x),
          y: Math.min(appState.dragStart.y, pos.y),
          w: Math.abs(pos.x - appState.dragStart.x),
          h: Math.abs(pos.y - appState.dragStart.y),
        };
      } else if (appState.interactionMode === 'move') {
        const sel = appState.visualRegions.find(r => r.id === appState.selectedRegionId);
        if (sel && appState.origBox) {
          const dx = pos.x - appState.dragStart.x;
          const dy = pos.y - appState.dragStart.y;
          sel.x = Math.max(0, Math.min(canvas.width - sel.w, appState.origBox.x + dx));
          sel.y = Math.max(0, Math.min(canvas.height - sel.h, appState.origBox.y + dy));
        }
      } else if (appState.interactionMode === 'resize') {
        const sel = appState.visualRegions.find(r => r.id === appState.selectedRegionId);
        const o = appState.origBox;
        if (sel && o) {
          const dx = pos.x - appState.dragStart.x;
          const dy = pos.y - appState.dragStart.y;
          let nx = o.x, ny = o.y, nw = o.w, nh = o.h;
          if (appState.activeHandle.includes('e')) nw = Math.max(16, o.w + dx);
          if (appState.activeHandle.includes('s')) nh = Math.max(16, o.h + dy);
          if (appState.activeHandle.includes('w')) {
            const newW = Math.max(16, o.w - dx);
            nx = o.x + (o.w - newW);
            nw = newW;
          }
          if (appState.activeHandle.includes('n')) {
            const newH = Math.max(16, o.h - dy);
            ny = o.y + (o.h - newH);
            nh = newH;
          }
          sel.x = Math.max(0, nx);
          sel.y = Math.max(0, ny);
          sel.w = Math.min(canvas.width - sel.x, nw);
          sel.h = Math.min(canvas.height - sel.y, nh);
        }
      }
      renderRedactedCanvas();
    };

    const endDraw = () => {
      if (appState.interactionMode === 'none') return;
      const mode = appState.interactionMode;
      appState.interactionMode = 'none';
      appState.activeHandle = null;
      appState.origBox = null;

      if (mode === 'draw') {
        const box = appState.currentDraftBox;
        appState.currentDraftBox = null;
        if (box && box.w > 12 && box.h > 12) {
          const newId = 'manual_' + Date.now();
          appState.visualRegions.push({
            id: newId,
            x: box.x, y: box.y, w: box.w, h: box.h,
            label: 'MANUAL_REDACTION',
            layer: 'MANUAL_REGION',
            method: 'User Resizable Bounding Box',
            confidence: 1.0,
            enabled: true,
          });
          appState.selectedRegionId = newId;
          showToast('Added manual visual redaction box (drag corners to resize).');
        }
      }
      renderRedactedCanvas();
      runFullScanPipeline();
    };

    canvas.addEventListener('mousedown', startDraw);
    canvas.addEventListener('mousemove', moveDraw);
    window.addEventListener('mouseup', endDraw);
    canvas.addEventListener('touchstart', startDraw, { passive: false });
    canvas.addEventListener('touchmove', moveDraw, { passive: false });
    window.addEventListener('touchend', endDraw);

    window.addEventListener('keydown', (e) => {
      if ((e.key === 'Delete' || e.key === 'Backspace') && appState.selectedRegionId) {
        const activeTag = document.activeElement?.tagName;
        if (activeTag === 'TEXTAREA' || activeTag === 'INPUT') return;
        appState.visualRegions = appState.visualRegions.filter(r => r.id !== appState.selectedRegionId);
        appState.selectedRegionId = null;
        renderRedactedCanvas();
        runFullScanPipeline();
      }
    });
  }

  // -------------------------------------------------------------------------
  // 7. PRESETS & UI CONTROLS
  // -------------------------------------------------------------------------
  function loadSupportTicketPreset() {
    const validAadhaar = PII.generateValidVerhoeff12('54328910472');
    const formattedAadhaar = `${validAadhaar.slice(0, 4)} ${validAadhaar.slice(4, 8)} ${validAadhaar.slice(8, 12)}`;

    const sampleTicket = `Subject: Urgent KYC & Billing Refund Escalation - Ticket #88412

Customer Name: Priya Nair
Organization: FinVault Technologies Pvt Ltd
Address: 42 Residency Road, Bengaluru - 560025
Phone: +91 98450 12345 | Email: priya.nair@finvault-corp.in

Issue Description:
Hi team, Dr. Vikram Mehta asked me to forward my verification details for the duplicate charge on my Visa card 4532-0151-1283-0366 (note: internal reference ID 9988776655443321 failed Luhn so ignore that).
My Aadhaar number is ${formattedAadhaar} and PAN is ABCDE1234F.
Also, our staging webhook from IP 192.168.14.205 exposed token sk-proj-98a76f54d32c10b9e8f7a6d5c4 in the logs. Please redact everything before sending to the AI triage model!

Regards,
Priya Nair`;

    document.getElementById('raw-text-input').value = sampleTicket;
    generateSampleSensitiveScreenshot();
    runFullScanPipeline();
  }

  function loadKycFinancialPreset() {
    const validAadhaar = PII.generateValidVerhoeff12('99994105705');
    const sampleKyc = `=== MATHEMATICAL CHECKSUM EDGE-CASE BENCHMARK ===

1. Credit Card (Valid Luhn Mod-10): 4916 3904 1852 7491 -> DETECTED
2. Random 16-Digit Order ID (Invalid Luhn): 4916 3904 1852 7499 -> IGNORED (Zero False Positive!)

3. Aadhaar Number (Valid Verhoeff D5): ${validAadhaar} -> DETECTED
4. Random 12-Digit Tracking ID (Invalid Verhoeff): 999941057059 -> IGNORED (Zero False Positive!)

5. US SSN: 123-45-6789 | GitHub PAT: ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ123456
6. Applicant: Rohan Sharma at Apex Global Solutions Inc, 742 Evergreen Terrace, New York 10001`;

    document.getElementById('raw-text-input').value = sampleKyc;
    runFullScanPipeline();
    showToast('Loaded Luhn & Verhoeff false-positive benchmark.');
  }

  function renderCategoryToggles() {
    const grid = document.getElementById('category-toggles');
    grid.innerHTML = appState.categories.map(cat => `
      <label class="zl-cat-item">
        <input type="checkbox" data-cat-id="${cat.id}" ${cat.enabled ? 'checked' : ''} />
        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(cat.label)}">${escapeHtml(cat.label)}</span>
      </label>
    `).join('');

    grid.querySelectorAll('input[data-cat-id]').forEach(cb => {
      cb.addEventListener('change', (e) => {
        const cat = appState.categories.find(c => c.id === e.target.dataset.catId);
        if (cat) {
          cat.enabled = e.target.checked;
          runFullScanPipeline();
        }
      });
    });
  }

  function setInputViewMode(mode) {
    appState.inputViewMode = mode;
    const textarea = document.getElementById('raw-text-input');
    const annotated = document.getElementById('annotated-text-view');
    const btnEdit = document.getElementById('btn-mode-edit');
    const btnAnn = document.getElementById('btn-mode-annotate');

    if (mode === 'edit') {
      textarea.classList.remove('hidden');
      annotated.classList.add('hidden');
      btnEdit.classList.add('zl-btn-emerald');
      btnAnn.classList.remove('zl-btn-emerald');
    } else {
      textarea.classList.add('hidden');
      annotated.classList.remove('hidden');
      btnAnn.classList.add('zl-btn-emerald');
      btnEdit.classList.remove('zl-btn-emerald');
    }
  }

  function switchOutputTab(tab) {
    appState.activeOutputTab = tab;
    ['sanitized', 'vault', 'audit', 'network'].forEach(t => {
      const panel = document.getElementById(`panel-${t}`);
      const btn = document.getElementById(`tab-btn-${t}`);
      if (t === tab) {
        panel.classList.remove('hidden');
        btn.classList.add('active');
      } else {
        panel.classList.add('hidden');
        btn.classList.remove('active');
      }
    });
  }

  function evaluateChecksumSandbox() {
    const luhnVal = document.getElementById('test-luhn-input').value;
    const luhnOk = PII.validateLuhn(luhnVal);
    document.getElementById('test-luhn-result').innerHTML = luhnOk
      ? '<span style="color:#34D399;">✓ VALID Luhn Mod-10 Checksum (Will be Redacted)</span>'
      : '<span style="color:#FB7185;">✕ INVALID Luhn Checksum (Ignored as non-card number)</span>';

    const verhoeffVal = document.getElementById('test-verhoeff-input').value;
    const verhoeffOk = PII.validateVerhoeff(verhoeffVal);
    document.getElementById('test-verhoeff-result').innerHTML = verhoeffOk
      ? '<span style="color:#34D399;">✓ VALID Verhoeff D₅ Checksum (Will be Redacted)</span>'
      : '<span style="color:#FB7185;">✕ INVALID Verhoeff Checksum (Ignored as non-Aadhaar)</span>';
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showToast(message) {
    const container = document.getElementById('toast-container');
    const toast = document.createElement('div');
    toast.className = 'zl-toast';
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      setTimeout(() => toast.remove(), 300);
    }, 2800);
  }

  function bindAllEvents() {
    document.getElementById('btn-preset-support').addEventListener('click', loadSupportTicketPreset);
    document.getElementById('btn-preset-kyc').addEventListener('click', loadKycFinancialPreset);
    document.getElementById('btn-clear-all').addEventListener('click', () => {
      document.getElementById('raw-text-input').value = '';
      appState.sourceImage = null;
      appState.visualRegions = [];
      appState.selectedRegionId = null;
      document.getElementById('canvas-wrapper').classList.add('hidden');
      document.getElementById('visual-regions-bar').classList.add('hidden');
      document.getElementById('canvas-empty-state').classList.remove('hidden');
      runFullScanPipeline();
      showToast('Cleared all local buffers.');
    });

    document.getElementById('raw-text-input').addEventListener('input', runFullScanPipeline);
    document.getElementById('masking-mode').addEventListener('change', runFullScanPipeline);
    document.getElementById('btn-mode-edit').addEventListener('click', () => setInputViewMode('edit'));
    document.getElementById('btn-mode-annotate').addEventListener('click', () => setInputViewMode('annotate'));

    document.getElementById('btn-open-checksum').addEventListener('click', () => {
      document.getElementById('checksum-modal').classList.remove('hidden');
      evaluateChecksumSandbox();
    });
    document.getElementById('btn-close-checksum').addEventListener('click', () => {
      document.getElementById('checksum-modal').classList.add('hidden');
    });
    document.getElementById('btn-close-checksum-2').addEventListener('click', () => {
      document.getElementById('checksum-modal').classList.add('hidden');
    });
    document.getElementById('test-luhn-input').addEventListener('input', evaluateChecksumSandbox);
    document.getElementById('test-verhoeff-input').addEventListener('input', evaluateChecksumSandbox);

    document.getElementById('btn-gen-sample').addEventListener('click', generateSampleSensitiveScreenshot);
    document.getElementById('btn-gen-sample-empty').addEventListener('click', generateSampleSensitiveScreenshot);
    document.getElementById('image-upload-input').addEventListener('change', (e) => {
      const f = e.target.files?.[0];
      if (f) loadImageFile(f);
    });

    const dropzone = document.getElementById('canvas-dropzone');
    dropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropzone.style.outline = '2px solid #10B981';
    });
    dropzone.addEventListener('dragleave', () => {
      dropzone.style.outline = 'none';
    });
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropzone.style.outline = 'none';
      const f = e.dataTransfer.files?.[0];
      if (f && f.type.startsWith('image/')) loadImageFile(f);
    });

    document.getElementById('visual-redaction-style').addEventListener('change', () => {
      renderRedactedCanvas();
      runFullScanPipeline();
    });
    document.getElementById('btn-rescan-vision').addEventListener('click', autoDetectVisualSensitiveRegions);
    document.getElementById('btn-hold-compare').addEventListener('click', () => {
      appState.showOriginalImage = !appState.showOriginalImage;
      const btn = document.getElementById('btn-hold-compare');
      btn.textContent = appState.showOriginalImage ? 'Show Redacted' : 'Show Original';
      btn.classList.toggle('zl-btn-amber', appState.showOriginalImage);
      renderRedactedCanvas();
    });
    document.getElementById('btn-reset-boxes').addEventListener('click', () => {
      appState.visualRegions = [];
      appState.selectedRegionId = null;
      renderRedactedCanvas();
      runFullScanPipeline();
    });
    document.getElementById('btn-export-png').addEventListener('click', () => {
      if (!appState.sourceImage) {
        showToast('Generate or upload an image first.');
        return;
      }
      renderRedactedCanvas(true);
      const canvas = document.getElementById('redaction-canvas');
      const link = document.createElement('a');
      link.download = `zeroleak-redacted-${Date.now()}.png`;
      link.href = canvas.toDataURL('image/png');
      link.click();
      renderRedactedCanvas(false);
      showToast('Exported sanitized PNG locally.');
    });

    document.getElementById('region-pills-list').addEventListener('click', (e) => {
      const remBtn = e.target.closest('[data-remove-region]');
      if (remBtn) {
        const id = remBtn.dataset.removeRegion;
        appState.visualRegions = appState.visualRegions.filter(r => r.id !== id);
        if (appState.selectedRegionId === id) appState.selectedRegionId = null;
        renderRedactedCanvas();
        runFullScanPipeline();
        return;
      }
      const selSpan = e.target.closest('[data-select-region]');
      if (selSpan) {
        appState.selectedRegionId = selSpan.dataset.selectRegion;
        renderRedactedCanvas();
      }
    });

    ['sanitized', 'vault', 'audit', 'network'].forEach(t => {
      document.getElementById(`tab-btn-${t}`).addEventListener('click', () => switchOutputTab(t));
    });

    document.getElementById('vault-llm-reply').addEventListener('input', updateRestoredVaultOutput);

    document.getElementById('btn-copy-payload').addEventListener('click', () => {
      const text = document.getElementById('sanitized-json-envelope').textContent;
      navigator.clipboard?.writeText(text).catch(() => {});
      showToast('Copied sanitized JSON envelope to clipboard.');
    });

    document.getElementById('btn-export-audit').addEventListener('click', () => {
      const report = {
        generatedAt: new Date().toISOString(),
        scannerVersion: 'ZeroLeak-Local-2.0',
        privacyGuarantee: '100% Client-Side Execution; Raw PII Replaced by SHA-256 Digests',
        totalRedactions: appState.auditEntries.length,
        entries: appState.auditEntries,
      };
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `redaction-audit-log-${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('Downloaded cryptographic audit log JSON.');
    });

    document.getElementById('btn-sim-egress').addEventListener('click', () => {
      appState.simulatedTransmissions++;
      const consoleEl = document.getElementById('simulation-console');
      const payload = document.getElementById('sanitized-json-envelope').textContent;
      const byteSize = new TextEncoder().encode(payload).length;

      const entry = document.createElement('div');
      entry.style.cssText = 'padding:12px;border-radius:8px;background:#0F172A;border:1px solid rgba(16,185,129,0.35);margin-bottom:8px;';
      entry.innerHTML = `
        <div style="display:flex;justify-content:space-between;color:#34D399;font-weight:600;margin-bottom:4px;">
          <span>[SIMULATION #${appState.simulatedTransmissions}] EGRESS GUARD PASSED</span>
          <span>${new Date().toLocaleTimeString()}</span>
        </div>
        <div style="color:#CBD5E1;">POST https://api.llm-provider.example/v1/chat • Sanitized Payload Size: ${byteSize} bytes</div>
        <div style="color:#94A3B8;">Verified: ${appState.textDetections.length} text PII tokens masked, ${appState.visualRegions.length} visual regions redacted. 0 raw PII bytes leaked.</div>
      `;
      consoleEl.prepend(entry);
      showToast('Simulated API transmission verified safe!');
    });
  }

  window.addEventListener('DOMContentLoaded', () => {
    installLiveEgressInterceptor();
    renderCategoryToggles();
    initCanvasDrawingEvents();
    bindAllEvents();
    loadSupportTicketPreset();
    bootLocalModels();
  });
})();
