/**
 * ZeroLeak // Content Script (DOM, SPA & File Upload/Drop/Paste Interception)
 * - Monitors <textarea>, <input>, and [contenteditable="true"] (React/Vue/ProseMirror/ChatGPT/Gemini)
 * - Floating Shadow-DOM badge with 1-click "Mask PII" (dispatches native setters + InputEvent/change)
 * - Intercepts <input type="file"> (attached & detached), Drag-and-Drop, and Clipboard Image Paste
 * - Uses MV3 Offscreen MediaPipe BlazeFace + Canvas CV + Interactive Manual Draw Canvas Modal
 * - Stores SHA-256 audit metadata in chrome.storage.local (never raw PII)
 */
(function () {
  'use strict';

  if (window.__zeroLeakContentLoaded) return;
  window.__zeroLeakContentLoaded = true;

  const DOMAIN = (typeof location !== 'undefined' && location.hostname) ? location.hostname : 'local';
  const MAX_AUDIT_ENTRIES = 250;

  const DEFAULT_PHOTO_MASK_PREFS = {
    FACE: true,
    SCANNER: true,
    PERSON: true,
    ADDRESS: true,
    ORG: true,
    ID: true,
    CARD: true,
    CONTACT_SECRET: true,
    DOB_BANK: true,
    MANUAL: true,
  };

  const PHOTO_MASK_CATEGORIES = [
    { key: 'FACE', label: 'Faces & Biometrics' },
    { key: 'SCANNER', label: 'QR / Barcode Scanners' },
    { key: 'PERSON', label: 'Person Names' },
    { key: 'ADDRESS', label: 'Addresses & Locations' },
    { key: 'ORG', label: 'Organization Names' },
    { key: 'ID', label: 'Aadhaar / PAN / SSN / IDs' },
    { key: 'CARD', label: 'Credit / Debit Cards' },
    { key: 'CONTACT_SECRET', label: 'Email / Phone / API Keys' },
    { key: 'DOB_BANK', label: 'DOB / Expiry / Bank' },
    { key: 'MANUAL', label: 'Manual Drawn Boxes' },
  ];

  function classifyRegionCategory(region) {
    const lbl = String(region?.label || '').toUpperCase();
    if (lbl.includes('MANUAL')) return 'MANUAL';
    if (lbl.includes('FACE')) return 'FACE';
    if (lbl.includes('QR') || lbl.includes('BARCODE') || lbl.includes('SCANNER')) return 'SCANNER';
    if (lbl.includes('NER_PERSON') || lbl.includes('PERSON')) return 'PERSON';
    if (lbl.includes('NER_LOCATION') || lbl.includes('LOCATION') || lbl.includes('ADDRESS')) return 'ADDRESS';
    if (lbl.includes('NER_ORG') || lbl.includes('ORG')) return 'ORG';
    if (lbl.includes('CREDIT_CARD') || lbl.includes('CARD')) return 'CARD';
    if (lbl.includes('AADHAAR') || lbl.includes('PAN') || lbl.includes('SSN') || lbl.includes('ID_NUMBER')) return 'ID';
    if (lbl.includes('EMAIL') || lbl.includes('PHONE') || lbl.includes('API_KEY') || lbl.includes('IP_ADDRESS')) return 'CONTACT_SECRET';
    if (lbl.includes('DOB') || lbl.includes('EXPIRY') || lbl.includes('BANK')) return 'DOB_BANK';
    return 'ID';
  }

  let settings = {
    disabledDomains: {},
    siteProfiles: {},
    customWatchlist: [],
    redactionStyle: 'pixelate',
    maskMode: 'token',
    autoRedactImages: false,
    photoMaskPrefs: { ...DEFAULT_PHOTO_MASK_PREFS },
  };

  function getEffectiveProfile() {
    const override = settings.siteProfiles && settings.siteProfiles[DOMAIN];
    const profileId = (override && override !== 'AUTO')
      ? override
      : (window.ZeroLeakCore?.detectSiteProfile ? window.ZeroLeakCore.detectSiteProfile(DOMAIN) : 'STANDARD');
    return window.ZeroLeakCore?.getProfileConfig
      ? window.ZeroLeakCore.getProfileConfig(profileId)
      : { id: 'STANDARD', label: 'Standard Guard', maskMode: settings.maskMode, enabledCategories: null };
  }

  function updatePageRiskStorage(risk) {
    if (typeof chrome === 'undefined' || !chrome.storage?.local) return;
    const prof = getEffectiveProfile();
    chrome.storage.local.set({
      lastPageRisk: {
        domain: DOMAIN,
        score: risk?.score ?? 0,
        level: risk?.level ?? 'SAFE',
        count: risk?.count ?? 0,
        profileId: prof.id,
        profileLabel: prof.label,
      },
    });
  }

  let activeInputEl = null;
  let tooltipHost = null;
  let tooltipShadow = null;
  let modalHost = null;

  const bypassedInputs = new WeakSet();
  const bypassedDrops = new WeakSet();
  const bypassedPastes = new WeakSet();

  // -------------------------------------------------------------------------
  // 1. CHROME.STORAGE.LOCAL SYNC & AUDIT LOGGER
  // -------------------------------------------------------------------------
  function isSiteEnabled() {
    return !Boolean(settings.disabledDomains && settings.disabledDomains[DOMAIN]);
  }

  function loadSettings() {
    if (typeof chrome === 'undefined' || !chrome.storage?.local) return;
    chrome.storage.local.get(
      {
        disabledDomains: {},
        siteProfiles: {},
        customWatchlist: [],
        redactionStyle: 'pixelate',
        maskMode: 'token',
        autoRedactImages: false,
        photoMaskPrefs: { ...DEFAULT_PHOTO_MASK_PREFS },
      },
      (res) => {
        settings = {
          ...settings,
          ...res,
          siteProfiles: res.siteProfiles || {},
          customWatchlist: Array.isArray(res.customWatchlist) ? res.customWatchlist : [],
          photoMaskPrefs: { ...DEFAULT_PHOTO_MASK_PREFS, ...(res.photoMaskPrefs || {}) },
        };
        updatePageRiskStorage({ score: 0, level: 'SAFE', count: 0 });
        if (!isSiteEnabled()) hideFloatingTooltip();
        else setTimeout(scanPageForHiddenPromptInjections, 600);
      }
    );

    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local') return;
      let shouldRescan = false;
      if (changes.disabledDomains) { settings.disabledDomains = changes.disabledDomains.newValue || {}; shouldRescan = true; }
      if (changes.siteProfiles) { settings.siteProfiles = changes.siteProfiles.newValue || {}; shouldRescan = true; }
      if (changes.customWatchlist) { settings.customWatchlist = Array.isArray(changes.customWatchlist.newValue) ? changes.customWatchlist.newValue : []; shouldRescan = true; }
      if (changes.redactionStyle) settings.redactionStyle = changes.redactionStyle.newValue || 'pixelate';
      if (changes.maskMode) { settings.maskMode = changes.maskMode.newValue || 'token'; shouldRescan = true; }
      if (changes.autoRedactImages) settings.autoRedactImages = Boolean(changes.autoRedactImages.newValue);
      if (changes.photoMaskPrefs) {
        settings.photoMaskPrefs = { ...DEFAULT_PHOTO_MASK_PREFS, ...(changes.photoMaskPrefs.newValue || {}) };
      }
      if (!isSiteEnabled()) {
        hideFloatingTooltip();
      } else if (shouldRescan && activeInputEl) {
        scanInputElement(activeInputEl);
      }
    });
  }

  function saveAuditEntries(newEntries) {
    if (!newEntries || newEntries.length === 0) return;
    if (typeof chrome === 'undefined' || !chrome.storage?.local) return;

    chrome.storage.local.get({ auditLog: [], totalBlocked: 0 }, (res) => {
      const existing = Array.isArray(res.auditLog) ? res.auditLog : [];
      const updatedLog = [...newEntries, ...existing].slice(0, MAX_AUDIT_ENTRIES);
      const totalBlocked = (Number(res.totalBlocked) || 0) + newEntries.length;
      chrome.storage.local.set({ auditLog: updatedLog, totalBlocked });
    });
  }

  // -------------------------------------------------------------------------
  // 2. FLOATING TOOLTIP UI (ISOLATED SHADOW DOM)
  // -------------------------------------------------------------------------
  function ensureTooltip() {
    if (tooltipHost) return;
    tooltipHost = document.createElement('div');
    tooltipHost.id = 'zeroleak-floating-tooltip';
    tooltipHost.style.cssText = 'position:fixed;z-index:2147483646;display:none;pointer-events:auto;';
    tooltipShadow = tooltipHost.attachShadow({ mode: 'open' });

    tooltipShadow.innerHTML = `
      <style>
        .zl-pill {
          display: flex;
          align-items: center;
          gap: 8px;
          background: #0B0F19;
          color: #E2E8F0;
          border: 1px solid rgba(244, 63, 94, 0.75);
          border-radius: 10px;
          padding: 6px 10px;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          font-size: 12px;
          box-shadow: 0 12px 28px rgba(0, 0, 0, 0.55);
          backdrop-filter: blur(8px);
        }
        .zl-pill.safe { border-color: rgba(16, 185, 129, 0.65); }
        .zl-brand { font-weight: 700; color: #34D399; white-space: nowrap; }
        .zl-info { font-family: ui-monospace, monospace; font-size: 11px; color: #FDA4AF; max-width: 240px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .zl-pill.safe .zl-info { color: #6EE7B7; }
        .zl-btn {
          background: #059669; color: #FFFFFF; border: none; border-radius: 6px;
          padding: 4px 10px; font-size: 11px; font-weight: 600; cursor: pointer; white-space: nowrap;
        }
        .zl-btn:hover { background: #10B981; }
        .zl-close { background: transparent; color: #94A3B8; border: none; font-size: 13px; cursor: pointer; padding: 0 2px; }
        .zl-close:hover { color: #FFF; }
      </style>
      <div id="zl-pill" class="zl-pill">
        <span class="zl-brand">🛡️ ZeroLeak</span>
        <span id="zl-info" class="zl-info"></span>
        <button id="zl-mask-btn" type="button" class="zl-btn">Mask PII</button>
        <button id="zl-dismiss-btn" type="button" class="zl-close" title="Dismiss">✕</button>
      </div>
    `;

    tooltipShadow.getElementById('zl-mask-btn').addEventListener('mousedown', (e) => {
      e.preventDefault();
    });
    tooltipShadow.getElementById('zl-mask-btn').addEventListener('click', () => {
      if (activeInputEl) applyMaskToActiveInput(activeInputEl);
    });
    tooltipShadow.getElementById('zl-dismiss-btn').addEventListener('click', () => {
      hideFloatingTooltip();
    });

    (document.body || document.documentElement).appendChild(tooltipHost);
  }

  function positionTooltipNear(el) {
    if (!tooltipHost || !el || !el.isConnected) return;
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) return;

    const top = Math.max(8, Math.min(window.innerHeight - 46, rect.top - 40));
    const left = Math.max(8, Math.min(window.innerWidth - 360, rect.right - 340));
    tooltipHost.style.top = `${Math.round(top)}px`;
    tooltipHost.style.left = `${Math.round(Math.max(rect.left, left))}px`;
  }

  function showFloatingTooltip(el, scanResult) {
    ensureTooltip();
    const pill = tooltipShadow.getElementById('zl-pill');
    const info = tooltipShadow.getElementById('zl-info');
    const btn = tooltipShadow.getElementById('zl-mask-btn');

    const counts = {};
    for (const d of scanResult.detections) {
      counts[d.type] = (counts[d.type] || 0) + 1;
    }
    const summary = Object.entries(counts)
      .slice(0, 3)
      .map(([k, v]) => (v > 1 ? `${v}×${k}` : k))
      .join(', ');

    const riskScore = scanResult.risk?.score ?? 0;
    const riskLevel = scanResult.risk?.level || 'HIGH';
    const prof = getEffectiveProfile();

    pill.classList.remove('safe');
    info.textContent = `Risk ${riskScore}/100 ${riskLevel} • ${scanResult.detections.length} (${summary}) [${prof.id}]`;
    btn.style.display = 'inline-block';
    tooltipHost.style.display = 'block';
    positionTooltipNear(el);
    updatePageRiskStorage(scanResult.risk);
  }

  function showMaskedConfirmation(el, count) {
    ensureTooltip();
    const pill = tooltipShadow.getElementById('zl-pill');
    const info = tooltipShadow.getElementById('zl-info');
    const btn = tooltipShadow.getElementById('zl-mask-btn');

    pill.classList.add('safe');
    info.textContent = `Risk 0/100 SAFE • ✓ Masked ${count} item(s)`;
    btn.style.display = 'none';
    tooltipHost.style.display = 'block';
    positionTooltipNear(el);
    updatePageRiskStorage({ score: 0, level: 'SAFE', count: 0 });

    setTimeout(() => {
      if (pill.classList.contains('safe')) hideFloatingTooltip();
    }, 2200);
  }

  function hideFloatingTooltip() {
    if (tooltipHost) tooltipHost.style.display = 'none';
  }

  // -------------------------------------------------------------------------
  // 3. TEXT INPUT MONITORING & IN-PLACE REACT/VUE/SPA MASKING
  // -------------------------------------------------------------------------
  const ALLOWED_INPUT_TYPES = new Set(['', 'text', 'search', 'email', 'url', 'tel']);

  function isMonitorableInput(el) {
    if (!el || el.nodeType !== 1) return false;
    if (el.closest('#zeroleak-floating-tooltip, #zeroleak-image-modal')) return false;

    const tag = el.tagName;
    if (tag === 'TEXTAREA') return !el.readOnly && !el.disabled;
    if (tag === 'INPUT') {
      const t = (el.getAttribute('type') || '').toLowerCase();
      return ALLOWED_INPUT_TYPES.has(t) && !el.readOnly && !el.disabled;
    }
    if (el.isContentEditable || el.getAttribute('contenteditable') === 'true') {
      return true;
    }
    return false;
  }

  function getElementText(el) {
    if (!el) return '';
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') return el.value || '';
    return el.innerText || el.textContent || '';
  }

  function setElementTextReactSafe(el, newText) {
    if (!el) return;
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      const proto = el.tagName === 'TEXTAREA'
        ? HTMLTextAreaElement.prototype
        : HTMLInputElement.prototype;
      const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
      const prevVal = el.value;

      if (descriptor && typeof descriptor.set === 'function') {
        descriptor.set.call(el, newText);
      } else {
        el.value = newText;
      }

      if (el._valueTracker && typeof el._valueTracker.setValue === 'function') {
        el._valueTracker.setValue(prevVal);
      }

      el.dispatchEvent(new InputEvent('input', {
        bubbles: true,
        cancelable: true,
        inputType: 'insertReplacementText',
        data: newText,
      }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
    } else {
      el.focus();
      const selection = window.getSelection();
      if (selection) {
        const range = document.createRange();
        range.selectNodeContents(el);
        selection.removeAllRanges();
        selection.addRange(range);
      }

      let execOk = false;
      try {
        execOk = document.execCommand('insertText', false, newText);
      } catch (e) {
        execOk = false;
      }

      if (!execOk || getElementText(el).trim() !== newText.trim()) {
        el.innerText = newText;
        el.dispatchEvent(new InputEvent('input', {
          bubbles: true,
          cancelable: true,
          inputType: 'insertText',
          data: newText,
        }));
      }
      el.dispatchEvent(new Event('change', { bubbles: true }));
    }
  }

  function scanInputElement(el) {
    if (!isSiteEnabled() || !isMonitorableInput(el)) return;
    activeInputEl = el;
    const text = getElementText(el);
    if (!text || text.trim().length < 4) {
      hideFloatingTooltip();
      updatePageRiskStorage({ score: 0, level: 'SAFE', count: 0 });
      return;
    }

    const prof = getEffectiveProfile();
    const effectiveMode = prof.id === 'AI_CHAT' && settings.maskMode === 'token' ? 'smart' : settings.maskMode;
    const res = window.ZeroLeakScanTextSync(text, {
      maskMode: effectiveMode,
      enabledCategories: prof.enabledCategories,
      customTerms: settings.customWatchlist,
    });
    if (res.hasPII) {
      showFloatingTooltip(el, res);
    } else {
      hideFloatingTooltip();
      updatePageRiskStorage({ score: 0, level: 'SAFE', count: 0 });
    }
  }

  async function applyMaskToActiveInput(el) {
    if (!el || !isSiteEnabled()) return;
    const text = getElementText(el);
    const prof = getEffectiveProfile();
    const effectiveMode = prof.id === 'AI_CHAT' && settings.maskMode === 'token' ? 'smart' : settings.maskMode;
    const res = await window.ZeroLeakScanText(text, {
      maskMode: effectiveMode,
      domain: DOMAIN,
      enabledCategories: prof.enabledCategories,
      customTerms: settings.customWatchlist,
    });
    if (!res.hasPII) {
      hideFloatingTooltip();
      return;
    }

    setElementTextReactSafe(el, res.sanitizedText);
    saveAuditEntries(res.auditEntries);
    showMaskedConfirmation(el, res.detections.length);
  }

  // -------------------------------------------------------------------------
  // 3B. HIDDEN PROMPT-INJECTION & INVISIBLE TEXT DETECTOR
  // -------------------------------------------------------------------------
  function scanPageForHiddenPromptInjections() {
    if (!isSiteEnabled() || !document.body || !window.ZeroLeakScanTextSync) return [];
    const hiddenHits = [];
    const nodes = document.body.querySelectorAll('p, span, div, pre, code, li, hidden, [aria-hidden="true"]');
    const limit = Math.min(nodes.length, 350);
    for (let i = 0; i < limit; i++) {
      const el = nodes[i];
      if (!el || el.id?.startsWith('zeroleak-')) continue;
      const txt = (el.textContent || '').trim();
      if (txt.length < 18 || txt.length > 2000) continue;
      const cs = window.getComputedStyle(el);
      const isHidden = cs.display === 'none' ||
        cs.visibility === 'hidden' ||
        parseFloat(cs.opacity) === 0 ||
        parseFloat(cs.fontSize) <= 1 ||
        (cs.color && cs.backgroundColor && cs.color === cs.backgroundColor && cs.backgroundColor !== 'rgba(0, 0, 0, 0)');
      if (!isHidden) continue;

      const res = window.ZeroLeakScanTextSync(txt, { enabledCategories: ['PROMPT_INJECTION'] });
      if (res.hasPII) {
        hiddenHits.push({ element: el, detections: res.detections });
      }
    }

    if (hiddenHits.length > 0 && !document.getElementById('zeroleak-injection-banner')) {
      const banner = document.createElement('div');
      banner.id = 'zeroleak-injection-banner';
      banner.style.cssText = 'position:fixed;bottom:14px;right:14px;z-index:2147483645;background:#4C0519;color:#FFE4E6;border:1px solid #F43F5E;border-radius:10px;padding:8px 12px;font-family:system-ui,sans-serif;font-size:12px;box-shadow:0 12px 28px rgba(0,0,0,0.5);display:flex;align-items:center;gap:8px;';
      banner.innerHTML = `<span>⚠️ <strong>ZeroLeak Shield:</strong> ${hiddenHits.length} hidden prompt-injection block(s) detected on page</span><button type="button" style="background:none;border:none;color:#FDA4AF;cursor:pointer;font-weight:700;">✕</button>`;
      banner.querySelector('button').addEventListener('click', () => banner.remove());
      document.body.appendChild(banner);
    }
    return hiddenHits;
  }

  let scanDebounceTimer = null;
  document.addEventListener('focusin', (e) => {
    if (isMonitorableInput(e.target)) scanInputElement(e.target);
  }, true);

  document.addEventListener('input', (e) => {
    if (!isMonitorableInput(e.target)) return;
    const len = getElementText(e.target).length;
    if (len < 800) {
      scanInputElement(e.target);
    } else {
      clearTimeout(scanDebounceTimer);
      scanDebounceTimer = setTimeout(() => scanInputElement(e.target), 100);
    }
  }, true);

  let scanningToastEl = null;
  function showScanningToast(msg = 'ZeroLeak: Scanning locally (Face + OCR + PII)...') {
    if (scanningToastEl) scanningToastEl.remove();
    scanningToastEl = document.createElement('div');
    scanningToastEl.id = 'zeroleak-scanning-toast';
    scanningToastEl.style.cssText = 'position:fixed;bottom:18px;right:18px;z-index:2147483647;background:#0F172A;color:#E2E8F0;border:1px solid #10B981;border-radius:10px;padding:10px 14px;font-family:system-ui,sans-serif;font-size:12px;font-weight:600;box-shadow:0 12px 30px rgba(0,0,0,0.55);display:flex;align-items:center;gap:8px;';
    scanningToastEl.innerHTML = `<span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:#10B981;box-shadow:0 0 8px #10B981;"></span><span>${msg}</span>`;
    (document.body || document.documentElement).appendChild(scanningToastEl);
  }
  function hideScanningToast() {
    if (scanningToastEl) { scanningToastEl.remove(); scanningToastEl = null; }
  }

  window.addEventListener('scroll', () => {
    if (activeInputEl && tooltipHost && tooltipHost.style.display === 'block') {
      positionTooltipNear(activeInputEl);
    }
  }, true);
  window.addEventListener('resize', () => {
    if (activeInputEl && tooltipHost && tooltipHost.style.display === 'block') {
      positionTooltipNear(activeInputEl);
    }
  });

  // -------------------------------------------------------------------------
  // 4. OFFSCREEN MEDIAPIPE FACE DETECTION + INTERACTIVE MANUAL CANVAS MODAL
  // -------------------------------------------------------------------------
  async function detectViaOffscreenMediaPipe(dataUrl) {
    if (typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) return [];
    return new Promise((resolve) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) { settled = true; resolve([]); }
      }, 12000);

      try {
        chrome.runtime.sendMessage({
          type: 'ZEROLEAK_DETECT_IMAGE',
          dataUrl,
          customWatchlist: settings.customWatchlist,
        }, (resp) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (chrome.runtime.lastError || !resp || !resp.ok) {
            resolve([]);
          } else {
            resolve(Array.isArray(resp.regions) ? resp.regions : []);
          }
        });
      } catch (e) {
        if (!settled) { settled = true; clearTimeout(timer); resolve([]); }
      }
    });
  }

  async function scanSingleImageFile(file) {
    const { originalDataUrl } = await window.ZeroLeakCore.loadFileAsCanvas(file);
    const mpRegions = await detectViaOffscreenMediaPipe(originalDataUrl);
    return window.ZeroLeakRedactImageFile(file, {
      style: settings.redactionStyle,
      domain: DOMAIN,
      externalRegions: mpRegions,
    });
  }

  function readFileAsDataUrl(file) {
    return new Promise((resolve, reject) => {
      const fr = new FileReader();
      fr.onerror = () => reject(new Error('Failed to read file'));
      fr.onload = () => resolve(String(fr.result || ''));
      fr.readAsDataURL(file);
    });
  }

  async function detectPdfViaOffscreen(file) {
    if (typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) {
      return { ok: false, pages: [], error: 'chrome.runtime unavailable' };
    }
    const dataUrl = await readFileAsDataUrl(file);
    return new Promise((resolve) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) { settled = true; resolve({ ok: false, pages: [], error: 'PDF scan timed out' }); }
      }, 30000);
      try {
        chrome.runtime.sendMessage({
          type: 'ZEROLEAK_DETECT_PDF',
          dataUrl,
          customWatchlist: settings.customWatchlist,
        }, (resp) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (chrome.runtime.lastError) {
            resolve({ ok: false, pages: [], error: chrome.runtime.lastError.message });
          } else {
            resolve(resp && resp.ok ? resp : { ok: false, pages: [], error: resp?.error || 'Offscreen PDF error' });
          }
        });
      } catch (e) {
        if (!settled) { settled = true; clearTimeout(timer); resolve({ ok: false, pages: [], error: e.message }); }
      }
    });
  }

  async function buildRedactedPdfViaOffscreen(pages, style, origFile) {
    const resp = await new Promise((resolve) => {
      chrome.runtime.sendMessage({
        type: 'ZEROLEAK_BUILD_PDF',
        pages: pages.map(p => ({ previewDataUrl: p.previewDataUrl, regions: p.activeRegions })),
        style,
      }, (r) => resolve(r || { ok: false }));
    });
    if (!resp.ok || !resp.pdfDataUrl) {
      return { changed: false, redactedFile: origFile, auditEntries: [] };
    }
    const b64 = resp.pdfDataUrl.split(',')[1] || '';
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const outName = origFile.name.replace(/(\.pdf)?$/i, '-zeroleak-redacted.pdf');
    const redactedFile = new File([bytes], outName, { type: 'application/pdf', lastModified: Date.now() });

    const ts = new Date().toISOString();
    const auditEntries = [];
    for (const pg of pages) {
      for (const r of (pg.activeRegions || [])) {
        const digest = await window.ZeroLeakCore.sha256Hex(`${origFile.name}:p${pg.pageNum}:${r.label}:${r.x},${r.y}`);
        auditEntries.push({
          timestamp: ts,
          domain: DOMAIN,
          modality: 'PDF_PAGE_' + pg.pageNum,
          entityType: r.label || 'PDF_REDACTION',
          detectorLayer: r.layer || 'PDF_REDACTOR',
          validationMethod: r.method || 'Flattened PDF Redaction',
          location: `p.${pg.pageNum} [${r.x},${r.y},${r.w}x${r.h}]`,
          confidence: Number((r.confidence || 0.92).toFixed(2)),
          replacementToken: `[${style.toUpperCase()}]`,
          rawValueSha256: digest,
        });
      }
    }
    return { changed: auditEntries.length > 0, redactedFile, auditEntries };
  }

  async function processFileList(files) {
    const finalFiles = [];
    let firstImageResult = null;
    let firstImageFile = null;
    let firstTextResult = null;
    let firstTextFile = null;
    let firstPdfResult = null;
    let firstPdfFile = null;
    const prof = getEffectiveProfile();
    const effectiveMode = prof.id === 'AI_CHAT' && settings.maskMode === 'token' ? 'smart' : settings.maskMode;

    for (const file of Array.from(files)) {
      if (file.type && file.type.startsWith('image/')) {
        const res = await scanSingleImageFile(file);
        if (!firstImageResult) {
          firstImageResult = res;
          firstImageFile = file;
        }
        finalFiles.push({ original: file, kind: 'image', result: res });
      } else if (window.ZeroLeakCore?.isPdfFile?.(file)) {
        const pdfData = await detectPdfViaOffscreen(file);
        if (pdfData.ok && pdfData.pages?.length > 0) {
          const pagesWithCats = pdfData.pages.map(pg => ({
            ...pg,
            regions: (pg.regions || []).map(r => ({ ...r, category: classifyRegionCategory(r) })),
          }));
          const res = { ...pdfData, pages: pagesWithCats };
          if (!firstPdfResult) {
            firstPdfResult = res;
            firstPdfFile = file;
          }
          finalFiles.push({ original: file, kind: 'pdf', result: res });
        } else {
          console.warn('[ZeroLeak PDF] Detection failed:', pdfData?.error || 'unknown error');
          showScanningToast('ZeroLeak PDF: ' + (pdfData?.error || 'Could not parse PDF'));
          setTimeout(hideScanningToast, 3500);
          finalFiles.push({ original: file, kind: 'other', result: null });
        }
      } else if (window.ZeroLeakCore?.isSanitizableTextFile?.(file) && window.ZeroLeakRedactTextFile) {
        const res = await window.ZeroLeakRedactTextFile(file, {
          maskMode: effectiveMode,
          domain: DOMAIN,
          enabledCategories: prof.enabledCategories,
          customTerms: settings.customWatchlist,
        });
        if (!firstTextResult && res.changed) {
          firstTextResult = res;
          firstTextFile = file;
        }
        finalFiles.push({ original: file, kind: 'text', result: res });
      } else {
        finalFiles.push({ original: file, kind: 'other', result: null });
      }
    }

    return { finalFiles, firstImageResult, firstImageFile, firstTextResult, firstTextFile, firstPdfResult, firstPdfFile };
  }

  function showPdfRedactionModal(file, pdfData, onDecision) {
    if (modalHost) modalHost.remove();
    modalHost = document.createElement('div');
    modalHost.id = 'zeroleak-pdf-modal';
    modalHost.style.cssText = 'position:fixed;inset:0;z-index:2147483647;';
    const shadow = modalHost.attachShadow({ mode: 'open' });

    const pages = pdfData.pages;
    let currentPageIdx = 0;
    let prefs = { ...DEFAULT_PHOTO_MASK_PREFS, ...(settings.photoMaskPrefs || {}) };
    let currentStyle = settings.redactionStyle || 'blackout';
    let showingOriginal = false;
    let isDrawing = false;
    let dragStart = null;
    let draftBox = null;
    const pageImgCache = new Map();

    const getPageActiveRegions = (pg) => (pg.regions || []).filter(r => prefs[r.category] !== false);
    const getAllActiveRegions = () => pages.flatMap(pg => getPageActiveRegions(pg));

    shadow.innerHTML = `
      <style>
        * { box-sizing: border-box; }
        .backdrop { position: fixed; inset: 0; background: rgba(2,6,23,0.82); backdrop-filter: blur(8px); display: flex; align-items: center; justify-content: center; padding: 16px; font-family: Inter, system-ui, sans-serif; }
        .card { background: #0F172A; color: #E2E8F0; border: 1px solid #1E293B; border-radius: 16px; max-width: min(940px, 96vw); width: 100%; overflow: hidden; box-shadow: 0 28px 70px rgba(0,0,0,0.75); display: flex; flex-direction: column; max-height: 92vh; }
        .hdr { padding: 14px 20px; background: #0B1120; border-bottom: 1px solid #1E293B; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
        .hdr h3 { margin: 0; font-size: 15px; font-weight: 600; color: #F8FAFC; }
        .hdr-sub { font-size: 11px; color: #64748B; }
        .badge { font-family: ui-monospace, monospace; font-size: 11px; font-weight: 600; padding: 4px 10px; border-radius: 999px; background: rgba(16,185,129,0.12); color: #34D399; border: 1px solid rgba(16,185,129,0.3); }
        .main-grid { display: grid; grid-template-columns: 270px 1fr; flex: 1; min-height: 0; overflow: hidden; }
        @media (max-width: 760px) { .main-grid { grid-template-columns: 1fr; overflow-y: auto; } }
        .sidebar { background: #0B1120; border-right: 1px solid #1E293B; padding: 14px 16px; display: flex; flex-direction: column; gap: 10px; overflow-y: auto; }
        .side-hdr { display: flex; align-items: center; justify-content: space-between; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #94A3B8; }
        .link-btn { background: none; border: none; color: #38BDF8; font-size: 11px; font-weight: 600; cursor: pointer; padding: 0; }
        .cat-list { display: flex; flex-direction: column; gap: 6px; }
        .cat-item { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 7px 10px; border-radius: 8px; border: 1px solid #1E293B; background: #111827; cursor: pointer; font-size: 12px; color: #E2E8F0; user-select: none; }
        .cat-left { display: flex; align-items: center; gap: 8px; min-width: 0; }
        .cat-left input { accent-color: #10B981; margin: 0; }
        .cat-count { font-family: ui-monospace, monospace; font-size: 10px; font-weight: 600; padding: 1px 6px; border-radius: 999px; background: #1E293B; color: #94A3B8; }
        .cat-count.has-hits { background: rgba(16,185,129,0.16); color: #34D399; }
        .workspace { padding: 14px 18px; display: flex; flex-direction: column; gap: 10px; overflow-y: auto; }
        .toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; }
        .tool-group { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
        .preview-wrap { background: #020617; border: 1px solid #1E293B; border-radius: 10px; padding: 10px; display: flex; justify-content: center; align-items: center; flex: 1; min-height: 240px; max-height: 410px; overflow: auto; }
        canvas { max-width: 100%; max-height: 385px; height: auto; border-radius: 6px; cursor: crosshair; touch-action: none; }
        select, button.tool-btn { font-size: 12px; border-radius: 8px; padding: 6px 10px; cursor: pointer; border: 1px solid #334155; background: #1E293B; color: #E2E8F0; font-weight: 500; }
        .footer { padding: 12px 20px; background: #0B1120; border-top: 1px solid #1E293B; display: flex; justify-content: space-between; gap: 10px; }
        .btn-primary { background: #059669; border: 1px solid #10B981; color: #FFF; font-weight: 600; font-size: 13px; padding: 8px 16px; border-radius: 8px; cursor: pointer; }
        .btn-warn { background: rgba(159,18,57,0.22); border: 1px solid rgba(244,63,94,0.4); color: #FDA4AF; font-size: 12px; padding: 7px 12px; border-radius: 8px; cursor: pointer; }
      </style>
      <div class="backdrop">
        <div class="card">
          <div class="hdr">
            <div>
              <h3>📑 ZeroLeak Multi-Page PDF Redactor</h3>
              <div class="hdr-sub" id="zl-pdf-info"></div>
            </div>
            <span class="badge" id="zl-pdf-badge"></span>
          </div>
          <div class="main-grid">
            <aside class="sidebar">
              <div class="side-hdr">
                <span>Masking Categories</span>
                <div style="display:flex;gap:8px;">
                  <button type="button" id="zl-pdf-all" class="link-btn">All</button>
                  <button type="button" id="zl-pdf-none" class="link-btn">None</button>
                </div>
              </div>
              <div id="zl-pdf-cats" class="cat-list"></div>
            </aside>
            <section class="workspace">
              <div class="toolbar">
                <div class="tool-group">
                  <button type="button" id="zl-pdf-prev" class="tool-btn">◀ Prev</button>
                  <span id="zl-pdf-page-lbl" style="font-size:12px;font-weight:600;color:#E2E8F0;"></span>
                  <button type="button" id="zl-pdf-next" class="tool-btn">Next ▶</button>
                </div>
                <div class="tool-group">
                  <select id="zl-pdf-style">
                    <option value="blackout">Blackout (Recommended)</option>
                    <option value="pixelate">Pixelate</option>
                    <option value="blur">Blur</option>
                  </select>
                  <button type="button" id="zl-pdf-undo" class="tool-btn">Undo Box</button>
                  <button type="button" id="zl-pdf-orig-tog" class="tool-btn">Show Original</button>
                </div>
              </div>
              <div id="zl-pdf-thumbs" style="display:flex;gap:8px;overflow-x:auto;padding:4px 2px;"></div>
              <div class="preview-wrap">
                <canvas id="zl-pdf-canvas"></canvas>
              </div>
            </section>
          </div>
          <div class="footer">
            <button type="button" id="zl-pdf-use-orig" class="btn-warn">Upload Original PDF (Unredacted)</button>
            <button type="button" id="zl-pdf-apply" class="btn-primary">✓ Mask Selected &amp; Insert Flattened PDF</button>
          </div>
        </div>
      </div>
    `;

    const canvas = shadow.getElementById('zl-pdf-canvas');
    const ctx = canvas.getContext('2d');
    const infoEl = shadow.getElementById('zl-pdf-info');
    const badgeEl = shadow.getElementById('zl-pdf-badge');
    const pageLbl = shadow.getElementById('zl-pdf-page-lbl');
    const styleSel = shadow.getElementById('zl-pdf-style');
    const thumbsEl = shadow.getElementById('zl-pdf-thumbs');
    const catEl = shadow.getElementById('zl-pdf-cats');
    const origBtn = shadow.getElementById('zl-pdf-orig-tog');
    styleSel.value = currentStyle;

    function renderThumbs() {
      if (!thumbsEl) return;
      thumbsEl.innerHTML = pages.map((pg, idx) => {
        const active = idx === currentPageIdx;
        const cnt = getPageActiveRegions(pg).length;
        return `<button type="button" data-pg-idx="${idx}" style="flex:0 0 auto;display:flex;flex-direction:column;align-items:center;gap:3px;padding:4px;border-radius:7px;cursor:pointer;background:${active ? 'rgba(16,185,129,0.16)' : '#0B1120'};border:2px solid ${active ? '#10B981' : '#1E293B'};"><img src="${pg.previewDataUrl}" style="width:52px;height:66px;object-fit:cover;border-radius:4px;background:#fff;" /><span style="font-family:ui-monospace,monospace;font-size:10px;color:${active ? '#34D399' : '#94A3B8'};">P${pg.pageNum} (${cnt})</span></button>`;
      }).join('');
      thumbsEl.querySelectorAll('button[data-pg-idx]').forEach((b) => {
        b.addEventListener('click', () => { currentPageIdx = Number(b.dataset.pgIdx); drawPage(); });
      });
    }

    function renderCats() {
      const counts = {};
      for (const pg of pages) {
        for (const r of (pg.regions || [])) counts[r.category] = (counts[r.category] || 0) + 1;
      }
      catEl.innerHTML = PHOTO_MASK_CATEGORIES.map((cat) => {
        const cnt = counts[cat.key] || 0;
        const checked = prefs[cat.key] !== false ? 'checked' : '';
        return `<label class="cat-item"><span class="cat-left"><input type="checkbox" data-cat="${cat.key}" ${checked} /><span>${cat.label}</span></span><span class="cat-count ${cnt > 0 ? 'has-hits' : ''}">${cnt}</span></label>`;
      }).join('');
      catEl.querySelectorAll('input[type="checkbox"]').forEach(cb => {
        cb.addEventListener('change', () => {
          prefs[cb.dataset.cat] = cb.checked;
          settings.photoMaskPrefs = { ...prefs };
          chrome.storage?.local?.set({ photoMaskPrefs: settings.photoMaskPrefs });
          drawPage();
        });
      });
    }

    async function loadPageCanvas(pg) {
      if (pageImgCache.has(pg.pageNum)) return pageImgCache.get(pg.pageNum);
      const img = new Image();
      await new Promise((res) => { img.onload = res; img.src = pg.previewDataUrl; });
      const off = document.createElement('canvas');
      off.width = img.width; off.height = img.height;
      off.getContext('2d').drawImage(img, 0, 0);
      pageImgCache.set(pg.pageNum, off);
      return off;
    }

    async function drawPage() {
      const pg = pages[currentPageIdx];
      const srcCanvas = await loadPageCanvas(pg);
      canvas.width = srcCanvas.width;
      canvas.height = srcCanvas.height;
      const active = getPageActiveRegions(pg);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      if (showingOriginal) {
        ctx.drawImage(srcCanvas, 0, 0);
      } else {
        const redacted = window.ZeroLeakCore.renderRedactedRegionsOnCanvas(srcCanvas, active, currentStyle);
        ctx.drawImage(redacted, 0, 0);
        for (const r of active) {
          ctx.strokeStyle = '#10B981'; ctx.lineWidth = 2; ctx.setLineDash([5, 3]);
          ctx.strokeRect(r.x, r.y, r.w, r.h); ctx.setLineDash([]);
        }
      }
      if (draftBox) {
        ctx.strokeStyle = '#38BDF8'; ctx.lineWidth = 2; ctx.strokeRect(draftBox.x, draftBox.y, draftBox.w, draftBox.h);
      }
      const allActive = getAllActiveRegions();
      const risk = window.ZeroLeakCore?.computeLeakRiskScore?.(allActive) || { score: allActive.length * 25, level: 'HIGH' };
      infoEl.textContent = `${file.name} • ${pages.length} page(s)`;
      pageLbl.textContent = `Page ${pg.pageNum} of ${pages.length}`;
      badgeEl.textContent = `Risk ${risk.score}/100 ${risk.level} • ${allActive.length} active`;
      origBtn.textContent = showingOriginal ? 'Show Redacted' : 'Show Original';
      renderThumbs();
    }

    const getCoords = (e) => {
      const rect = canvas.getBoundingClientRect();
      return {
        x: (e.clientX - rect.left) * (canvas.width / rect.width),
        y: (e.clientY - rect.top) * (canvas.height / rect.height),
      };
    };
    canvas.addEventListener('mousedown', (e) => { e.preventDefault(); isDrawing = true; dragStart = getCoords(e); draftBox = { x: dragStart.x, y: dragStart.y, w: 0, h: 0 }; });
    canvas.addEventListener('mousemove', (e) => {
      if (!isDrawing || !dragStart) return;
      const p = getCoords(e);
      draftBox = { x: Math.min(dragStart.x, p.x), y: Math.min(dragStart.y, p.y), w: Math.abs(p.x - dragStart.x), h: Math.abs(p.y - dragStart.y) };
      drawPage();
    });
    shadow.addEventListener('mouseup', () => {
      if (!isDrawing) return;
      isDrawing = false;
      if (draftBox && draftBox.w > 10 && draftBox.h > 10) {
        pages[currentPageIdx].regions.push({
          id: `manual_pdf_${Date.now()}`,
          x: Math.round(draftBox.x), y: Math.round(draftBox.y), w: Math.round(draftBox.w), h: Math.round(draftBox.h),
          label: 'MANUAL_REDACTION', category: 'MANUAL', layer: 'MANUAL_REGION', method: 'User Interactive Box', confidence: 1.0,
        });
        renderCats();
      }
      draftBox = null;
      drawPage();
    });

    shadow.getElementById('zl-pdf-prev').addEventListener('click', () => { if (currentPageIdx > 0) { currentPageIdx--; drawPage(); } });
    shadow.getElementById('zl-pdf-next').addEventListener('click', () => { if (currentPageIdx < pages.length - 1) { currentPageIdx++; drawPage(); } });
    shadow.getElementById('zl-pdf-all').addEventListener('click', () => { PHOTO_MASK_CATEGORIES.forEach(c => { prefs[c.key] = true; }); renderCats(); drawPage(); });
    shadow.getElementById('zl-pdf-none').addEventListener('click', () => { PHOTO_MASK_CATEGORIES.forEach(c => { prefs[c.key] = false; }); renderCats(); drawPage(); });
    styleSel.addEventListener('change', () => { currentStyle = styleSel.value; drawPage(); });
    shadow.getElementById('zl-pdf-undo').addEventListener('click', () => { pages[currentPageIdx].regions.pop(); renderCats(); drawPage(); });
    origBtn.addEventListener('click', () => { showingOriginal = !showingOriginal; drawPage(); });

    shadow.getElementById('zl-pdf-apply').addEventListener('click', async () => {
      const btn = shadow.getElementById('zl-pdf-apply');
      btn.textContent = 'Flattening PDF...';
      btn.disabled = true;
      const preparedPages = pages.map(pg => ({ ...pg, activeRegions: getPageActiveRegions(pg) }));
      const built = await buildRedactedPdfViaOffscreen(preparedPages, currentStyle, file);
      modalHost.remove();
      modalHost = null;
      onDecision(built.changed, built);
    });

    shadow.getElementById('zl-pdf-use-orig').addEventListener('click', () => {
      modalHost.remove();
      modalHost = null;
      onDecision(false, { changed: false, redactedFile: file, auditEntries: [] });
    });

    renderCats();
    drawPage();
    (document.body || document.documentElement).appendChild(modalHost);
  }

  function showTextFileSanitizeModal(file, textResult, onDecision) {
    if (modalHost) modalHost.remove();
    modalHost = document.createElement('div');
    modalHost.id = 'zeroleak-textfile-modal';
    modalHost.style.cssText = 'position:fixed;inset:0;z-index:2147483647;';
    const shadow = modalHost.attachShadow({ mode: 'open' });

    const counts = {};
    for (const d of (textResult.detections || [])) {
      counts[d.type] = (counts[d.type] || 0) + 1;
    }
    const summaryChips = Object.entries(counts)
      .map(([k, v]) => `<span class="chip">${k}: ${v}</span>`)
      .join('');
    const previewSnippet = String(textResult.sanitizedText || '').slice(0, 1400);
    const risk = textResult.risk || { score: 0, level: 'SAFE' };

    shadow.innerHTML = `
      <style>
        * { box-sizing: border-box; }
        .backdrop { position: fixed; inset: 0; background: rgba(2,6,23,0.82); backdrop-filter: blur(8px); display: flex; align-items: center; justify-content: center; padding: 16px; font-family: Inter, system-ui, sans-serif; }
        .card { background: #0F172A; color: #E2E8F0; border: 1px solid #1E293B; border-radius: 16px; max-width: 680px; width: 100%; overflow: hidden; box-shadow: 0 28px 70px rgba(0,0,0,0.75); }
        .hdr { padding: 14px 20px; background: #0B1120; border-bottom: 1px solid #1E293B; display: flex; align-items: center; justify-content: space-between; }
        .hdr h3 { margin: 0; font-size: 14px; font-weight: 600; color: #F8FAFC; }
        .risk { font-family: ui-monospace, monospace; font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 999px; background: rgba(244,63,94,0.18); color: #FDA4AF; border: 1px solid rgba(244,63,94,0.45); }
        .body { padding: 16px 20px; display: flex; flex-direction: column; gap: 12px; }
        .chips { display: flex; flex-wrap: wrap; gap: 6px; }
        .chip { font-family: ui-monospace, monospace; font-size: 11px; padding: 2px 8px; border-radius: 6px; background: #1E293B; color: #34D399; border: 1px solid #334155; }
        pre { margin: 0; background: #020617; border: 1px solid #1E293B; border-radius: 10px; padding: 12px; font-size: 11px; color: #CBD5E1; max-height: 240px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
        .ftr { padding: 12px 20px; background: #0B1120; border-top: 1px solid #1E293B; display: flex; justify-content: space-between; gap: 10px; }
        .btn-primary { background: #059669; border: 1px solid #10B981; color: #FFF; font-weight: 600; font-size: 12px; padding: 8px 14px; border-radius: 8px; cursor: pointer; }
        .btn-warn { background: rgba(159,18,57,0.22); border: 1px solid rgba(244,63,94,0.4); color: #FDA4AF; font-size: 12px; padding: 7px 12px; border-radius: 8px; cursor: pointer; }
      </style>
      <div class="backdrop">
        <div class="card">
          <div class="hdr">
            <h3>📄 ZeroLeak Data File Sanitizer — ${file.name}</h3>
            <span class="risk">Risk ${risk.score}/100 ${risk.level}</span>
          </div>
          <div class="body">
            <div class="chips">${summaryChips}</div>
            <pre id="zl-text-preview"></pre>
          </div>
          <div class="ftr">
            <button type="button" id="zl-text-orig" class="btn-warn">Upload Original (Unmasked)</button>
            <button type="button" id="zl-text-apply" class="btn-primary">✓ Upload Sanitized File</button>
          </div>
        </div>
      </div>
    `;
    shadow.getElementById('zl-text-preview').textContent = previewSnippet;
    shadow.getElementById('zl-text-apply').addEventListener('click', () => {
      modalHost.remove();
      modalHost = null;
      onDecision(true, null);
    });
    shadow.getElementById('zl-text-orig').addEventListener('click', () => {
      modalHost.remove();
      modalHost = null;
      onDecision(false, null);
    });
    (document.body || document.documentElement).appendChild(modalHost);
  }

  function showImageConfirmModal(file, initialResult, onDecision) {
    if (modalHost) modalHost.remove();
    modalHost = document.createElement('div');
    modalHost.id = 'zeroleak-image-modal';
    modalHost.style.cssText = 'position:fixed;inset:0;z-index:2147483647;';
    const shadow = modalHost.attachShadow({ mode: 'open' });

    const srcCanvas = initialResult.srcCanvas;
    let regions = (initialResult.regions || []).map(r => ({
      ...r,
      category: classifyRegionCategory(r),
    }));
    let prefs = { ...DEFAULT_PHOTO_MASK_PREFS, ...(settings.photoMaskPrefs || {}) };
    let currentStyle = initialResult.style || settings.redactionStyle || 'pixelate';
    let showingOriginal = false;
    let isDrawing = false;
    let dragStart = null;
    let draftBox = null;

    const getActiveRegions = () => regions.filter(r => prefs[r.category] !== false);

    shadow.innerHTML = `
      <style>
        * { box-sizing: border-box; }
        .backdrop {
          position: fixed; inset: 0; background: rgba(2, 6, 23, 0.82);
          backdrop-filter: blur(8px); display: flex; align-items: center; justify-content: center;
          padding: 16px; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        }
        .card {
          background: #0F172A; color: #E2E8F0; border: 1px solid #1E293B;
          border-radius: 16px; max-width: min(920px, 96vw); width: 100%; overflow: hidden;
          box-shadow: 0 28px 70px rgba(0,0,0,0.75);
          display: flex; flex-direction: column; max-height: 92vh;
        }
        .hdr {
          padding: 14px 20px; background: #0B1120; border-bottom: 1px solid #1E293B;
          display: flex; align-items: center; justify-content: space-between; gap: 12px;
        }
        .hdr-left { display: flex; align-items: center; gap: 10px; }
        .logo-dot {
          width: 10px; height: 10px; border-radius: 50%; background: #10B981;
          box-shadow: 0 0 10px rgba(16,185,129,0.7);
        }
        .hdr h3 { margin: 0; font-size: 15px; font-weight: 600; color: #F8FAFC; letter-spacing: -0.01em; }
        .hdr-sub { font-size: 11px; color: #64748B; }
        .badge {
          font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; font-weight: 600;
          padding: 4px 10px; border-radius: 999px; background: rgba(16,185,129,0.12);
          color: #34D399; border: 1px solid rgba(16,185,129,0.3);
        }
        .main-grid {
          display: grid; grid-template-columns: 270px 1fr; gap: 0;
          flex: 1; min-height: 0; overflow: hidden;
        }
        @media (max-width: 720px) {
          .main-grid { grid-template-columns: 1fr; overflow-y: auto; }
        }
        .sidebar {
          background: #0B1120; border-right: 1px solid #1E293B; padding: 14px 16px;
          display: flex; flex-direction: column; gap: 12px; overflow-y: auto;
        }
        .side-hdr {
          display: flex; align-items: center; justify-content: space-between;
          font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #94A3B8;
        }
        .quick-links { display: flex; gap: 8px; }
        .link-btn {
          background: none; border: none; color: #38BDF8; font-size: 11px; font-weight: 600;
          cursor: pointer; padding: 0;
        }
        .link-btn:hover { text-decoration: underline; }
        .cat-list { display: flex; flex-direction: column; gap: 6px; }
        .cat-item {
          display: flex; align-items: center; justify-content: space-between; gap: 8px;
          padding: 7px 10px; border-radius: 8px; border: 1px solid #1E293B; background: #111827;
          cursor: pointer; transition: border-color 0.15s, background 0.15s;
          font-size: 12px; color: #E2E8F0; user-select: none;
        }
        .cat-item:hover { border-color: #334155; background: #172033; }
        .cat-left { display: flex; align-items: center; gap: 8px; min-width: 0; }
        .cat-left input[type="checkbox"] { accent-color: #10B981; width: 14px; height: 14px; cursor: pointer; margin: 0; }
        .cat-name { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .cat-count {
          font-family: ui-monospace, monospace; font-size: 10px; font-weight: 600;
          padding: 1px 6px; border-radius: 999px; background: #1E293B; color: #94A3B8;
        }
        .cat-count.has-hits { background: rgba(16,185,129,0.16); color: #34D399; }
        .workspace {
          padding: 14px 18px; display: flex; flex-direction: column; gap: 10px; overflow-y: auto;
        }
        .toolbar {
          display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between;
          font-size: 12px; color: #94A3B8;
        }
        .tool-group { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
        .hint { font-size: 11px; color: #7DD3FC; margin: 0; }
        .preview-wrap {
          background: #020617; border: 1px solid #1E293B; border-radius: 10px;
          padding: 10px; display: flex; justify-content: center; align-items: center;
          flex: 1; min-height: 240px; max-height: 410px; overflow: auto; user-select: none;
        }
        canvas {
          max-width: 100%; max-height: 385px; height: auto; border-radius: 6px;
          cursor: crosshair; touch-action: none;
        }
        select, button.tool-btn {
          font-size: 12px; border-radius: 8px; padding: 6px 10px; cursor: pointer;
          border: 1px solid #334155; background: #1E293B; color: #E2E8F0; font-weight: 500;
        }
        select:hover, button.tool-btn:hover { border-color: #475569; background: #263349; }
        .footer {
          padding: 12px 20px; background: #0B1120; border-top: 1px solid #1E293B;
          display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between;
        }
        .btn-primary {
          background: #059669; border: 1px solid #10B981; color: #FFFFFF; font-weight: 600;
          font-size: 13px; padding: 8px 16px; border-radius: 8px; cursor: pointer;
        }
        .btn-primary:hover { background: #10B981; }
        .btn-warn {
          background: rgba(159,18,57,0.22); border: 1px solid rgba(244,63,94,0.4); color: #FDA4AF;
          font-size: 12px; font-weight: 500; padding: 7px 12px; border-radius: 8px; cursor: pointer;
        }
        .btn-warn:hover { background: rgba(159,18,57,0.38); }
      </style>
      <div class="backdrop">
        <div class="card">
          <div class="hdr">
            <div class="hdr-left">
              <span class="logo-dot"></span>
              <div>
                <h3>ZeroLeak Visual Privacy Guard</h3>
                <div class="hdr-sub" id="zl-file-info"></div>
              </div>
            </div>
            <span class="badge" id="zl-reg-count"></span>
          </div>
          <div class="main-grid">
            <aside class="sidebar">
              <div class="side-hdr">
                <span>Masking Categories</span>
                <div class="quick-links">
                  <button type="button" id="zl-sel-all" class="link-btn">All</button>
                  <button type="button" id="zl-sel-none" class="link-btn">None</button>
                </div>
              </div>
              <div id="zl-cat-menu" class="cat-list"></div>
            </aside>
            <section class="workspace">
              <div class="toolbar">
                <p class="hint">Drag anywhere on the image to add a custom redaction box.</p>
                <div class="tool-group">
                  <select id="zl-style-sel" title="Redaction Style">
                    <option value="pixelate">Pixelate</option>
                    <option value="blur">Blur</option>
                    <option value="blackout">Blackout</option>
                  </select>
                  <button type="button" id="zl-undo-box" class="tool-btn">Undo Box</button>
                  <button type="button" id="zl-clear-boxes" class="tool-btn">Reset</button>
                  <button type="button" id="zl-toggle-orig" class="tool-btn">Show Original</button>
                </div>
              </div>
              <div class="preview-wrap">
                <canvas id="zl-modal-canvas"></canvas>
              </div>
            </section>
          </div>
          <div class="footer">
            <button type="button" id="zl-use-orig" class="btn-warn">Insert Original (Unredacted)</button>
            <button type="button" id="zl-apply-redacted" class="btn-primary">✓ Mask Selected &amp; Insert Photo</button>
          </div>
        </div>
      </div>
    `;

    const canvas = shadow.getElementById('zl-modal-canvas');
    const ctx = canvas.getContext('2d');
    canvas.width = srcCanvas.width;
    canvas.height = srcCanvas.height;

    const regBadge = shadow.getElementById('zl-reg-count');
    const fileInfo = shadow.getElementById('zl-file-info');
    const styleSel = shadow.getElementById('zl-style-sel');
    const toggleOrigBtn = shadow.getElementById('zl-toggle-orig');
    const catMenuEl = shadow.getElementById('zl-cat-menu');
    styleSel.value = currentStyle;

    function persistPrefs() {
      settings.photoMaskPrefs = { ...prefs };
      if (typeof chrome !== 'undefined' && chrome.storage?.local) {
        chrome.storage.local.set({ photoMaskPrefs: settings.photoMaskPrefs });
      }
    }

    function renderCategoryMenu() {
      const counts = {};
      for (const r of regions) {
        counts[r.category] = (counts[r.category] || 0) + 1;
      }
      catMenuEl.innerHTML = PHOTO_MASK_CATEGORIES.map((cat) => {
        const cnt = counts[cat.key] || 0;
        const checked = prefs[cat.key] !== false ? 'checked' : '';
        return `
          <label class="cat-item">
            <span class="cat-left">
              <input type="checkbox" data-cat="${cat.key}" ${checked} />
              <span class="cat-name">${cat.label}</span>
            </span>
            <span class="cat-count ${cnt > 0 ? 'has-hits' : ''}">${cnt}</span>
          </label>
        `;
      }).join('');

      catMenuEl.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
        cb.addEventListener('change', () => {
          prefs[cb.dataset.cat] = cb.checked;
          persistPrefs();
          drawModalCanvas();
        });
      });
    }

    function drawModalCanvas() {
      const activeRegions = getActiveRegions();
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      if (showingOriginal) {
        ctx.drawImage(srcCanvas, 0, 0);
      } else {
        const redacted = window.ZeroLeakCore.renderRedactedRegionsOnCanvas(srcCanvas, activeRegions, currentStyle);
        ctx.drawImage(redacted, 0, 0);
        for (const r of activeRegions) {
          ctx.strokeStyle = '#10B981';
          ctx.lineWidth = 2;
          ctx.setLineDash([5, 3]);
          ctx.strokeRect(r.x, r.y, r.w, r.h);
          ctx.setLineDash([]);
        }
      }

      if (draftBox) {
        ctx.strokeStyle = '#38BDF8';
        ctx.lineWidth = 2;
        ctx.strokeRect(draftBox.x, draftBox.y, draftBox.w, draftBox.h);
        ctx.fillStyle = 'rgba(56, 189, 248, 0.22)';
        ctx.fillRect(draftBox.x, draftBox.y, draftBox.w, draftBox.h);
      }

      const risk = window.ZeroLeakCore?.computeLeakRiskScore
        ? window.ZeroLeakCore.computeLeakRiskScore(activeRegions)
        : { score: activeRegions.length * 25, level: activeRegions.length ? 'HIGH' : 'SAFE' };
      regBadge.textContent = activeRegions.length > 0
        ? `Risk ${risk.score}/100 ${risk.level} • ${activeRegions.length} active`
        : 'Risk 0/100 SAFE • 0 active';
      fileInfo.textContent = `${file.name} • ${canvas.width}×${canvas.height}px`;
      toggleOrigBtn.textContent = showingOriginal ? 'Show Redacted' : 'Show Original';
    }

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
      e.preventDefault();
      isDrawing = true;
      dragStart = getCoords(e);
      draftBox = { x: dragStart.x, y: dragStart.y, w: 0, h: 0 };
    };
    let drawRafPending = false;
    const moveDraw = (e) => {
      if (!isDrawing || !dragStart) return;
      e.preventDefault();
      const pos = getCoords(e);
      draftBox = {
        x: Math.min(dragStart.x, pos.x),
        y: Math.min(dragStart.y, pos.y),
        w: Math.abs(pos.x - dragStart.x),
        h: Math.abs(pos.y - dragStart.y),
      };
      if (!drawRafPending) {
        drawRafPending = true;
        requestAnimationFrame(() => {
          drawRafPending = false;
          drawModalCanvas();
        });
      }
    };
    const endDraw = () => {
      if (!isDrawing) return;
      isDrawing = false;
      if (draftBox && draftBox.w > 10 && draftBox.h > 10) {
        regions.push({
          id: `manual_${Date.now()}`,
          x: Math.round(draftBox.x),
          y: Math.round(draftBox.y),
          w: Math.round(draftBox.w),
          h: Math.round(draftBox.h),
          label: 'MANUAL_REDACTION',
          category: 'MANUAL',
          layer: 'MANUAL_REGION',
          method: 'User Interactive Box',
          confidence: 1.0,
        });
        prefs.MANUAL = true;
        persistPrefs();
        renderCategoryMenu();
      }
      draftBox = null;
      drawModalCanvas();
    };

    canvas.addEventListener('mousedown', startDraw);
    canvas.addEventListener('mousemove', moveDraw);
    shadow.addEventListener('mouseup', endDraw);
    canvas.addEventListener('touchstart', startDraw, { passive: false });
    canvas.addEventListener('touchmove', moveDraw, { passive: false });
    shadow.addEventListener('touchend', endDraw);

    shadow.getElementById('zl-sel-all').addEventListener('click', () => {
      PHOTO_MASK_CATEGORIES.forEach(c => { prefs[c.key] = true; });
      persistPrefs();
      renderCategoryMenu();
      drawModalCanvas();
    });
    shadow.getElementById('zl-sel-none').addEventListener('click', () => {
      PHOTO_MASK_CATEGORIES.forEach(c => { prefs[c.key] = false; });
      persistPrefs();
      renderCategoryMenu();
      drawModalCanvas();
    });

    styleSel.addEventListener('change', () => {
      currentStyle = styleSel.value;
      drawModalCanvas();
    });
    shadow.getElementById('zl-undo-box').addEventListener('click', () => {
      regions.pop();
      renderCategoryMenu();
      drawModalCanvas();
    });
    shadow.getElementById('zl-clear-boxes').addEventListener('click', () => {
      regions = [];
      renderCategoryMenu();
      drawModalCanvas();
    });
    toggleOrigBtn.addEventListener('click', () => {
      showingOriginal = !showingOriginal;
      drawModalCanvas();
    });

    shadow.getElementById('zl-apply-redacted').addEventListener('click', async () => {
      const activeRegions = getActiveRegions();
      const finalResult = await window.ZeroLeakCore.buildRedactedFileFromCanvas(
        srcCanvas,
        activeRegions,
        file,
        currentStyle,
        DOMAIN
      );
      modalHost.remove();
      modalHost = null;
      onDecision(activeRegions.length > 0, finalResult);
    });

    shadow.getElementById('zl-use-orig').addEventListener('click', () => {
      modalHost.remove();
      modalHost = null;
      onDecision(false, initialResult);
    });

    renderCategoryMenu();
    drawModalCanvas();
    (document.body || document.documentElement).appendChild(modalHost);
  }

  // -------------------------------------------------------------------------
  // 5. INTERCEPT FILE INPUT, DRAG-AND-DROP, AND CLIPBOARD IMAGE PASTE
  // -------------------------------------------------------------------------
  document.addEventListener('change', async (e) => {
    const input = e.target;
    if (!isSiteEnabled() || !input || input.tagName !== 'INPUT' || input.type !== 'file') return;
    if (bypassedInputs.has(input)) {
      bypassedInputs.delete(input);
      return;
    }

    const files = input.files;
    if (!files || files.length === 0) return;
    const hasInterceptable = Array.from(files).some(f =>
      (f.type || '').startsWith('image/') ||
      window.ZeroLeakCore?.isPdfFile?.(f) ||
      window.ZeroLeakCore?.isSanitizableTextFile?.(f)
    );
    if (!hasInterceptable) return;

    e.stopImmediatePropagation();
    e.preventDefault();

    try {
      showScanningToast();
      const processed = await processFileList(files);
      hideScanningToast();
      const applyToInput = (useRedacted, overrideResult) => {
        const dt = new DataTransfer();
        const auditBatch = [];
        for (const item of processed.finalFiles) {
          if (useRedacted && item.result) {
            const chosen = ((item.original === processed.firstImageFile || item.original === processed.firstPdfFile) && overrideResult)
              ? overrideResult
              : item.result;
            dt.items.add(chosen.redactedFile);
            auditBatch.push(...(chosen.auditEntries || []));
          } else {
            dt.items.add(item.original);
          }
        }
        input.files = dt.files;
        if (auditBatch.length > 0) saveAuditEntries(auditBatch);
        bypassedInputs.add(input);
        input.dispatchEvent(new Event('change', { bubbles: true }));
      };

      if (processed.firstImageResult) {
        if (settings.autoRedactImages) {
          applyToInput(Boolean(processed.firstImageResult?.changed), null);
        } else {
          showImageConfirmModal(processed.firstImageFile, processed.firstImageResult, applyToInput);
        }
      } else if (processed.firstPdfResult) {
        showPdfRedactionModal(processed.firstPdfFile, processed.firstPdfResult, applyToInput);
      } else if (processed.firstTextResult) {
        if (settings.autoRedactImages) {
          applyToInput(true, null);
        } else {
          showTextFileSanitizeModal(processed.firstTextFile, processed.firstTextResult, applyToInput);
        }
      } else {
        applyToInput(false, null);
      }
    } catch (err) {
      console.warn('[ZeroLeak file change error]', err);
      hideScanningToast();
      bypassedInputs.add(input);
      input.dispatchEvent(new Event('change', { bubbles: true }));
    }
  }, true);

  document.addEventListener('drop', async (e) => {
    if (!isSiteEnabled() || bypassedDrops.has(e)) return;
    let files = e.dataTransfer?.files ? Array.from(e.dataTransfer.files) : [];
    if (files.length === 0 && e.dataTransfer?.items?.length) {
      for (const item of Array.from(e.dataTransfer.items)) {
        if (item.kind === 'file') {
          const f = item.getAsFile();
          if (f) files.push(f);
        }
      }
    }
    if (files.length === 0) return;
    const hasInterceptable = files.some(f =>
      (f.type || '').startsWith('image/') ||
      window.ZeroLeakCore?.isPdfFile?.(f) ||
      window.ZeroLeakCore?.isSanitizableTextFile?.(f)
    );
    if (!hasInterceptable) return;

    const dropTarget = e.target;
    const clientX = e.clientX;
    const clientY = e.clientY;
    e.preventDefault();
    e.stopImmediatePropagation();

    try {
      showScanningToast();
      const processed = await processFileList(files);
      hideScanningToast();
      const dispatchDrop = (useRedacted, overrideResult) => {
        const dt = new DataTransfer();
        const auditBatch = [];
        for (const item of processed.finalFiles) {
          if (useRedacted && item.result) {
            const chosen = ((item.original === processed.firstImageFile || item.original === processed.firstPdfFile) && overrideResult)
              ? overrideResult
              : item.result;
            dt.items.add(chosen.redactedFile);
            auditBatch.push(...(chosen.auditEntries || []));
          } else {
            dt.items.add(item.original);
          }
        }
        if (auditBatch.length > 0) saveAuditEntries(auditBatch);
        const syntheticDrop = new DragEvent('drop', {
          bubbles: true,
          cancelable: true,
          dataTransfer: dt,
          clientX,
          clientY,
        });
        bypassedDrops.add(syntheticDrop);
        dropTarget.dispatchEvent(syntheticDrop);
      };

      if (processed.firstImageResult) {
        if (settings.autoRedactImages) {
          dispatchDrop(Boolean(processed.firstImageResult?.changed), null);
        } else {
          showImageConfirmModal(processed.firstImageFile, processed.firstImageResult, dispatchDrop);
        }
      } else if (processed.firstPdfResult) {
        showPdfRedactionModal(processed.firstPdfFile, processed.firstPdfResult, dispatchDrop);
      } else if (processed.firstTextResult) {
        if (settings.autoRedactImages) {
          dispatchDrop(true, null);
        } else {
          showTextFileSanitizeModal(processed.firstTextFile, processed.firstTextResult, dispatchDrop);
        }
      } else {
        dispatchDrop(false, null);
      }
    } catch (err) {
      const dt = new DataTransfer();
      Array.from(files).forEach(f => dt.items.add(f));
      const syntheticDrop = new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt });
      bypassedDrops.add(syntheticDrop);
      dropTarget.dispatchEvent(syntheticDrop);
    }
  }, true);

  document.addEventListener('paste', async (e) => {
    if (!isSiteEnabled() || bypassedPastes.has(e)) return;

    // Check clipboard for pasted image files (screenshots / Ctrl+V photos)
    const clipFiles = [];
    if (e.clipboardData?.files?.length) {
      for (const f of Array.from(e.clipboardData.files)) {
        if ((f.type || '').startsWith('image/')) clipFiles.push(f);
      }
    } else if (e.clipboardData?.items?.length) {
      for (const item of Array.from(e.clipboardData.items)) {
        if (item.kind === 'file' && item.type.startsWith('image/')) {
          const f = item.getAsFile();
          if (f) clipFiles.push(f);
        }
      }
    }

    if (clipFiles.length === 0) {
      if (isMonitorableInput(e.target)) {
        setTimeout(() => scanInputElement(e.target), 25);
      }
      return;
    }

    const pasteTarget = e.target;
    e.preventDefault();
    e.stopImmediatePropagation();

    try {
      showScanningToast();
      const processed = await processFileList(clipFiles);
      hideScanningToast();
      const dispatchPaste = (useRedacted, overrideResult) => {
        const dt = new DataTransfer();
        const auditBatch = [];
        for (const item of processed.finalFiles) {
          if (useRedacted && item.result) {
            const chosen = (item.original === processed.firstImageFile && overrideResult)
              ? overrideResult
              : item.result;
            dt.items.add(chosen.redactedFile);
            auditBatch.push(...chosen.auditEntries);
          } else {
            dt.items.add(item.original);
          }
        }
        if (auditBatch.length > 0) saveAuditEntries(auditBatch);
        const syntheticPaste = new ClipboardEvent('paste', {
          bubbles: true,
          cancelable: true,
          clipboardData: dt,
        });
        bypassedPastes.add(syntheticPaste);
        pasteTarget.dispatchEvent(syntheticPaste);
      };

      if (settings.autoRedactImages) {
        dispatchPaste(Boolean(processed.firstImageResult?.changed), null);
      } else {
        showImageConfirmModal(processed.firstImageFile, processed.firstImageResult, dispatchPaste);
      }
    } catch (err) {
      hideScanningToast();
      const dt = new DataTransfer();
      clipFiles.forEach(f => dt.items.add(f));
      const syntheticPaste = new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: dt });
      bypassedPastes.add(syntheticPaste);
      pasteTarget.dispatchEvent(syntheticPaste);
    }
  }, true);

  window.addEventListener('__zeroleak_picker_files', async (ev) => {
    const reqId = ev?.detail?.reqId;
    const files = ev?.detail?.files || [];
    if (!reqId) return;
    const finish = (outFiles) => {
      window.dispatchEvent(new CustomEvent('__zeroleak_picker_result', {
        detail: { reqId, files: outFiles },
      }));
    };
    if (!isSiteEnabled() || files.length === 0) { finish(files); return; }

    try {
      showScanningToast();
      const processed = await processFileList(files);
      hideScanningToast();
      const applyPicker = (useRedacted, overrideResult) => {
        const out = [];
        const auditBatch = [];
        for (const item of processed.finalFiles) {
          if (useRedacted && item.result) {
            const chosen = ((item.original === processed.firstImageFile || item.original === processed.firstPdfFile) && overrideResult)
              ? overrideResult
              : item.result;
            out.push(chosen.redactedFile);
            auditBatch.push(...(chosen.auditEntries || []));
          } else {
            out.push(item.original);
          }
        }
        if (auditBatch.length > 0) saveAuditEntries(auditBatch);
        finish(out);
      };

      if (processed.firstImageResult) {
        if (settings.autoRedactImages) applyPicker(Boolean(processed.firstImageResult?.changed), null);
        else showImageConfirmModal(processed.firstImageFile, processed.firstImageResult, applyPicker);
      } else if (processed.firstPdfResult) {
        showPdfRedactionModal(processed.firstPdfFile, processed.firstPdfResult, applyPicker);
      } else if (processed.firstTextResult) {
        if (settings.autoRedactImages) applyPicker(true, null);
        else showTextFileSanitizeModal(processed.firstTextFile, processed.firstTextResult, applyPicker);
      } else {
        finish(files);
      }
    } catch (e) {
      hideScanningToast();
      finish(files);
    }
  });

  loadSettings();
})();
