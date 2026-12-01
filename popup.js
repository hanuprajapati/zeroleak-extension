/**
 * ZeroLeak // Extension Popup Dashboard (popup.js)
 * - Per-site enable/disable toggle
 * - Redaction mode selector (Pixelate / Blur / Blackout) & auto-redact toggle
 * - Live Total Blocked PII counter + SHA-256 Audit Log + Clear Log
 * - Quick local sanitizer + Full Visual Scanner launcher
 */
(function () {
  'use strict';

  let currentDomain = 'local';

  const domainEl = document.getElementById('active-domain');
  const siteToggle = document.getElementById('toggle-site-enabled');
  const siteStatusPill = document.getElementById('site-status-pill');
  const totalBlockedEl = document.getElementById('total-blocked-count');
  const styleSelect = document.getElementById('select-redaction-style');
  const profileSelect = document.getElementById('select-site-profile');
  const profileBadgeEl = document.getElementById('detected-profile-badge');
  const riskLabelEl = document.getElementById('popup-risk-label');
  const riskBarEl = document.getElementById('popup-risk-bar');
  const autoImageToggle = document.getElementById('toggle-auto-image');
  const auditBody = document.getElementById('popup-audit-body');
  const quickInput = document.getElementById('popup-quick-input');
  const quickCount = document.getElementById('popup-quick-count');
  const watchlistInput = document.getElementById('popup-watchlist-input');
  const watchlistCountEl = document.getElementById('watchlist-count');
  const saveWatchlistBtn = document.getElementById('btn-save-watchlist');
  let loadedCustomWatchlist = [];

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderAuditRows(auditLog) {
    const entries = Array.isArray(auditLog) ? auditLog : [];
    if (entries.length === 0) {
      auditBody.innerHTML = '<tr><td colspan="3" style="padding:18px;text-align:center;color:#64748B;">No PII redactions logged yet.</td></tr>';
      return;
    }

    auditBody.innerHTML = entries.slice(0, 50).map(e => `
      <tr>
        <td>
          <div style="color:#34D399;font-weight:600;">${escapeHtml(e.entityType)}</div>
          <div style="font-size:10px;color:#94A3B8;">${escapeHtml(e.detectorLayer || '')}</div>
        </td>
        <td>
          <div style="color:#E2E8F0;">${escapeHtml(e.domain || 'local')}</div>
          <div style="font-size:10px;color:#7DD3FC;">${escapeHtml(e.modality || 'TEXT')}</div>
        </td>
        <td style="color:#94A3B8;" title="${escapeHtml(e.rawValueSha256 || '')}">
          ${escapeHtml((e.rawValueSha256 || '').slice(0, 12))}…
        </td>
      </tr>
    `).join('');
  }

  function syncSiteStatusUI(disabledDomains) {
    const isEnabled = !(disabledDomains && disabledDomains[currentDomain]);
    siteToggle.checked = isEnabled;
    siteStatusPill.textContent = isEnabled ? 'ACTIVE' : 'PAUSED';
    siteStatusPill.style.color = isEnabled ? '#34D399' : '#FB7185';
  }

  function updateRiskMeterUI(risk) {
    if (!riskLabelEl || !riskBarEl) return;
    const score = Number(risk?.score || 0);
    const level = risk?.level || 'SAFE';
    riskLabelEl.textContent = `${score}/100 ${level}`;
    riskBarEl.style.width = `${Math.min(100, Math.max(0, score))}%`;
    const color = score >= 75 ? '#F43F5E' : score >= 50 ? '#FB923C' : score >= 25 ? '#FACC15' : '#10B981';
    riskBarEl.style.background = color;
    riskLabelEl.style.color = color;
  }

  function loadDashboardState() {
    if (typeof chrome === 'undefined' || !chrome.storage?.local) return;
    chrome.storage.local.get(
      {
        disabledDomains: {},
        siteProfiles: {},
        customWatchlist: [],
        lastPageRisk: null,
        redactionStyle: 'pixelate',
        autoRedactImages: false,
        totalBlocked: 0,
        auditLog: [],
      },
      (res) => {
        syncSiteStatusUI(res.disabledDomains);
        styleSelect.value = res.redactionStyle || 'pixelate';
        autoImageToggle.checked = Boolean(res.autoRedactImages);
        totalBlockedEl.textContent = String(res.totalBlocked || 0);
        loadedCustomWatchlist = Array.isArray(res.customWatchlist) ? res.customWatchlist : [];
        if (watchlistInput) watchlistInput.value = loadedCustomWatchlist.join('\n');
        if (watchlistCountEl) watchlistCountEl.textContent = `${loadedCustomWatchlist.length} terms`;
        if (profileSelect) {
          profileSelect.value = (res.siteProfiles && res.siteProfiles[currentDomain]) || 'AUTO';
        }
        if (profileBadgeEl && window.ZeroLeakCore?.detectSiteProfile) {
          const autoProf = window.ZeroLeakCore.detectSiteProfile(currentDomain);
          profileBadgeEl.textContent = (res.siteProfiles && res.siteProfiles[currentDomain] && res.siteProfiles[currentDomain] !== 'AUTO')
            ? res.siteProfiles[currentDomain]
            : `AUTO (${autoProf})`;
        }
        if (res.lastPageRisk && res.lastPageRisk.domain === currentDomain) {
          updateRiskMeterUI(res.lastPageRisk);
        } else {
          updateRiskMeterUI({ score: 0, level: 'SAFE' });
        }
        renderAuditRows(res.auditLog);
      }
    );
  }

  function detectActiveTabDomain() {
    if (typeof chrome !== 'undefined' && chrome.tabs?.query) {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        const urlStr = tabs?.[0]?.url || '';
        try {
          const u = new URL(urlStr);
          currentDomain = u.hostname || 'browser-tab';
        } catch (e) {
          currentDomain = 'browser-tab';
        }
        domainEl.textContent = currentDomain;
        loadDashboardState();
      });
    } else {
      domainEl.textContent = currentDomain;
      loadDashboardState();
    }
  }

  siteToggle.addEventListener('change', () => {
    if (typeof chrome === 'undefined' || !chrome.storage?.local) return;
    chrome.storage.local.get({ disabledDomains: {} }, (res) => {
      const map = { ...(res.disabledDomains || {}) };
      if (siteToggle.checked) {
        delete map[currentDomain];
      } else {
        map[currentDomain] = true;
      }
      chrome.storage.local.set({ disabledDomains: map }, () => {
        syncSiteStatusUI(map);
      });
    });
  });

  styleSelect.addEventListener('change', () => {
    if (typeof chrome === 'undefined' || !chrome.storage?.local) return;
    chrome.storage.local.set({ redactionStyle: styleSelect.value });
  });

  if (profileSelect) {
    profileSelect.addEventListener('change', () => {
      if (typeof chrome === 'undefined' || !chrome.storage?.local) return;
      chrome.storage.local.get({ siteProfiles: {} }, (res) => {
        const map = { ...(res.siteProfiles || {}) };
        if (profileSelect.value === 'AUTO') {
          delete map[currentDomain];
        } else {
          map[currentDomain] = profileSelect.value;
        }
        chrome.storage.local.set({ siteProfiles: map }, loadDashboardState);
      });
    });
  }

  autoImageToggle.addEventListener('change', () => {
    if (typeof chrome === 'undefined' || !chrome.storage?.local) return;
    chrome.storage.local.set({ autoRedactImages: autoImageToggle.checked });
  });

  document.getElementById('btn-clear-log').addEventListener('click', () => {
    if (typeof chrome === 'undefined' || !chrome.storage?.local) return;
    chrome.storage.local.set({ auditLog: [], totalBlocked: 0 }, () => {
      totalBlockedEl.textContent = '0';
      renderAuditRows([]);
    });
  });

  if (saveWatchlistBtn && watchlistInput) {
    saveWatchlistBtn.addEventListener('click', () => {
      const terms = watchlistInput.value
        .split(/[\n,]+/)
        .map(s => s.trim())
        .filter(s => s.length >= 2);
      loadedCustomWatchlist = Array.from(new Set(terms));
      if (watchlistCountEl) watchlistCountEl.textContent = `${loadedCustomWatchlist.length} terms`;
      if (typeof chrome !== 'undefined' && chrome.storage?.local) {
        chrome.storage.local.set({ customWatchlist: loadedCustomWatchlist }, () => {
          saveWatchlistBtn.textContent = '✓ Saved';
          setTimeout(() => { saveWatchlistBtn.textContent = 'Save Watchlist'; }, 1200);
        });
      }
    });
  }

  quickInput.addEventListener('input', () => {
    const res = window.ZeroLeakScanTextSync(quickInput.value, {
      maskMode: 'smart',
      customTerms: loadedCustomWatchlist,
    });
    quickCount.textContent = `${res.detections.length} PII`;
    quickCount.style.color = res.hasPII ? '#FB7185' : '#34D399';
    updateRiskMeterUI(res.risk);
  });

  document.getElementById('btn-quick-mask').addEventListener('click', async () => {
    const res = await window.ZeroLeakScanText(quickInput.value, {
      domain: currentDomain,
      customTerms: loadedCustomWatchlist,
    });
    if (!res.hasPII) return;
    quickInput.value = res.sanitizedText;
    await navigator.clipboard?.writeText(res.sanitizedText).catch(() => {});
    quickCount.textContent = `Masked ${res.detections.length}!`;
    quickCount.style.color = '#34D399';

    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      chrome.storage.local.get({ auditLog: [], totalBlocked: 0 }, (stored) => {
        const updated = [...res.auditEntries, ...(stored.auditLog || [])].slice(0, 250);
        const total = (Number(stored.totalBlocked) || 0) + res.auditEntries.length;
        chrome.storage.local.set({ auditLog: updated, totalBlocked: total });
      });
    }
  });

  document.getElementById('btn-open-workbench').addEventListener('click', () => {
    const url = (typeof chrome !== 'undefined' && chrome.runtime?.getURL)
      ? chrome.runtime.getURL('scanner.html')
      : 'scanner.html';
    if (typeof chrome !== 'undefined' && chrome.tabs?.create) {
      chrome.tabs.create({ url });
    } else {
      window.open(url, '_blank');
    }
  });

  if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local') return;
      if (changes.totalBlocked) totalBlockedEl.textContent = String(changes.totalBlocked.newValue || 0);
      if (changes.auditLog) renderAuditRows(changes.auditLog.newValue);
    });
  }

  detectActiveTabDomain();
})();
