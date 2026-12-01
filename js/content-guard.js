/**
 * ZeroLeak Content Guard for LLM Web Apps (ChatGPT, Claude, Gemini, Perplexity)
 * 100% Local Scanning + 1-Click Mask Before Send + Local Token Restoration
 */
(function () {
  'use strict';

  const PII = window.ZeroLeakPII;
  if (!PII) return;

  let guardEnabled = true;
  let localVault = {};

  if (typeof chrome !== 'undefined' && chrome.storage?.local) {
    chrome.storage.local.get({ siteGuardEnabled: true }, (res) => {
      guardEnabled = Boolean(res.siteGuardEnabled);
      updateBadgeVisibility();
    });
    chrome.storage.onChanged.addListener((changes) => {
      if (changes.siteGuardEnabled) {
        guardEnabled = Boolean(changes.siteGuardEnabled.newValue);
        updateBadgeVisibility();
      }
    });
  }

  function findActivePromptBox() {
    const selectors = [
      '#prompt-textarea',
      'textarea[data-id]',
      'div[contenteditable="true"][role="textbox"]',
      'div.ProseMirror[contenteditable="true"]',
      'rich-textarea div[contenteditable="true"]',
      'textarea',
    ];
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      if (el && el.offsetParent !== null) return el;
    }
    return null;
  }

  function getBoxText(el) {
    if (!el) return '';
    return el.tagName === 'TEXTAREA' || el.tagName === 'INPUT'
      ? el.value
      : (el.innerText || el.textContent || '');
  }

  function setBoxText(el, newText) {
    if (!el) return;
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      el.value = newText;
      el.dispatchEvent(new Event('input', { bubbles: true }));
    } else {
      el.focus();
      el.innerText = newText;
      el.dispatchEvent(new InputEvent('input', { bubbles: true, data: newText }));
    }
  }

  // Build floating non-intrusive ZeroLeak Shield bar
  const bar = document.createElement('div');
  bar.id = 'zeroleak-floating-guard';
  bar.style.cssText = [
    'position:fixed',
    'bottom:16px',
    'right:16px',
    'z-index:2147483647',
    'background:#0B0F19',
    'color:#E2E8F0',
    'border:1px solid #334155',
    'border-radius:10px',
    'padding:8px 12px',
    'font-family:system-ui,sans-serif',
    'font-size:12px',
    'display:flex',
    'align-items:center',
    'gap:8px',
    'box-shadow:0 10px 30px rgba(0,0,0,0.45)',
  ].join(';');

  bar.innerHTML = `
    <span style="font-weight:700;color:#34D399;">🛡️ ZeroLeak</span>
    <span id="zl-cg-status" style="font-family:monospace;font-size:11px;color:#94A3B8;">Scanning...</span>
    <button id="zl-cg-mask" type="button" style="background:#059669;color:#fff;border:none;border-radius:6px;padding:4px 8px;font-size:11px;font-weight:600;cursor:pointer;">Mask Prompt</button>
    <button id="zl-cg-restore" type="button" style="background:#1E293B;color:#7DD3FC;border:1px solid #334155;border-radius:6px;padding:4px 8px;font-size:11px;cursor:pointer;">Restore Clipboard</button>
  `;
  document.documentElement.appendChild(bar);

  function updateBadgeVisibility() {
    bar.style.display = guardEnabled ? 'flex' : 'none';
  }

  async function scanActiveBox() {
    if (!guardEnabled) return;
    const box = findActivePromptBox();
    const statusEl = document.getElementById('zl-cg-status');
    if (!box || !statusEl) return;

    const text = getBoxText(box);
    const dets = PII.mergeAndResolveDetections(PII.detectRuleAndContextPII(text), [], null);
    if (dets.length === 0) {
      statusEl.textContent = '0 PII • Safe';
      statusEl.style.color = '#34D399';
      bar.style.borderColor = 'rgba(16,185,129,0.45)';
    } else {
      const types = [...new Set(dets.map(d => d.type))].slice(0, 3).join(', ');
      statusEl.textContent = `${dets.length} PII (${types})`;
      statusEl.style.color = '#FB7185';
      bar.style.borderColor = 'rgba(244,63,94,0.7)';
    }
  }

  document.getElementById('zl-cg-mask').addEventListener('click', async () => {
    const box = findActivePromptBox();
    if (!box) return;
    const text = getBoxText(box);
    const dets = PII.mergeAndResolveDetections(PII.detectRuleAndContextPII(text), [], null);
    if (!dets.length) return;
    const { sanitizedText, tokenVault } = await PII.applyMaskingWithVault(text, dets, 'token');
    localVault = { ...localVault, ...tokenVault };
    setBoxText(box, sanitizedText);
    scanActiveBox();
  });

  document.getElementById('zl-cg-restore').addEventListener('click', async () => {
    try {
      const clip = await navigator.clipboard.readText();
      const restored = PII.restoreTokensFromVault(clip, localVault);
      await navigator.clipboard.writeText(restored);
      const statusEl = document.getElementById('zl-cg-status');
      if (statusEl) {
        statusEl.textContent = 'Clipboard Restored!';
        statusEl.style.color = '#38BDF8';
      }
    } catch (e) {
      // Clipboard read permission denied
    }
  });

  // Intercept Enter key if critical Luhn/Verhoeff/API-Key PII is still unmasked
  document.addEventListener('keydown', (e) => {
    if (!guardEnabled) return;
    if (e.key === 'Enter' && !e.shiftKey) {
      const box = findActivePromptBox();
      if (!box || (document.activeElement !== box && !box.contains(document.activeElement))) return;
      const text = getBoxText(box);
      const dets = PII.mergeAndResolveDetections(PII.detectRuleAndContextPII(text), [], null);
      const critical = dets.filter(d => ['CREDIT_CARD', 'AADHAAR', 'PAN_CARD', 'SSN', 'API_KEY'].includes(d.type));
      if (critical.length > 0) {
        const proceed = window.confirm(
          `ZeroLeak Guard detected ${critical.length} unredacted sensitive item(s): ${critical.map(c => c.type).join(', ')}.\n\nClick Cancel to keep editing and click "Mask Prompt", or OK to send anyway.`
        );
        if (!proceed) {
          e.preventDefault();
          e.stopPropagation();
        }
      }
    }
  }, true);

  setInterval(scanActiveBox, 900);
  updateBadgeVisibility();
})();
