(function () {
  'use strict';

  const PII = window.ZeroLeakPII;
  const inputEl = document.getElementById('popup-input');
  const outputEl = document.getElementById('popup-output');
  const countEl = document.getElementById('popup-count');
  const guardToggle = document.getElementById('toggle-site-guard');

  async function scanPopupText() {
    const text = inputEl.value;
    const dets = PII.mergeAndResolveDetections(PII.detectRuleAndContextPII(text), [], null);
    const { sanitizedText } = await PII.applyMaskingWithVault(text, dets, 'token');
    countEl.textContent = `${dets.length} PII`;
    countEl.style.color = dets.length > 0 ? '#FB7185' : '#34D399';
    outputEl.textContent = sanitizedText || '// Sanitized preview...';
    return sanitizedText;
  }

  inputEl.addEventListener('input', scanPopupText);

  document.getElementById('btn-popup-mask').addEventListener('click', async () => {
    const masked = await scanPopupText();
    if (masked) {
      await navigator.clipboard?.writeText(masked).catch(() => {});
      countEl.textContent = 'Copied Safe!';
    }
  });

  document.getElementById('btn-open-full').addEventListener('click', () => {
    const url = typeof chrome !== 'undefined' && chrome.runtime?.getURL
      ? chrome.runtime.getURL('scanner.html')
      : 'scanner.html';
    if (typeof chrome !== 'undefined' && chrome.tabs?.create) {
      chrome.tabs.create({ url });
    } else {
      window.open(url, '_blank');
    }
  });

  if (typeof chrome !== 'undefined' && chrome.storage?.local) {
    chrome.storage.local.get({ siteGuardEnabled: true }, (res) => {
      guardToggle.checked = Boolean(res.siteGuardEnabled);
    });
    guardToggle.addEventListener('change', () => {
      chrome.storage.local.set({ siteGuardEnabled: guardToggle.checked });
    });
  }

  scanPopupText();
})();
