/**
 * ZeroLeak // MV3 Background Service Worker
 * Bridges content scripts to an isolated Offscreen Document running MediaPipe BlazeFace WASM
 * safely outside webpage CSP restrictions.
 */
let creatingOffscreen = null;

async function ensureOffscreenDocument() {
  if (!chrome.offscreen) return false;
  const offscreenUrl = chrome.runtime.getURL('offscreen.html');

  if (typeof chrome.runtime.getContexts === 'function') {
    const contexts = await chrome.runtime.getContexts({
      contextTypes: ['OFFSCREEN_DOCUMENT'],
      documentUrls: [offscreenUrl],
    });
    if (contexts.length > 0) return true;
  }

  if (creatingOffscreen) {
    await creatingOffscreen;
    return true;
  }

  creatingOffscreen = chrome.offscreen.createDocument({
    url: 'offscreen.html',
    reasons: ['DOM_SCRAPING'],
    justification: 'Run local MediaPipe BlazeFace WASM face detection on uploaded images without webpage CSP restrictions.',
  });

  try {
    await creatingOffscreen;
    return true;
  } finally {
    creatingOffscreen = null;
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message) return false;

  const routeMap = {
    ZEROLEAK_DETECT_IMAGE: 'ZEROLEAK_OFFSCREEN_DETECT',
    ZEROLEAK_DETECT_PDF: 'ZEROLEAK_OFFSCREEN_DETECT_PDF',
    ZEROLEAK_BUILD_PDF: 'ZEROLEAK_OFFSCREEN_BUILD_PDF',
  };
  const offscreenType = routeMap[message.type];
  if (!offscreenType) return false;

  (async () => {
    try {
      const ok = await ensureOffscreenDocument();
      if (!ok) {
        sendResponse({ ok: false, regions: [] });
        return;
      }
      const resp = await chrome.runtime.sendMessage({
        ...message,
        type: offscreenType,
      });
      sendResponse(resp || { ok: false, regions: [] });
    } catch (err) {
      sendResponse({ ok: false, regions: [], error: err?.message || String(err) });
    }
  })();

  return true; // keep async channel open
});
