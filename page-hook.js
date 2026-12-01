/**
 * ZeroLeak // MAIN-World Detached File Input Hook
 * Ensures dynamically created detached <input type="file"> (used by ChatGPT, Gemini, Claude, etc.)
 * are temporarily attached to the DOM when .click() is called so ZeroLeak's capture listener sees them.
 */
(function () {
  'use strict';
  if (window.__zeroLeakMainHookInstalled) return;
  window.__zeroLeakMainHookInstalled = true;

  const origClick = HTMLInputElement.prototype.click;
  HTMLInputElement.prototype.click = function () {
    try {
      if (this && this.type === 'file' && !this.isConnected) {
        let bin = document.getElementById('__zeroleak_file_bin');
        if (!bin) {
          bin = document.createElement('div');
          bin.id = '__zeroleak_file_bin';
          bin.style.cssText = 'position:fixed;width:0;height:0;overflow:hidden;opacity:0;pointer-events:none;';
          (document.body || document.documentElement).appendChild(bin);
        }
        bin.appendChild(this);
      }
    } catch (e) {
      // Ignore DOM restrictions
    }
    return origClick.apply(this, arguments);
  };
})();
