/**
 * ZeroLeak // Offscreen Document (MediaPipe BlazeFace + Preprocessed Tesseract OCR)
 * Runs 100% locally inside chrome-extension:// origin without webpage CSP restrictions.
 */
(function () {
  'use strict';

  let faceDetector = null;
  let faceInitPromise = null;
  let ocrWorker = null;
  let ocrInitPromise = null;

  async function getFaceDetector() {
    if (faceDetector) return faceDetector;
    if (faceInitPromise) return faceInitPromise;

    faceInitPromise = (async () => {
      const visionMod = await import('./vendor/mediapipe/vision_bundle.mjs');
      const { FilesetResolver, FaceDetector } = visionMod;
      const fileset = await FilesetResolver.forVisionTasks('./vendor/mediapipe/wasm');
      faceDetector = await FaceDetector.createFromOptions(fileset, {
        baseOptions: {
          modelAssetPath: './vendor/models/mediapipe/blaze_face_short_range.tflite',
        },
        runningMode: 'IMAGE',
        minDetectionConfidence: 0.42,
      });
      return faceDetector;
    })();

    return faceInitPromise;
  }

  async function getOcrWorker() {
    if (ocrWorker) return ocrWorker;
    if (ocrInitPromise) return ocrInitPromise;
    if (typeof window.Tesseract === 'undefined') return null;

    ocrInitPromise = (async () => {
      const worker = await window.Tesseract.createWorker('eng', 1, {
        workerPath: './vendor/tesseract/worker.min.js',
        corePath: './vendor/tesseract/tesseract-core-simd.wasm.js',
        langPath: './vendor/tesseract',
        workerBlobURL: false,
        gzip: false,
      });
      await worker.setParameters({ tessedit_pageseg_mode: '11' });
      ocrWorker = worker;
      return ocrWorker;
    })();

    return ocrInitPromise;
  }

  function loadDataUrlToCanvas(dataUrl) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onerror = () => reject(new Error('Failed to decode image in offscreen'));
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = img.width;
        canvas.height = img.height;
        canvas.getContext('2d').drawImage(img, 0, 0);
        resolve(canvas);
      };
      img.src = dataUrl;
    });
  }

  function preprocessForOcr(srcCanvas, forceInvert = null) {
    const scale = srcCanvas.width < 1200 ? 2 : 1;
    const out = document.createElement('canvas');
    out.width = srcCanvas.width * scale;
    out.height = srcCanvas.height * scale;
    const ctx = out.getContext('2d');
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(srcCanvas, 0, 0, out.width, out.height);

    const imgData = ctx.getImageData(0, 0, out.width, out.height);
    const d = imgData.data;

    let lumSum = 0;
    let samples = 0;
    for (let i = 0; i < d.length; i += 64) {
      lumSum += 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
      samples++;
    }
    const meanLum = samples ? lumSum / samples : 128;
    const shouldInvert = forceInvert !== null ? forceInvert : (meanLum < 122);

    for (let i = 0; i < d.length; i += 4) {
      let lum = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
      if (shouldInvert) lum = 255 - lum;
      lum = Math.max(0, Math.min(255, (lum - 128) * 1.22 + 128));
      d[i] = d[i + 1] = d[i + 2] = lum;
    }
    ctx.putImageData(imgData, 0, 0);
    return { canvas: out, scale, inverted: shouldInvert };
  }

  async function detectQrAndBarcodeScanners(canvas) {
    const regions = [];
    if (typeof window.BarcodeDetector === 'function') {
      try {
        const bDet = new window.BarcodeDetector({
          formats: ['qr_code', 'pdf417', 'aztec', 'data_matrix', 'code_128', 'code_39', 'ean_13', 'ean_8', 'upc_a'],
        });
        const codes = await bDet.detect(canvas);
        codes.forEach((c, idx) => {
          const bb = c.boundingBox;
          if (!bb) return;
          regions.push({
            id: `scanner_bd_${idx}_${Date.now()}`,
            x: Math.max(0, Math.round(bb.x - 8)),
            y: Math.max(0, Math.round(bb.y - 8)),
            w: Math.min(canvas.width, Math.round(bb.width + 16)),
            h: Math.min(canvas.height, Math.round(bb.height + 16)),
            label: 'QR_OR_BARCODE_SCANNER',
            layer: 'VISION_BARCODE_API',
            method: `BarcodeDetector (${c.format || 'qr/barcode'})`,
            confidence: 0.98,
          });
        });
      } catch (e) { /* fallback below */ }
    }
    if (regions.length > 0) return regions;

    // Fast Canvas B/W high-frequency square matrix fallback for QR codes
    const w = canvas.width, h = canvas.height;
    const data = canvas.getContext('2d').getImageData(0, 0, w, h).data;
    const cell = 12;
    const gw = Math.floor(w / cell), gh = Math.floor(h / cell);
    const grid = new Uint8Array(gw * gh);

    for (let gy = 0; gy < gh; gy++) {
      for (let gx = 0; gx < gw; gx++) {
        let edgesX = 0, edgesY = 0, lowSat = 0, count = 0;
        const x0 = gx * cell, y0 = gy * cell;
        for (let dy = 0; dy < cell; dy += 2) {
          for (let dx = 0; dx < cell - 2; dx += 2) {
            const i1 = ((y0 + dy) * w + (x0 + dx)) * 4;
            const i2 = ((y0 + dy) * w + (x0 + dx + 2)) * 4;
            const r1 = data[i1], g1 = data[i1 + 1], b1 = data[i1 + 2];
            const l1 = 0.299 * r1 + 0.587 * g1 + 0.114 * b1;
            const l2 = 0.299 * data[i2] + 0.587 * data[i2 + 1] + 0.114 * data[i2 + 2];
            if (Math.abs(l1 - l2) > 95) edgesX++;
            if (dy + 2 < cell) {
              const i3 = ((y0 + dy + 2) * w + (x0 + dx)) * 4;
              const l3 = 0.299 * data[i3] + 0.587 * data[i3 + 1] + 0.114 * data[i3 + 2];
              if (Math.abs(l1 - l3) > 95) edgesY++;
            }
            if (Math.max(r1, g1, b1) - Math.min(r1, g1, b1) < 35) lowSat++;
            count++;
          }
        }
        if (lowSat >= count * 0.78 && edgesX >= 9 && edgesY >= 9) grid[gy * gw + gx] = 1;
      }
    }

    const visited = new Uint8Array(gw * gh);
    for (let gy = 0; gy < gh; gy++) {
      for (let gx = 0; gx < gw; gx++) {
        const s = gy * gw + gx;
        if (grid[s] && !visited[s]) {
          let minX = gx, maxX = gx, minY = gy, maxY = gy, cnt = 0;
          const q = [s];
          visited[s] = 1;
          while (q.length > 0) {
            const c = q.shift();
            const cx = c % gw, cy = Math.floor(c / gw);
            cnt++;
            if (cx < minX) minX = cx; if (cx > maxX) maxX = cx;
            if (cy < minY) minY = cy; if (cy > maxY) maxY = cy;
            for (const n of [c - 1, c + 1, c - gw, c + gw]) {
              if (n >= 0 && n < grid.length && grid[n] && !visited[n]) {
                visited[n] = 1; q.push(n);
              }
            }
          }
          const rw = (maxX - minX + 1) * cell, rh = (maxY - minY + 1) * cell;
          const aspect = rw / Math.max(rh, 1);
          if (cnt >= 10 && rw >= 40 && rh >= 40 && aspect >= 0.7 && aspect <= 1.45) {
            regions.push({
              id: `scanner_cv_${regions.length}_${Date.now()}`,
              x: Math.max(0, minX * cell - 6),
              y: Math.max(0, minY * cell - 6),
              w: Math.min(w, rw + 12),
              h: Math.min(h, rh + 12),
              label: 'QR_OR_BARCODE_SCANNER',
              layer: 'VISION_SCANNER_CV',
              method: 'High-Frequency QR/Barcode Matrix Block',
              confidence: 0.90,
            });
          }
        }
      }
    }
    return regions;
  }

  function checkOcrVisualExtras(textStr) {
    const core = window.ZeroLeakCore;
    const extras = [];
    const cleaned = textStr.replace(/[©°•·]/g, '');
    const spacedIdRegex = /(?:^|[\s:])([0-9OIlSBZ@QD]{4}[\s-]?[0-9OIlSBZ@QD]{4}[\s-]?[0-9OIlSBZ@QD]{4}(?:[\s-]?[0-9OIlSBZ@QD]{4})?)(?=$|[\s,.;:])/g;
    let m;
    while ((m = spacedIdRegex.exec(cleaned)) !== null) {
      const candidate = m[1];
      const digits = candidate
        .replace(/[Oo@QD]/g, '0')
        .replace(/[Il|]/g, '1')
        .replace(/S/g, '5')
        .replace(/B/g, '8')
        .replace(/Z/g, '2')
        .replace(/\D/g, '');
      if (digits.length >= 13 && digits.length <= 19 && core.validateLuhn(digits)) {
        extras.push({ label: 'OCR_CREDIT_CARD', layer: 'TESSERACT+OCR_LUHN', method: 'OCR Normalized Luhn Mod-10', confidence: 0.96 });
      } else if (digits.length === 12 && core.validateVerhoeff(digits)) {
        extras.push({ label: 'OCR_AADHAAR', layer: 'TESSERACT+OCR_VERHOEFF', method: 'OCR Normalized Verhoeff D5', confidence: 0.96 });
      } else if (/^\d{4}[\s-]\d{4}[\s-]\d{4}(?:[\s-]\d{4})?$/.test(candidate.trim())) {
        extras.push({ label: 'OCR_ID_NUMBER', layer: 'TESSERACT+VISUAL_ID', method: 'OCR Grouped 12/16-Digit Card/ID Block', confidence: 0.88 });
      }
    }
    if (/\b(?:DOB|D\.O\.B|Birth|Exp(?:iry)?|Valid\s*Thru)\s*[:\-]?\s*\d{1,2}[-/]\d{1,2}(?:[-/]\d{2,4})?\b/i.test(textStr) ||
        /\b(?:0?[1-9]|[12]\d|3[01])[-/](?:0?[1-9]|1[0-2])[-/](?:19|20)\d{2}\b/.test(textStr)) {
      extras.push({ label: 'OCR_DOB_OR_EXPIRY', layer: 'TESSERACT+REGEX', method: 'OCR Date / DOB Pattern', confidence: 0.90 });
    }
    if (/\b(?:PIN|Pin\s*Code|Pincode)\s*[:\-]?\s*[1-9]\d{5}\b/i.test(textStr) || (/[A-Za-z]{3,}/.test(textStr) && /\b[1-9]\d{5}\b/.test(textStr))) {
      extras.push({ label: 'OCR_NER_LOCATION', layer: 'TESSERACT+GEO', method: 'OCR Address / 6-Digit PIN', confidence: 0.89 });
    }
    if (/\b(?:Colony|Nagar|Vihar|Enclave|Sector\s*\d+|Phase\s*\d+|Block\s*[A-Z0-9]+|Flat\s*No|House\s*No|H\.?\s*No|Tehsil|Taluk|Dist(?:rict)?|Village|Chowk|Marg|Road|Street)\b/i.test(textStr)) {
      extras.push({ label: 'OCR_NER_LOCATION', layer: 'TESSERACT+ADDRESS', method: 'OCR Street/Locality Keyword', confidence: 0.88 });
    }
    if (/\b(?:Pvt\.?\s*Ltd\.?|Private\s+Limited|Ltd\.?|Limited|Inc\.?|Corp\.?|Corporation|LLC|LLP|Technologies|Solutions|Enterprises|University|Institute|Hospital|UIDAI|NSDL|HDFC|ICICI|State\s+Bank|Axis\s+Bank|Infosys|Wipro|TCS)\b/i.test(textStr)) {
      extras.push({ label: 'OCR_NER_ORG', layer: 'TESSERACT+ORG', method: 'OCR Organization / Institution', confidence: 0.89 });
    }
    if (/\b(?:IFSC|A\/C|Acct|Account\s*No|CVV|CVC)\s*[:\-]?\s*[A-Z0-9]{3,18}\b/i.test(textStr)) {
      extras.push({ label: 'OCR_BANK_SECRET', layer: 'TESSERACT+REGEX', method: 'OCR Banking/CVV Keyword Match', confidence: 0.89 });
    }
    return extras;
  }

  function dataUrlToUint8Array(dataUrl) {
    const b64 = String(dataUrl || '').split(',')[1] || '';
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function uint8ArrayToPdfDataUrl(bytes) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return 'data:application/pdf;base64,' + btoa(bin);
  }

  async function extractPdfTextLayerRegions(page, viewport, customWatchlist = []) {
    const regions = [];
    const textContent = await page.getTextContent();
    const items = textContent?.items || [];
    if (items.length === 0 || !window.ZeroLeakScanTextSync) return { regions, lineCount: 0 };

    const lines = [];
    for (const item of items) {
      const str = String(item.str || '').trim();
      if (!str) continue;
      const tx = window.pdfjsLib.Util.transform(viewport.transform, item.transform);
      const x = tx[4];
      const yTop = tx[5] - Math.abs(tx[3] || item.height || 12);
      const h = Math.max(10, Math.abs(tx[3] || item.height || 12) * 1.25);
      const w = Math.max(6, (item.width || 0) * viewport.scale);
      const existing = lines.find(l => Math.abs(l.yTop - yTop) < Math.max(6, h * 0.45));
      if (existing) existing.parts.push({ str, x, yTop, w, h });
      else lines.push({ yTop, parts: [{ str, x, yTop, w, h }] });
    }

    for (let i = 0; i < lines.length; i++) {
      lines[i].parts.sort((a, b) => a.x - b.x);
      const fullText = lines[i].parts.map(p => p.str).join(' ').replace(/\s+/g, ' ').trim();
      if (!fullText) continue;
      const minX = Math.min(...lines[i].parts.map(p => p.x));
      const minY = Math.min(...lines[i].parts.map(p => p.yTop));
      const maxX = Math.max(...lines[i].parts.map(p => p.x + p.w));
      const maxY = Math.max(...lines[i].parts.map(p => p.yTop + p.h));

      const scan = window.ZeroLeakScanTextSync(fullText, { customTerms: customWatchlist });
      const extras = checkOcrVisualExtras(fullText);

      if (scan.detections.length > 0) {
        for (let dIdx = 0; dIdx < scan.detections.length; dIdx++) {
          const det = scan.detections[dIdx];
          const ratioStart = Math.max(0, det.start / Math.max(1, fullText.length));
          const ratioEnd = Math.min(1, det.end / Math.max(1, fullText.length));
          const lineW = maxX - minX;
          regions.push({
            id: `pdf_txt_${i}_${dIdx}_${Date.now()}`,
            x: Math.max(0, Math.round(minX + lineW * ratioStart - 4)),
            y: Math.max(0, Math.round(minY - 2)),
            w: Math.max(14, Math.round(lineW * (ratioEnd - ratioStart) + 8)),
            h: Math.round(maxY - minY + 4),
            label: `OCR_${det.type}`,
            layer: `PDF_TEXT+${det.layer}`,
            method: `PDF Text + ${det.method}`,
            confidence: det.confidence,
          });
        }
      } else if (extras.length > 0) {
        const hit = extras[0];
        regions.push({
          id: `pdf_ex_${i}_${Date.now()}`,
          x: Math.max(0, Math.round(minX - 4)),
          y: Math.max(0, Math.round(minY - 2)),
          w: Math.max(14, Math.round(maxX - minX + 8)),
          h: Math.round(maxY - minY + 4),
          ...hit,
        });
      }
    }
    return { regions, lineCount: lines.length };
  }

  async function detectCanvasRegions(canvas, customWatchlist = [], skipOcr = false) {
    const regions = [];
    const runFace = async () => {
      try {
        const detector = await getFaceDetector();
        const result = detector.detect(canvas);
        if (result && Array.isArray(result.detections)) {
          result.detections.forEach((det, idx) => {
            const bb = det.boundingBox;
            if (!bb) return;
            const rx = Math.max(0, Math.round(bb.originX - bb.width * 0.12));
            const ry = Math.max(0, Math.round(bb.originY - bb.height * 0.15));
            const rw = Math.min(canvas.width - rx, Math.round(bb.width * 1.24));
            const rh = Math.min(canvas.height - ry, Math.round(bb.height * 1.3));
            regions.push({
              id: `face_mp_${idx}_${Date.now()}`,
              x: rx, y: ry, w: rw, h: rh,
              label: 'FACE_BIOMETRIC',
              layer: 'MEDIAPIPE_BLAZEFACE',
              method: 'MediaPipe BlazeFace TFLite',
              confidence: det.categories?.[0]?.score ?? 0.94,
            });
          });
        }
      } catch (e) { /* keep going */ }
    };
    const runQr = async () => {
      try { regions.push(...(await detectQrAndBarcodeScanners(canvas))); } catch (e) { /* keep going */ }
    };
    const jobs = [runFace(), runQr()];
    if (!skipOcr) {
      jobs.push((async () => {
        try {
          const worker = await getOcrWorker();
          if (!worker || !window.ZeroLeakScanTextSync) return;
          const prep1 = preprocessForOcr(canvas, null);
          await worker.setParameters({ tessedit_pageseg_mode: '11' });
          const { data } = await worker.recognize(prep1.canvas);
          const scale = prep1.scale;
          for (let i = 0; i < (data?.lines || []).length; i++) {
            const line = data.lines[i];
            const txt = (line.text || '').replace(/[©°•·]/g, '').trim();
            if (!txt) continue;
            const bbox = line.bbox || {};
            const rx = Math.max(0, Math.round((bbox.x0 || 0) / scale - 4));
            const ry = Math.max(0, Math.round((bbox.y0 || 0) / scale - 3));
            const rw = Math.min(canvas.width - rx, Math.round(((bbox.x1 || 0) - (bbox.x0 || 0)) / scale + 8));
            const rh = Math.min(canvas.height - ry, Math.round(((bbox.y1 || 0) - (bbox.y0 || 0)) / scale + 6));
            const scan = window.ZeroLeakScanTextSync(txt, { customTerms: customWatchlist });
            const extras = checkOcrVisualExtras(txt);
            const hit = scan.detections[0]
              ? { label: `OCR_${scan.detections[0].type}`, layer: `TESSERACT+${scan.detections[0].layer}`, method: `OCR + ${scan.detections[0].method}`, confidence: scan.detections[0].confidence }
              : extras[0];
            if (hit && rw > 8 && rh > 8) regions.push({ id: `ocr_pdf_${i}_${Date.now()}`, x: rx, y: ry, w: rw, h: rh, ...hit });
          }
        } catch (e) { /* keep going */ }
      })());
    }
    await Promise.allSettled(jobs);
    return regions;
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message) return false;

    if (message.type === 'ZEROLEAK_OFFSCREEN_DETECT_PDF') {
      (async () => {
        try {
          if (!window.pdfjsLib) throw new Error('pdfjsLib unavailable');
          window.pdfjsLib.GlobalWorkerOptions.workerSrc = './vendor/pdf/pdf.worker.min.js';
          const pdfBytes = dataUrlToUint8Array(message.dataUrl);
          const pdfDoc = await window.pdfjsLib.getDocument({
            data: pdfBytes,
            disableWorker: true,
            isEvalSupported: false,
          }).promise;
          const maxPages = Math.min(pdfDoc.numPages, 20);
          const pages = [];

          for (let pageNum = 1; pageNum <= maxPages; pageNum++) {
            const page = await pdfDoc.getPage(pageNum);
            const viewport = page.getViewport({ scale: 1.5 });
            const canvas = document.createElement('canvas');
            canvas.width = Math.round(viewport.width);
            canvas.height = Math.round(viewport.height);
            await page.render({ canvasContext: canvas.getContext('2d'), viewport }).promise;

            const nativeRes = await extractPdfTextLayerRegions(page, viewport, message.customWatchlist || []);
            const visualRes = await detectCanvasRegions(canvas, message.customWatchlist || [], nativeRes.lineCount >= 3);
            pages.push({
              pageNum,
              width: canvas.width,
              height: canvas.height,
              previewDataUrl: canvas.toDataURL('image/jpeg', 0.90),
              regions: [...nativeRes.regions, ...visualRes],
            });
          }
          sendResponse({ ok: true, totalPages: pdfDoc.numPages, pages });
        } catch (err) {
          sendResponse({ ok: false, pages: [], error: err?.message || String(err) });
        }
      })();
      return true;
    }

    if (message.type === 'ZEROLEAK_OFFSCREEN_BUILD_PDF') {
      (async () => {
        try {
          if (!window.PDFLib) throw new Error('PDFLib unavailable');
          const outDoc = await window.PDFLib.PDFDocument.create();
          const style = message.style || 'blackout';

          for (const pg of (message.pages || [])) {
            const srcCanvas = await loadDataUrlToCanvas(pg.previewDataUrl);
            const active = Array.isArray(pg.regions) ? pg.regions : [];
            const redactedCanvas = window.ZeroLeakCore.renderRedactedRegionsOnCanvas(srcCanvas, active, style);
            const pngBytes = dataUrlToUint8Array(redactedCanvas.toDataURL('image/png'));
            const pngImg = await outDoc.embedPng(pngBytes);
            const pdfPage = outDoc.addPage([srcCanvas.width, srcCanvas.height]);
            pdfPage.drawImage(pngImg, { x: 0, y: 0, width: srcCanvas.width, height: srcCanvas.height });
          }

          const outBytes = await outDoc.save();
          sendResponse({ ok: true, pdfDataUrl: uint8ArrayToPdfDataUrl(outBytes) });
        } catch (err) {
          sendResponse({ ok: false, error: err?.message || String(err) });
        }
      })();
      return true;
    }

    if (message.type !== 'ZEROLEAK_OFFSCREEN_DETECT') return false;

    (async () => {
      try {
        const canvas = await loadDataUrlToCanvas(message.dataUrl);
        const regions = [];

        const runFaceDetect = async () => {
          try {
            const detector = await getFaceDetector();
            const result = detector.detect(canvas);
            if (result && Array.isArray(result.detections)) {
              result.detections.forEach((det, idx) => {
                const bb = det.boundingBox;
                if (!bb) return;
                const rx = Math.max(0, Math.round(bb.originX - bb.width * 0.12));
                const ry = Math.max(0, Math.round(bb.originY - bb.height * 0.15));
                const rw = Math.min(canvas.width - rx, Math.round(bb.width * 1.24));
                const rh = Math.min(canvas.height - ry, Math.round(bb.height * 1.3));
                const score = det.categories?.[0]?.score ?? 0.94;
                regions.push({
                  id: `face_mp_${idx}_${Date.now()}`,
                  x: rx, y: ry, w: rw, h: rh,
                  label: 'FACE_BIOMETRIC',
                  layer: 'MEDIAPIPE_BLAZEFACE',
                  method: 'MediaPipe BlazeFace TFLite',
                  confidence: score,
                });
              });
            }
          } catch (e) { /* keep going */ }
        };

        const runScannerDetect = async () => {
          try {
            const scannerBoxes = await detectQrAndBarcodeScanners(canvas);
            regions.push(...scannerBoxes);
          } catch (e) { /* keep going */ }
        };

        const runOcrDetect = async () => {
          try {
            const worker = await getOcrWorker();
            if (!worker || !window.ZeroLeakScanTextSync) return;

            const prep1 = preprocessForOcr(canvas, null);
            await worker.setParameters({ tessedit_pageseg_mode: '11' });
            let { data } = await worker.recognize(prep1.canvas);
            let lines = data?.lines || [];
            let activeScale = prep1.scale;

            if (lines.length < 3) {
              const prep2 = preprocessForOcr(canvas, !prep1.inverted);
              await worker.setParameters({ tessedit_pageseg_mode: '3' });
              const res2 = await worker.recognize(prep2.canvas);
              if ((res2.data?.lines || []).length > lines.length) {
                lines = res2.data.lines;
                activeScale = prep2.scale;
              }
            }

            let pendingNameLines = 0;
            let pendingAddrLines = 0;
            let pendingOrgLines = 0;
            const isPanOrIdDoc = lines.some(l =>
              /(?:INCOME\s*TAX|Permanent\s+Account\s+Number|GOVT\.?\s*OF\s*INDIA|[A-Z]{5}\d{4}[A-Z])/i.test(l.text || '')
            );
            let panHeaderSeen = false;
            let panNamesRemaining = 0;

            const getTightSpanBox = (line, detValue, fallbackBox) => {
              const words = Array.isArray(line.words) ? line.words : [];
              if (!detValue || words.length === 0 || (line.text || '').length < 36) return fallbackBox;
              const tokens = detValue.toLowerCase().split(/\s+/).filter(t => t.length >= 2);
              if (tokens.length === 0) return fallbackBox;
              const matched = words.filter(w => {
                const wt = (w.text || '').toLowerCase().replace(/[^a-z0-9]/g, '');
                return wt && tokens.some(tok => {
                  const ct = tok.replace(/[^a-z0-9]/g, '');
                  return ct && (wt.includes(ct) || ct.includes(wt));
                });
              });
              if (matched.length === 0) return fallbackBox;
              const x0 = Math.min(...matched.map(w => w.bbox?.x0 ?? 0));
              const y0 = Math.min(...matched.map(w => w.bbox?.y0 ?? 0));
              const x1 = Math.max(...matched.map(w => w.bbox?.x1 ?? 0));
              const y1 = Math.max(...matched.map(w => w.bbox?.y1 ?? 0));
              const rx = Math.max(0, Math.round(x0 / activeScale - 4));
              const ry = Math.max(0, Math.round(y0 / activeScale - 3));
              const rw = Math.min(canvas.width - rx, Math.round((x1 - x0) / activeScale + 8));
              const rh = Math.min(canvas.height - ry, Math.round((y1 - y0) / activeScale + 6));
              return (rw > 8 && rh > 8) ? { rx, ry, rw, rh } : fallbackBox;
            };

            for (let i = 0; i < lines.length; i++) {
              const line = lines[i];
              const textStr = (line.text || '').replace(/[©°•·]/g, '').trim();
              if (!textStr) continue;

              const bbox = line.bbox || {};
              const lineBox = {
                rx: Math.max(0, Math.round((bbox.x0 || 0) / activeScale - 6)),
                ry: Math.max(0, Math.round((bbox.y0 || 0) / activeScale - 4)),
                rw: Math.min(canvas.width, Math.round(((bbox.x1 || 0) - (bbox.x0 || 0)) / activeScale + 12)),
                rh: Math.min(canvas.height, Math.round(((bbox.y1 || 0) - (bbox.y0 || 0)) / activeScale + 8)),
              };

              const scan = window.ZeroLeakScanTextSync(textStr, {
                customTerms: Array.isArray(message.customWatchlist) ? message.customWatchlist : [],
              });
              const extras = checkOcrVisualExtras(textStr);

              if (scan.detections.length > 0) {
                for (let dIdx = 0; dIdx < scan.detections.length; dIdx++) {
                  const det = scan.detections[dIdx];
                  const box = getTightSpanBox(line, det.value, lineBox);
                  if (box.rw > 8 && box.rh > 8) {
                    regions.push({
                      id: `ocr_off_${i}_${dIdx}_${Date.now()}`,
                      x: box.rx, y: box.ry, w: box.rw, h: box.rh,
                      label: `OCR_${det.type}`,
                      layer: `TESSERACT+${det.layer}`,
                      method: `OCR + ${det.method}`,
                      confidence: Math.min(0.98, det.confidence),
                    });
                  }
                }
                pendingAddrLines = 0;
                pendingOrgLines = 0;
                pendingNameLines = 0;
              } else if (extras.length > 0) {
                const hit = extras[0];
                if (lineBox.rw > 8 && lineBox.rh > 8) {
                  regions.push({
                    id: `ocr_off_ex_${i}_${Date.now()}`,
                    x: lineBox.rx, y: lineBox.ry, w: lineBox.rw, h: lineBox.rh,
                    label: hit.label,
                    layer: hit.layer,
                    method: hit.method,
                    confidence: Math.min(0.98, hit.confidence),
                  });
                }
              } else {
                const isOtherFieldLabel = /^(?:DOB|D\.O\.B|Gender|Male|Female|PAN|Aadhaar|Email|Phone|Mobile|Card|Valid|Issued|Signature|Capacity|Census|Date|Time|Allegation|Facility\s*Type)\b/i.test(textStr);
                let contHit = null;
                if (pendingAddrLines > 0 && !isOtherFieldLabel && (textStr.length >= 4 || /^\d{5}(?:-\d{4})?$/.test(textStr))) {
                  contHit = { label: 'OCR_NER_LOCATION', layer: 'TESSERACT+MULTILINE_ADDR', method: 'OCR Multi-line Address/City/ZIP', confidence: 0.88 };
                  pendingAddrLines--;
                } else if (pendingOrgLines > 0 && !isOtherFieldLabel && textStr.length >= 3) {
                  contHit = { label: 'OCR_NER_ORG', layer: 'TESSERACT+MULTILINE_ORG', method: 'OCR Multi-line Organization/Facility', confidence: 0.87 };
                  pendingOrgLines--;
                } else if (pendingNameLines > 0 && !isOtherFieldLabel && /^[A-Za-z][A-Za-z.,\s]{2,48}$/.test(textStr)) {
                  contHit = { label: 'OCR_NER_PERSON', layer: 'TESSERACT+MULTILINE_NAME', method: 'OCR Multi-line Person/Director Name', confidence: 0.88 };
                  pendingNameLines--;
                } else if (isPanOrIdDoc && panNamesRemaining > 0 && /^[A-Za-z][A-Za-z.\s]{4,40}$/.test(textStr) &&
                           !/^(?:GOVT|GOVERNMENT|INDIA|INCOME|TAX|DEPARTMENT|PERMANENT|ACCOUNT|NUMBER|SIGNATURE|FATHER|NAME)/i.test(textStr)) {
                  contHit = { label: 'OCR_NER_PERSON', layer: 'TESSERACT+PAN_CARD_NAME', method: 'PAN Card Holder / Father Name', confidence: 0.91 };
                  panNamesRemaining--;
                } else if (isPanOrIdDoc && i + 1 < lines.length && /\bSignature\b/i.test(lines[i + 1].text || '') &&
                           /^[A-Za-z][A-Za-z.\s]{3,40}$/.test(textStr)) {
                  contHit = { label: 'OCR_NER_PERSON', layer: 'TESSERACT+PAN_SIGNATURE', method: 'PAN Card Signature / Name', confidence: 0.89 };
                } else if (isOtherFieldLabel) {
                  pendingAddrLines = 0;
                  pendingOrgLines = 0;
                  pendingNameLines = 0;
                }

                if (contHit && lineBox.rw > 8 && lineBox.rh > 8) {
                  regions.push({
                    id: `ocr_off_c_${i}_${Date.now()}`,
                    x: lineBox.rx, y: lineBox.ry, w: lineBox.rw, h: lineBox.rh,
                    label: contHit.label,
                    layer: contHit.layer,
                    method: contHit.method,
                    confidence: contHit.confidence,
                  });
                }
              }

              if (isPanOrIdDoc && !panHeaderSeen && /(?:INCOME\s*TAX|GOVT\.?\s*OF)/i.test(textStr)) {
                panHeaderSeen = true;
                panNamesRemaining = 2;
              }

              // Trigger continuation ONLY if label didn't already have its value on the same line
              if (/^\s*(?:Address|Permanent\s+Address|Present\s+Address|Addr|Residence|City|Zip\s*Code|ZIP|Postal\s*Code)\s*[:\-]?\s*$/i.test(textStr)) pendingAddrLines = 1;
              if (/^\s*(?:Company|Organization|Organisation|Org|Employer|Facility\s*Name|Issued\s*By|Bank|Institute|University|Department|Hospital)\s*[:\-]?\s*$/i.test(textStr)) pendingOrgLines = 1;
              if (/^\s*(?:Name|Father(?:'s)?\s*Name|Mother(?:'s)?\s*Name|Applicant|Holder|Administrator|Met\s*With|Evaluator|S\/O|D\/O|W\/O|C\/O)\s*[:\-]?\s*$/i.test(textStr)) pendingNameLines = 1;
            }
          } catch (e) { /* return whatever regions succeeded */ }
        };

        await Promise.allSettled([runFaceDetect(), runScannerDetect(), runOcrDetect()]);
        sendResponse({ ok: true, regions });
      } catch (err) {
        sendResponse({ ok: false, regions: [], error: err?.message || String(err) });
      }
    })();

    return true;
  });
})();
