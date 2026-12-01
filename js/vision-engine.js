/**
 * ZeroLeak Local Visual & OCR Engine (Browser / Chrome Extension)
 * - MediaPipe Tasks Vision (BlazeFace .tflite + local WASM)
 * - OpenCV.js (QRCodeDetector + CLAHE/Contrast Preprocessing)
 * - Tesseract.js (100% Local WASM OCR with 2x Upscale, Auto-Invert, PSM 11, Row Grouping & PII Correlation)
 */
(function (globalScope) {
  'use strict';

  /**
   * Preprocess a canvas for maximum OCR accuracy on dark UIs, small fonts, and camera photos:
   * - Measures mean luminance to auto-invert dark-mode screenshots
   * - Upscales small images (width < 1200) by 2x with high-quality smoothing
   * - Applies grayscale + contrast stretch
   */
  function preprocessCanvasForOcr(srcCanvas, forceInvert = null) {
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
    const step = 16;
    let samples = 0;
    for (let i = 0; i < d.length; i += 4 * step) {
      lumSum += 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
      samples++;
    }
    const meanLum = samples ? lumSum / samples : 128;
    const shouldInvert = forceInvert !== null ? forceInvert : (meanLum < 122);

    for (let i = 0; i < d.length; i += 4) {
      let lum = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
      if (shouldInvert) lum = 255 - lum;
      // Gentle contrast boost preserves character edges without creating artifacts
      lum = Math.max(0, Math.min(255, (lum - 128) * 1.22 + 128));
      d[i] = d[i + 1] = d[i + 2] = lum;
    }
    ctx.putImageData(imgData, 0, 0);
    return { canvas: out, scale, inverted: shouldInvert };
  }

  /**
   * Normalize common OCR character confusions inside numeric ID candidates
   * (e.g. '4532 O151 1283 0366' or stray symbol before digits).
   */
  function detectOcrVisualPiiExtras(textStr, piiApi) {
    const extras = [];
    // Clean stray OCR symbols adjacent to digits like © or °
    const cleaned = textStr.replace(/[©°•·]/g, '');
    const spacedIdRegex = /(?:^|[\s:])([0-9OIlSBZ@QD]{4}[\s-]?[0-9OIlSBZ@QD]{4}[\s-]?[0-9OIlSBZ@QD]{4}(?:[\s-]?[0-9OIlSBZ@QD]{4})?)(?=$|[\s,.;:])/g;
    let m;
    while ((m = spacedIdRegex.exec(cleaned)) !== null) {
      const candidate = m[1];
      const normalizedDigits = candidate
        .replace(/[Oo@QD]/g, '0')
        .replace(/[Il|]/g, '1')
        .replace(/S/g, '5')
        .replace(/B/g, '8')
        .replace(/Z/g, '2')
        .replace(/\D/g, '');

      if (normalizedDigits.length >= 13 && normalizedDigits.length <= 19 && piiApi.validateLuhn(normalizedDigits)) {
        extras.push({ type: 'CREDIT_CARD', layer: 'TESSERACT+OCR_LUHN', method: 'OCR Normalized Luhn Mod-10', confidence: 0.96 });
      } else if (normalizedDigits.length === 12 && piiApi.validateVerhoeff(normalizedDigits)) {
        extras.push({ type: 'AADHAAR', layer: 'TESSERACT+OCR_VERHOEFF', method: 'OCR Normalized Verhoeff D5', confidence: 0.96 });
      } else if (/^\d{4}[\s-]\d{4}[\s-]\d{4}(?:[\s-]\d{4})?$/.test(candidate.trim())) {
        extras.push({ type: 'ID_NUMBER', layer: 'TESSERACT+VISUAL_ID', method: 'OCR Grouped 12/16-Digit Card/ID Block', confidence: 0.88 });
      }
    }

    if (/\b(?:DOB|D\.O\.B|Birth|Exp(?:iry)?|Valid\s*Thru)\s*[:\-]?\s*\d{1,2}[-/]\d{1,2}(?:[-/]\d{2,4})?\b/i.test(textStr) ||
        /\b(?:0?[1-9]|[12]\d|3[01])[-/](?:0?[1-9]|1[0-2])[-/](?:19|20)\d{2}\b/.test(textStr)) {
      extras.push({ type: 'DOB_OR_EXPIRY', layer: 'TESSERACT+REGEX', method: 'OCR Date / DOB Pattern', confidence: 0.90 });
    }
    if (/\b(?:IFSC|A\/C|Acct|Account\s*No|CVV|CVC)\s*[:\-]?\s*[A-Z0-9]{3,18}\b/i.test(textStr)) {
      extras.push({ type: 'BANK_SECRET', layer: 'TESSERACT+REGEX', method: 'OCR Banking/CVV Keyword Match', confidence: 0.89 });
    }
    if (/\b(?:PIN|Pin\s*Code|Pincode)\s*[:\-]?\s*[1-9]\d{5}\b/i.test(textStr) || (/[A-Za-z]{3,}/.test(textStr) && /\b[1-9]\d{5}\b/.test(textStr))) {
      extras.push({ type: 'NER_LOCATION', layer: 'TESSERACT+GEO', method: 'OCR Address / 6-Digit PIN', confidence: 0.89 });
    }
    if (/\b(?:Colony|Nagar|Vihar|Enclave|Sector\s*\d+|Phase\s*\d+|Block\s*[A-Z0-9]+|Flat\s*No|House\s*No|H\.?\s*No|Tehsil|Taluk|Dist(?:rict)?|Village|Chowk|Marg|Road|Street)\b/i.test(textStr)) {
      extras.push({ type: 'NER_LOCATION', layer: 'TESSERACT+ADDRESS', method: 'OCR Street/Locality Keyword', confidence: 0.88 });
    }
    if (/\b(?:Pvt\.?\s*Ltd\.?|Private\s+Limited|Ltd\.?|Limited|Inc\.?|Corp\.?|Corporation|LLC|LLP|Technologies|Solutions|Enterprises|University|Institute|Hospital|UIDAI|NSDL|HDFC|ICICI|State\s+Bank|Axis\s+Bank|Infosys|Wipro|TCS)\b/i.test(textStr)) {
      extras.push({ type: 'NER_ORG', layer: 'TESSERACT+ORG', method: 'OCR Organization / Institution', confidence: 0.89 });
    }
    return extras;
  }

  class LocalVisionEngine {
    constructor() {
      this.basePath = './vendor';
      this.faceDetector = null;
      this.mediapipeStatus = 'idle';
      this.opencvStatus = 'idle';
      this.ocrWorker = null;
      this.ocrStatus = 'idle';
      this.lastOcrLines = [];
    }

    async initAll(basePath = './vendor', onStatusChange = null) {
      this.basePath = basePath;
      const notify = () => {
        if (typeof onStatusChange === 'function') onStatusChange(this.getStatus());
      };

      await Promise.allSettled([
        this.initMediaPipe(basePath).finally(notify),
        this.initOpenCV().finally(notify),
        this.initTesseract(basePath).finally(notify),
      ]);
      notify();
      return this.getStatus();
    }

    getStatus() {
      return {
        mediapipe: this.mediapipeStatus,
        opencv: this.opencvStatus,
        ocr: this.ocrStatus,
      };
    }

    async initMediaPipe(basePath) {
      if (this.faceDetector) {
        this.mediapipeStatus = 'ready';
        return true;
      }
      this.mediapipeStatus = 'loading';
      try {
        const visionMod = await import(`${basePath}/mediapipe/vision_bundle.mjs`);
        const { FilesetResolver, FaceDetector } = visionMod;
        const fileset = await FilesetResolver.forVisionTasks(`${basePath}/mediapipe/wasm`);
        this.faceDetector = await FaceDetector.createFromOptions(fileset, {
          baseOptions: {
            modelAssetPath: `${basePath}/models/mediapipe/blaze_face_short_range.tflite`,
          },
          runningMode: 'IMAGE',
          minDetectionConfidence: 0.42,
        });
        this.mediapipeStatus = 'ready';
        return true;
      } catch (err) {
        this.mediapipeStatus = 'fallback';
        return false;
      }
    }

    async initOpenCV() {
      if (typeof globalScope.cv !== 'undefined' && globalScope.cv.Mat) {
        this.opencvStatus = 'ready';
        return true;
      }
      this.opencvStatus = 'loading';
      try {
        const start = Date.now();
        while (Date.now() - start < 8000) {
          if (typeof globalScope.cv !== 'undefined' && typeof globalScope.cv.Mat === 'function') {
            this.opencvStatus = 'ready';
            return true;
          }
          await new Promise(r => setTimeout(r, 150));
        }
        this.opencvStatus = 'fallback';
        return false;
      } catch (e) {
        this.opencvStatus = 'fallback';
        return false;
      }
    }

    async initTesseract(basePath) {
      if (this.ocrWorker) {
        this.ocrStatus = 'ready';
        return true;
      }
      if (typeof globalScope.Tesseract === 'undefined') {
        this.ocrStatus = 'unavailable';
        return false;
      }
      this.ocrStatus = 'loading';
      try {
        // Use uncompressed eng.traineddata + gzip:false so local/extension HTTP servers never fail decompression
        const worker = await globalScope.Tesseract.createWorker('eng', 1, {
          workerPath: `${basePath}/tesseract/worker.min.js`,
          corePath: `${basePath}/tesseract/tesseract-core-simd.wasm.js`,
          langPath: `${basePath}/tesseract`,
          workerBlobURL: false,
          gzip: false,
        });
        await worker.setParameters({ tessedit_pageseg_mode: '11' });
        this.ocrWorker = worker;
        this.ocrStatus = 'ready';
        return true;
      } catch (err) {
        this.ocrStatus = 'unavailable';
        return false;
      }
    }

    async detectAll(srcCanvas, enabledCategories, onnxNerEngine = null) {
      const w = srcCanvas.width;
      const h = srcCanvas.height;
      const regions = [];
      this.lastOcrLines = [];

      // 1. Face Detection: MediaPipe BlazeFace -> Native FaceDetector -> YCbCr Skin Cluster
      let facesFound = false;
      if (this.faceDetector) {
        try {
          const result = this.faceDetector.detect(srcCanvas);
          if (result && Array.isArray(result.detections)) {
            result.detections.forEach((det, idx) => {
              const bb = det.boundingBox;
              if (!bb) return;
              const rx = Math.max(0, Math.round(bb.originX - bb.width * 0.12));
              const ry = Math.max(0, Math.round(bb.originY - bb.height * 0.15));
              const rw = Math.min(w - rx, Math.round(bb.width * 1.24));
              const rh = Math.min(h - ry, Math.round(bb.height * 1.3));
              const score = det.categories?.[0]?.score ?? 0.94;
              regions.push({
                id: `face_mp_${idx}_${Date.now()}`,
                x: rx, y: ry, w: rw, h: rh,
                label: 'FACE_BIOMETRIC',
                layer: 'MEDIAPIPE_BLAZEFACE',
                method: 'MediaPipe BlazeFace TFLite',
                confidence: score,
                enabled: true,
              });
              facesFound = true;
            });
          }
        } catch (e) { /* fall through */ }
      }

      if (!facesFound && 'FaceDetector' in globalScope) {
        try {
          const nativeDet = new globalScope.FaceDetector({ fastMode: true, maxDetectedFaces: 10 });
          const faces = await nativeDet.detect(srcCanvas);
          faces.forEach((f, idx) => {
            regions.push({
              id: `face_native_${idx}`,
              x: Math.max(0, f.boundingBox.x - 10),
              y: Math.max(0, f.boundingBox.y - 10),
              w: Math.min(w, f.boundingBox.width + 20),
              h: Math.min(h, f.boundingBox.height + 20),
              label: 'FACE_BIOMETRIC',
              layer: 'SHAPE_FACE_API',
              method: 'Browser FaceDetector API',
              confidence: 0.95,
              enabled: true,
            });
            facesFound = true;
          });
        } catch (e) { /* fall through */ }
      }

      if (!facesFound) {
        regions.push(...this.detectFacesSkinCluster(srcCanvas));
      }

      // 2. OpenCV.js QR Code Detection
      if (this.opencvStatus === 'ready' && typeof globalScope.cv !== 'undefined') {
        regions.push(...this.detectQrAndBlocksOpenCV(srcCanvas));
      }

      // 3. Tesseract.js Local OCR (2x Upscaled + Auto-Inverted + PSM 11 + Row Grouping)
      let ocrMatchedAny = false;
      if (this.ocrWorker && globalScope.ZeroLeakPII) {
        try {
          const prep1 = preprocessCanvasForOcr(srcCanvas, null);
          await this.ocrWorker.setParameters({ tessedit_pageseg_mode: '11' });
          let { data } = await this.ocrWorker.recognize(prep1.canvas);
          let lines = data?.lines || [];
          let activeScale = prep1.scale;

          // If sparse pass yielded very few lines, run opposite inversion with PSM 3
          if (lines.length < 3) {
            const prep2 = preprocessCanvasForOcr(srcCanvas, !prep1.inverted);
            await this.ocrWorker.setParameters({ tessedit_pageseg_mode: '3' });
            const res2 = await this.ocrWorker.recognize(prep2.canvas);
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

          for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            const rawStr = (line.text || '').trim();
            if (!rawStr) continue;
            const textStr = rawStr.replace(/[©°•·]/g, '');

            const bbox = line.bbox || {};
            const rx = Math.max(0, Math.round((bbox.x0 || 0) / activeScale - 6));
            const ry = Math.max(0, Math.round((bbox.y0 || 0) / activeScale - 4));
            const rw = Math.min(w - rx, Math.round(((bbox.x1 || 0) - (bbox.x0 || 0)) / activeScale + 12));
            const rh = Math.min(h - ry, Math.round(((bbox.y1 || 0) - (bbox.y0 || 0)) / activeScale + 8));

            const ruleHits = globalScope.ZeroLeakPII.detectRuleAndContextPII(textStr, enabledCategories);
            let nerHits = [];
            if (onnxNerEngine && onnxNerEngine.ready) {
              try {
                nerHits = await onnxNerEngine.detectEntities(textStr);
              } catch (e) { /* ignore */ }
            }
            const merged = globalScope.ZeroLeakPII.mergeAndResolveDetections(ruleHits, nerHits, enabledCategories);
            const extraHits = detectOcrVisualPiiExtras(textStr, globalScope.ZeroLeakPII);

            const allHits = [
              ...merged.map(d => ({ type: d.type, layer: `TESSERACT+${d.layer}`, method: `OCR + ${d.method}`, confidence: d.confidence })),
              ...extraHits,
            ];

            const isOtherFieldLabel = /^(?:DOB|D\.O\.B|Gender|Male|Female|PAN|Aadhaar|Email|Phone|Mobile|Card|Valid|Issued|Signature)\b/i.test(textStr);
            if (allHits.length === 0 && pendingAddrLines > 0 && !isOtherFieldLabel && textStr.length >= 4) {
              allHits.push({ type: 'NER_LOCATION', layer: 'TESSERACT+MULTILINE_ADDR', method: 'OCR Multi-line Address Continuation', confidence: 0.87 });
              pendingAddrLines--;
            } else if (allHits.length === 0 && pendingOrgLines > 0 && !isOtherFieldLabel && textStr.length >= 3) {
              allHits.push({ type: 'NER_ORG', layer: 'TESSERACT+MULTILINE_ORG', method: 'OCR Multi-line Organization Continuation', confidence: 0.87 });
              pendingOrgLines--;
            } else if (allHits.length === 0 && pendingNameLines > 0 && !isOtherFieldLabel && /^[A-Za-z][A-Za-z.\s]{2,40}$/.test(textStr)) {
              allHits.push({ type: 'NER_PERSON', layer: 'TESSERACT+MULTILINE_NAME', method: 'OCR Multi-line Name Continuation', confidence: 0.88 });
              pendingNameLines--;
            } else if (allHits.length === 0 && isPanOrIdDoc && panNamesRemaining > 0 && /^[A-Za-z][A-Za-z.\s]{4,40}$/.test(textStr) &&
                       !/^(?:GOVT|GOVERNMENT|INDIA|INCOME|TAX|DEPARTMENT|PERMANENT|ACCOUNT|NUMBER|SIGNATURE|FATHER|NAME)/i.test(textStr)) {
              allHits.push({ type: 'NER_PERSON', layer: 'TESSERACT+PAN_CARD_NAME', method: 'PAN Card Holder / Father Name', confidence: 0.91 });
              panNamesRemaining--;
            } else if (allHits.length === 0 && isPanOrIdDoc && i + 1 < lines.length && /\bSignature\b/i.test(lines[i + 1].text || '') &&
                       /^[A-Za-z][A-Za-z.\s]{3,40}$/.test(textStr)) {
              allHits.push({ type: 'NER_PERSON', layer: 'TESSERACT+PAN_SIGNATURE', method: 'PAN Card Signature / Name', confidence: 0.89 });
            } else if (isOtherFieldLabel) {
              pendingAddrLines = 0;
              pendingOrgLines = 0;
              pendingNameLines = 0;
            }

            if (isPanOrIdDoc && !panHeaderSeen && /(?:INCOME\s*TAX|GOVT\.?\s*OF)/i.test(textStr)) {
              panHeaderSeen = true;
              panNamesRemaining = 2;
            }

            if (/\b(?:Address|Permanent\s+Address|Present\s+Address|Addr|Residence|To)\b\s*[:\-]?/i.test(textStr)) pendingAddrLines = 2;
            if (/\b(?:Company|Organization|Organisation|Org|Employer|Issued\s*By|Bank|Institute|University|Department|Dept\.?|Firm|College|Hospital)\b\s*[:\-]?/i.test(textStr)) pendingOrgLines = 1;
            if (/\b(?:Name|Father(?:'s)?\s*Name|Mother(?:'s)?\s*Name|Applicant|Holder|S\/O|D\/O|W\/O|C\/O)\b\s*[:\-]?/i.test(textStr)) pendingNameLines = 1;

            this.lastOcrLines.push({
              text: textStr,
              conf: Math.round(line.confidence || 0),
              hits: allHits.map(x => x.type),
            });

            if (allHits.length > 0 && rw > 8 && rh > 8) {
              const top = allHits.reduce((a, b) => (b.confidence > a.confidence ? b : a), allHits[0]);
              regions.push({
                id: `ocr_pii_${i}_${Date.now()}`,
                x: rx, y: ry, w: rw, h: rh,
                label: `OCR_${top.type}`,
                layer: top.layer,
                method: top.method,
                confidence: Math.min(0.98, Math.max(0.75, (line.confidence || 85) / 100), top.confidence),
                ocrText: textStr,
                enabled: true,
              });
              ocrMatchedAny = true;
            }
          }
        } catch (err) {
          // Fall back to contrast gradient scan below
        }
      }

      if (!ocrMatchedAny) {
        regions.push(...this.detectHighContrastTextLines(srcCanvas, regions));
      }

      return regions;
    }

    detectQrAndBlocksOpenCV(srcCanvas) {
      const cv = globalScope.cv;
      const results = [];
      let src = null, points = null;
      try {
        src = cv.imread(srcCanvas);
        if (typeof cv.QRCodeDetector === 'function') {
          const qr = new cv.QRCodeDetector();
          points = new cv.Mat();
          const decoded = qr.detectAndDecode(src, points);
          if (!points.empty() && points.rows > 0) {
            const data = points.data32F;
            let minX = srcCanvas.width, maxX = 0, minY = srcCanvas.height, maxY = 0;
            for (let i = 0; i < data.length; i += 2) {
              minX = Math.min(minX, data[i]);
              maxX = Math.max(maxX, data[i]);
              minY = Math.min(minY, data[i + 1]);
              maxY = Math.max(maxY, data[i + 1]);
            }
            const rx = Math.max(0, Math.round(minX - 8));
            const ry = Math.max(0, Math.round(minY - 8));
            const rw = Math.min(srcCanvas.width - rx, Math.round(maxX - minX + 16));
            const rh = Math.min(srcCanvas.height - ry, Math.round(maxY - minY + 16));
            if (rw > 16 && rh > 16) {
              results.push({
                id: `qr_cv_${Date.now()}`,
                x: rx, y: ry, w: rw, h: rh,
                label: 'QR_CODE_SECRET',
                layer: 'OPENCV_QR_DETECTOR',
                method: decoded ? 'OpenCV QRCodeDetector (Decoded)' : 'OpenCV QR Finder Matrix',
                confidence: 0.98,
                ocrText: decoded || '[QR Matrix Detected]',
                enabled: true,
              });
            }
          }
          qr.delete();
        }
      } catch (e) {
        // Ignore if QRCodeDetector unavailable
      } finally {
        if (src) src.delete();
        if (points) points.delete();
      }
      return results;
    }

    detectFacesSkinCluster(srcCanvas) {
      const w = srcCanvas.width;
      const h = srcCanvas.height;
      const ctx = srcCanvas.getContext('2d');
      const imgData = ctx.getImageData(0, 0, w, h).data;
      const step = 4;
      const gridW = Math.ceil(w / step);
      const gridH = Math.ceil(h / step);
      const skinGrid = new Uint8Array(gridW * gridH);

      for (let gy = 0; gy < gridH; gy++) {
        for (let gx = 0; gx < gridW; gx++) {
          const px = gx * step;
          const py = gy * step;
          const idx = (py * w + px) * 4;
          const r = imgData[idx], g = imgData[idx + 1], b = imgData[idx + 2];
          const isRgbSkin = r > 65 && g > 30 && b > 15 &&
            (Math.max(r, g, b) - Math.min(r, g, b) > 10) &&
            Math.abs(r - g) > 8 && r >= g && r > b;
          const cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b;
          const cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b;
          if (isRgbSkin && cr >= 130 && cr <= 178 && cb >= 74 && cb <= 132) {
            skinGrid[gy * gridW + gx] = 1;
          }
        }
      }

      const visited = new Uint8Array(gridW * gridH);
      const regions = [];
      for (let gy = 0; gy < gridH; gy++) {
        for (let gx = 0; gx < gridW; gx++) {
          const startIdx = gy * gridW + gx;
          if (skinGrid[startIdx] && !visited[startIdx]) {
            let minX = gx, maxX = gx, minY = gy, maxY = gy, count = 0;
            const queue = [startIdx];
            visited[startIdx] = 1;
            while (queue.length > 0) {
              const curr = queue.shift();
              const cx = curr % gridW;
              const cy = Math.floor(curr / gridW);
              count++;
              if (cx < minX) minX = cx;
              if (cx > maxX) maxX = cx;
              if (cy < minY) minY = cy;
              if (cy > maxY) maxY = cy;
              for (const n of [curr - 1, curr + 1, curr - gridW, curr + gridW]) {
                if (n >= 0 && n < skinGrid.length && skinGrid[n] && !visited[n]) {
                  visited[n] = 1;
                  queue.push(n);
                }
              }
            }
            const boxW = (maxX - minX + 1) * step;
            const boxH = (maxY - minY + 1) * step;
            const aspect = boxW / Math.max(boxH, 1);
            if (count >= 25 && boxW >= 30 && boxH >= 34 && aspect >= 0.4 && aspect <= 1.85) {
              regions.push({
                id: `face_cv_${regions.length}`,
                x: Math.max(0, minX * step - 12),
                y: Math.max(0, minY * step - 14),
                w: Math.min(w - (minX * step), boxW + 24),
                h: Math.min(h - (minY * step), boxH + 24),
                label: 'FACE_CLUSTER',
                layer: 'VISION_SKIN_CV',
                method: 'YCbCr Skin-Tone Connected Cluster',
                confidence: 0.90,
                enabled: true,
              });
            }
          }
        }
      }
      return regions;
    }

    detectHighContrastTextLines(srcCanvas, existingRegions) {
      const w = srcCanvas.width;
      const h = srcCanvas.height;
      const imgData = srcCanvas.getContext('2d').getImageData(0, 0, w, h).data;
      const regions = [];
      const bandHeight = 16;

      for (let y = 20; y < h - bandHeight; y += 14) {
        let highContrastTransitions = 0;
        let warmAccentPixels = 0;
        let firstX = w, lastX = 0;
        for (let x = 20; x < w - 20; x += 2) {
          const idx = (y * w + x) * 4;
          const nextIdx = (y * w + (x + 2)) * 4;
          const r = imgData[idx], g = imgData[idx + 1], b = imgData[idx + 2];
          const lum1 = 0.299 * r + 0.587 * g + 0.114 * b;
          const lum2 = 0.299 * imgData[nextIdx] + 0.587 * imgData[nextIdx + 1] + 0.114 * imgData[nextIdx + 2];
          if (Math.abs(lum1 - lum2) > 65) {
            highContrastTransitions++;
            if (x < firstX) firstX = x;
            if (x > lastX) lastX = x;
          }
          if (r > 210 && g > 160 && b < 90) {
            warmAccentPixels++;
            if (x < firstX) firstX = x;
            if (x > lastX) lastX = x;
          }
        }
        if ((warmAccentPixels > 18 || highContrastTransitions > 42) && (lastX - firstX) > 90) {
          const cand = {
            id: `edge_block_${regions.length}_${y}`,
            x: Math.max(0, firstX - 10),
            y: Math.max(0, y - 12),
            w: Math.min(w - firstX + 10, (lastX - firstX) + 24),
            h: 30,
            label: 'SENSITIVE_TEXT_REGION',
            layer: 'VISION_EDGE_CV',
            method: 'High-Contrast Text Line Gradient',
            confidence: 0.85,
            enabled: true,
          };
          const overlaps = existingRegions.concat(regions).some(r =>
            Math.abs(r.y - cand.y) < 26 && Math.abs(r.x - cand.x) < 80
          );
          if (!overlaps) regions.push(cand);
        }
      }
      return regions;
    }
  }

  globalScope.ZeroLeakVision = new LocalVisionEngine();
  globalScope.ZeroLeakOcrHelpers = {
    preprocessCanvasForOcr,
    detectOcrVisualPiiExtras,
  };
})(typeof window !== 'undefined' ? window : globalThis);
