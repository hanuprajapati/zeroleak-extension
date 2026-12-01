/**
 * ZeroLeak Local ONNX Runtime Web NER Engine
 * Runs quantized dslim/distilbert-NER (65MB INT8 ONNX) 100% locally in browser WASM.
 */
(function (globalScope) {
  'use strict';

  class LocalOnnxNerEngine {
    constructor() {
      this.session = null;
      this.vocab = null;
      this.id2label = null;
      this.clsId = 101;
      this.sepId = 102;
      this.unkId = 100;
      this.ready = false;
      this.loading = false;
      this.status = 'idle'; // idle | loading | ready | unavailable
      this.lastError = null;
    }

    async init(basePath = './vendor') {
      if (this.ready) return true;
      if (this.loading) return false;
      if (typeof globalScope.ort === 'undefined') {
        this.status = 'unavailable';
        this.lastError = 'onnxruntime-web (ort.min.js) not loaded';
        return false;
      }

      this.loading = true;
      this.status = 'loading';
      try {
        const ort = globalScope.ort;
        ort.env.wasm.wasmPaths = `${basePath}/ort/`;
        // Single-threaded WASM works everywhere without COOP/COEP headers
        ort.env.wasm.numThreads = 1;
        ort.env.wasm.simd = true;

        const [configResp, vocabResp] = await Promise.all([
          fetch(`${basePath}/models/distilbert-ner/config.json`),
          fetch(`${basePath}/models/distilbert-ner/vocab.txt`),
        ]);
        if (!configResp.ok || !vocabResp.ok) {
          throw new Error('Local DistilBERT NER config/vocab not found');
        }

        const config = await configResp.json();
        this.id2label = config.id2label || {
          '0': 'O', '1': 'B-PER', '2': 'I-PER', '3': 'B-ORG', '4': 'I-ORG',
          '5': 'B-LOC', '6': 'I-LOC', '7': 'B-MISC', '8': 'I-MISC',
        };

        const vocabText = await vocabResp.text();
        const lines = vocabText.split(/\r?\n/);
        this.vocab = new Map();
        for (let i = 0; i < lines.length; i++) {
          const tok = lines[i];
          if (tok.length > 0) this.vocab.set(tok, i);
        }
        this.clsId = this.vocab.get('[CLS]') ?? 101;
        this.sepId = this.vocab.get('[SEP]') ?? 102;
        this.unkId = this.vocab.get('[UNK]') ?? 100;

        this.session = await ort.InferenceSession.create(
          `${basePath}/models/distilbert-ner/model_quantized.onnx`,
          { executionProviders: ['wasm'] }
        );

        this.ready = true;
        this.status = 'ready';
        this.loading = false;
        return true;
      } catch (err) {
        this.status = 'unavailable';
        this.lastError = err.message || String(err);
        this.loading = false;
        return false;
      }
    }

    /**
     * Cased BERT WordPiece tokenizer returning token IDs + character offsets.
     */
    tokenizeWithOffsets(text, maxTokens = 510) {
      // Split words vs punctuation while preserving exact char offsets
      const preTokens = [];
      const tokenRegex = /[\p{L}\p{N}]+|[^\s\p{L}\p{N}]/gu;
      let m;
      while ((m = tokenRegex.exec(text)) !== null) {
        preTokens.push({
          word: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }

      const inputIds = [this.clsId];
      const offsets = [null]; // [CLS]

      for (const pt of preTokens) {
        if (inputIds.length >= maxTokens) break;
        const word = pt.word;
        if (word.length > 100) {
          inputIds.push(this.unkId);
          offsets.push({ start: pt.start, end: pt.end, isSubword: false });
          continue;
        }

        let start = 0;
        const subTokens = [];
        let isBad = false;

        while (start < word.length) {
          let end = word.length;
          let matchedId = undefined;

          while (start < end) {
            let substr = word.slice(start, end);
            if (start > 0) substr = '##' + substr;
            if (this.vocab.has(substr)) {
              matchedId = this.vocab.get(substr);
              break;
            }
            end--;
          }

          if (matchedId === undefined) {
            isBad = true;
            break;
          }

          subTokens.push({
            id: matchedId,
            start: pt.start + start,
            end: pt.start + end,
            isSubword: start > 0,
          });
          start = end;
        }

        if (isBad) {
          inputIds.push(this.unkId);
          offsets.push({ start: pt.start, end: pt.end, isSubword: false });
        } else {
          for (const st of subTokens) {
            if (inputIds.length >= maxTokens) break;
            inputIds.push(st.id);
            offsets.push({ start: st.start, end: st.end, isSubword: st.isSubword });
          }
        }
      }

      inputIds.push(this.sepId);
      offsets.push(null); // [SEP]
      return { inputIds, offsets };
    }

    async detectEntities(text) {
      if (!this.ready || !this.session || !text || !text.trim()) return [];
      const ort = globalScope.ort;
      const { inputIds, offsets } = this.tokenizeWithOffsets(text);
      const seqLen = inputIds.length;
      if (seqLen <= 2) return [];

      const idsArr = BigInt64Array.from(inputIds.map(id => BigInt(id)));
      const maskArr = new BigInt64Array(seqLen).fill(1n);

      const feeds = {
        input_ids: new ort.Tensor('int64', idsArr, [1, seqLen]),
        attention_mask: new ort.Tensor('int64', maskArr, [1, seqLen]),
      };

      const outputMap = await this.session.run(feeds);
      const logitsTensor = outputMap.logits || Object.values(outputMap)[0];
      const logits = logitsTensor.data;
      const numLabels = logitsTensor.dims[2];

      const labelToEntity = {
        PER: 'NER_PERSON',
        ORG: 'NER_ORG',
        LOC: 'NER_LOCATION',
      };

      const entities = [];
      let current = null;

      const flushCurrent = () => {
        if (!current) return;
        const val = text.slice(current.start, current.end).trim();
        const avgConf = current.scores.reduce((a, b) => a + b, 0) / current.scores.length;
        if (val.length >= 2 && avgConf >= 0.62) {
          entities.push({
            start: current.start,
            end: current.end,
            value: text.slice(current.start, current.end),
            type: current.entityType,
            layer: 'ONNX_DISTILBERT_NER',
            method: 'ONNX Runtime Web (DistilBERT-NER INT8)',
            confidence: Math.min(0.98, avgConf),
          });
        }
        current = null;
      };

      for (let i = 1; i < seqLen - 1; i++) {
        const off = offsets[i];
        if (!off) continue;

        const base = i * numLabels;
        // Softmax over numLabels
        let maxLogit = -Infinity;
        for (let l = 0; l < numLabels; l++) {
          if (logits[base + l] > maxLogit) maxLogit = logits[base + l];
        }
        let sumExp = 0;
        let bestL = 0;
        let bestProb = 0;
        const exps = new Float32Array(numLabels);
        for (let l = 0; l < numLabels; l++) {
          exps[l] = Math.exp(logits[base + l] - maxLogit);
          sumExp += exps[l];
        }
        for (let l = 0; l < numLabels; l++) {
          const p = exps[l] / sumExp;
          if (p > bestProb) {
            bestProb = p;
            bestL = l;
          }
        }

        const labelStr = this.id2label[String(bestL)] || 'O';
        if (labelStr === 'O' || labelStr.endsWith('MISC')) {
          // If it's a subword continuation of an active entity, extend its end offset
          if (off.isSubword && current) {
            current.end = off.end;
          } else {
            flushCurrent();
          }
          continue;
        }

        const [bio, rawCat] = labelStr.split('-');
        const mappedType = labelToEntity[rawCat];
        if (!mappedType) {
          flushCurrent();
          continue;
        }

        if (bio === 'B' && (!off.isSubword || !current || current.entityType !== mappedType)) {
          flushCurrent();
          current = {
            entityType: mappedType,
            start: off.start,
            end: off.end,
            scores: [bestProb],
          };
        } else if (current && current.entityType === mappedType) {
          current.end = off.end;
          current.scores.push(bestProb);
        } else {
          flushCurrent();
          current = {
            entityType: mappedType,
            start: off.start,
            end: off.end,
            scores: [bestProb],
          };
        }
      }
      flushCurrent();

      return entities;
    }
  }

  globalScope.ZeroLeakOnnxNer = new LocalOnnxNerEngine();
})(typeof window !== 'undefined' ? window : globalThis);
