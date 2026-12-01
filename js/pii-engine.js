/**
 * ZeroLeak Core PII Engine (Shared between Scanner UI, Chrome Extension Content Script, and Standalone HTML)
 * - Mathematical Checksums: Luhn Mod-10 & Verhoeff Dihedral Group D5
 * - Pattern + Context + Gazetteer Layer (Instant) + Merge with ONNX DistilBERT-NER
 * - Reversible Token Vault & Web Crypto SHA-256 Hashing
 */
(function (globalScope) {
  'use strict';

  const PII_CATEGORIES = [
    { id: 'CREDIT_CARD', label: 'Credit Cards (Luhn)', color: 'rose', enabled: true },
    { id: 'AADHAAR', label: 'Aadhaar (Verhoeff)', color: 'rose', enabled: true },
    { id: 'PAN_CARD', label: 'PAN Card (IN)', color: 'rose', enabled: true },
    { id: 'SSN', label: 'US SSN', color: 'rose', enabled: true },
    { id: 'API_KEY', label: 'API Keys / Tokens', color: 'purple', enabled: true },
    { id: 'JWT_TOKEN', label: 'JWT Bearer Tokens', color: 'purple', enabled: true },
    { id: 'DB_URI', label: 'Database Connection URIs', color: 'purple', enabled: true },
    { id: 'PRIVATE_KEY', label: 'Private / SSH Keys', color: 'purple', enabled: true },
    { id: 'CODE_SECRET', label: '.env / Auth Secrets', color: 'purple', enabled: true },
    { id: 'PROMPT_INJECTION', label: 'Prompt Injection', color: 'rose', enabled: true },
    { id: 'EMAIL', label: 'Email Addresses', color: 'amber', enabled: true },
    { id: 'PHONE', label: 'Phone Numbers', color: 'amber', enabled: true },
    { id: 'IP_ADDRESS', label: 'IPv4 / IPv6', color: 'amber', enabled: true },
    { id: 'NER_PERSON', label: 'Person Names (NER)', color: 'sky', enabled: true },
    { id: 'NER_ORG', label: 'Organizations (NER)', color: 'sky', enabled: true },
    { id: 'NER_LOCATION', label: 'Locations / PIN (NER)', color: 'sky', enabled: true },
  ];

  // -------------------------------------------------------------------------
  // 1. LUHN MOD-10 & VERHOEFF D5 CHECKSUM VALIDATORS
  // -------------------------------------------------------------------------
  function validateLuhn(numberStr) {
    const digits = String(numberStr || '').replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) return false;
    if (/^(\d)\1+$/.test(digits)) return false;

    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let digit = parseInt(digits.charAt(i), 10);
      if (shouldDouble) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      shouldDouble = !shouldDouble;
    }
    return (sum % 10) === 0;
  }

  const VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
  ];

  const VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
  ];

  function validateVerhoeff(numberStr) {
    const digits = String(numberStr || '').replace(/\D/g, '');
    if (digits.length !== 12 || /^[01]/.test(digits)) return false;
    if (/^(\d)\1+$/.test(digits)) return false;

    let c = 0;
    const reversed = digits.split('').reverse().map(Number);
    for (let i = 0; i < reversed.length; i++) {
      c = VERHOEFF_D[c][VERHOEFF_P[i % 8][reversed[i]]];
    }
    return c === 0;
  }

  function generateValidVerhoeff12(base11) {
    const VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];
    let c = 0;
    const reversed = base11.split('').reverse().map(Number);
    for (let i = 0; i < reversed.length; i++) {
      c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][reversed[i]]];
    }
    return base11 + String(VERHOEFF_INV[c]);
  }

  // -------------------------------------------------------------------------
  // 2. STRUCTURAL + CHECKSUM + HEURISTIC NER DETECTOR
  // -------------------------------------------------------------------------
  const COMMON_FIRST_NAMES = new Set([
    'aarav', 'vihaan', 'aditya', 'arjun', 'rohan', 'rahul', 'vikram', 'siddharth', 'karan', 'nikhil',
    'ananya', 'diya', 'priya', 'neha', 'kavya', 'shruti', 'pooja', 'meera', 'sneha', 'ishita',
    'john', 'jane', 'michael', 'sarah', 'david', 'emily', 'robert', 'jessica', 'daniel', 'ashley',
    'james', 'william', 'olivia', 'emma', 'sophia', 'liam', 'noah', 'lucas', 'mason', 'ethan',
    'rajesh', 'suresh', 'ramesh', 'mahesh', 'sunita', 'anita', 'deepak', 'amit', 'sumit', 'varun'
  ]);

  function detectRuleAndContextPII(text, enabledSet) {
    if (!text || !text.trim()) return [];
    const candidates = [];
    const isEnabled = (cat) => !enabledSet || enabledSet.has(cat);

    const addCandidate = (start, end, type, layer, method, confidence) => {
      if (!isEnabled(type)) return;
      const value = text.slice(start, end);
      if (!value || !value.trim()) return;
      candidates.push({ start, end, value, type, layer, method, confidence });
    };

    let m;

    // A. API Keys & Secrets
    const apiKeyRegex = /\b(?:sk-[a-zA-Z0-9_-]{20,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[a-zA-Z0-9-]{16,}|Bearer\s+[a-zA-Z0-9._\-]{20,})\b/g;
    while ((m = apiKeyRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'API_KEY', 'REGEX+ENTROPY', 'Secret Prefix & Token Length Match', 0.99);
    }

    // A2. Code, .env, JWT, DB URI, Private Key & Prompt Injection
    const privateKeyRegex = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]{10,4000}?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g;
    while ((m = privateKeyRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'PRIVATE_KEY', 'CODE_SEC', 'PEM Private Key Block', 0.99);
    }
    const jwtRegex = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
    while ((m = jwtRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'JWT_TOKEN', 'CODE_SEC', 'RFC-7519 JWT Token', 0.98);
    }
    const dbUriRegex = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|mssql):\/\/[^\s"'`<>]{6,}/gi;
    while ((m = dbUriRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'DB_URI', 'CODE_SEC', 'Database Connection URI', 0.99);
    }
    const envSecretRegex = /\b([A-Z][A-Z0-9_]{2,35}(?:SECRET|KEY|TOKEN|PASSWORD|PASSWD|PWD|CREDENTIAL|DSN|WEBHOOK|API_KEY))\s*([=:])\s*(['"]?)([^\s'"\n#,;]{6,})\3/g;
    while ((m = envSecretRegex.exec(text)) !== null) {
      if (!/^(?:your_|example|placeholder|changeme|xxx|<.*>|process\.env\.)/i.test(m[4])) {
        const valStart = m.index + m[0].lastIndexOf(m[4]);
        addCandidate(valStart, valStart + m[4].length, 'CODE_SECRET', 'CODE_SEC', `.env Secret (${m[1]})`, 0.95);
      }
    }
    const promptInjRegex = /\b(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:the\s+)?(?:system|developer)\s+prompt|reveal\s+(?:your|the)\s+(?:system\s+prompt|api\s+keys?|secrets?|cookies)|exfiltrate\s+.*\bto\b|you\s+are\s+now\s+DAN|override\s+all\s+safety)\b[^\n.]{0,80}/gi;
    while ((m = promptInjRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'PROMPT_INJECTION', 'SEC_SHIELD', 'Prompt Injection Directive', 0.96);
    }

    // B. Credit Cards (Luhn Mod-10)
    const ccRegex = /\b(?:\d[ -]*?){13,19}\b/g;
    while ((m = ccRegex.exec(text)) !== null) {
      const raw = m[0].trim();
      const digitsOnly = raw.replace(/\D/g, '');
      if (digitsOnly.length >= 13 && digitsOnly.length <= 19 && validateLuhn(digitsOnly)) {
        addCandidate(m.index, m.index + raw.length, 'CREDIT_CARD', 'REGEX+LUHN', 'Luhn Mod-10 Checksum Passed', 0.99);
      }
    }

    // C. Aadhaar (Verhoeff D5)
    const aadhaarRegex = /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g;
    while ((m = aadhaarRegex.exec(text)) !== null) {
      if (validateVerhoeff(m[0])) {
        addCandidate(m.index, m.index + m[0].length, 'AADHAAR', 'REGEX+VERHOEFF', 'Verhoeff D5 Checksum Passed', 0.99);
      }
    }

    // D. PAN Card (5 letters, 4 digits, 1 letter)
    const panRegex = /\b[A-Z]{5}\d{4}[A-Z]\b/g;
    while ((m = panRegex.exec(text)) !== null) {
      const strictEntityChar = /[ABCFGHLJPT]/.test(m[0][3]);
      addCandidate(m.index, m.index + m[0].length, 'PAN_CARD', 'REGEX+STRUCT', 'ITD PAN 5L-4D-1L Structure Match', strictEntityChar ? 0.98 : 0.94);
    }

    // E. US SSN
    const ssnRegex = /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g;
    while ((m = ssnRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'SSN', 'REGEX+AREA_RULE', 'SSA Area/Group Structure Valid', 0.96);
    }

    // F. Emails
    const emailRegex = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
    while ((m = emailRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'EMAIL', 'REGEX', 'RFC-5322 Email Pattern', 0.98);
    }

    // G. Phone Numbers
    const phoneRegex = /(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b|\+\d{1,3}[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{4}\b|\(\d{3}\)\s*\d{3}[-.\s]\d{4}\b/g;
    while ((m = phoneRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'PHONE', 'REGEX+LOCALE', 'E.164 / IN-Mobile Prefix Pattern', 0.92);
    }

    // H. IPv4
    const ipv4Regex = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
    while ((m = ipv4Regex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'IP_ADDRESS', 'REGEX', 'IPv4 Octet Range Valid', 0.94);
    }

    // I. Heuristic Context / Honorific / Gazetteer NER (instant baseline)
    const contextPersonRegex = /(?:(?:Customer|Client|User|Applicant|Account Holder|Patient|Employee|Agent|Name|From|To|Signed by|Regards|Sincerely|Thanks)\s*[:,\-]\s*)([A-Z][a-z]{1,18}(?:\s+[A-Z][a-z]{1,18}){1,2})/g;
    while ((m = contextPersonRegex.exec(text)) !== null) {
      const fullMatch = m[0];
      const namePart = m[1];
      const nameStart = m.index + fullMatch.lastIndexOf(namePart);
      addCandidate(nameStart, nameStart + namePart.length, 'NER_PERSON', 'LOCAL_NER', 'Contextual Trigger + TitleCase', 0.89);
    }

    const honorificRegex = /\b(?:Mr\.|Mrs\.|Ms\.|Dr\.|Prof\.|Shri|Smt\.)\s+([A-Z][a-z]{1,18}(?:\s+[A-Z][a-z]{1,18}){0,2})/g;
    while ((m = honorificRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_PERSON', 'LOCAL_NER', 'Honorific Prefix + Proper Noun', 0.91);
    }

    const capitalizedPairRegex = /\b([A-Z][a-z]{2,16})\s+([A-Z][a-z]{2,18})\b/g;
    while ((m = capitalizedPairRegex.exec(text)) !== null) {
      if (COMMON_FIRST_NAMES.has(m[1].toLowerCase())) {
        addCandidate(m.index, m.index + m[0].length, 'NER_PERSON', 'LOCAL_NER', 'Name Gazetteer + Surname Heuristic', 0.84);
      }
    }

    const contextOrgRegex = /(?:(?:Company|Organization|Organisation|Org|Employer|Issued\s*By|Bank|Institute|University|Department|Dept\.?|Firm|College|Hospital|Agency)\s*[:,\-]\s*)([A-Z0-9][A-Za-z0-9&.,'\-\s]{2,52}?)(?=$|\n|\s{2,}|[,;|])/g;
    while ((m = contextOrgRegex.exec(text)) !== null) {
      const orgPart = m[1].trim();
      if (orgPart.length >= 3) {
        const orgStart = m.index + m[0].lastIndexOf(orgPart);
        addCandidate(orgStart, orgStart + orgPart.length, 'NER_ORG', 'LOCAL_NER', 'Contextual Organization Trigger', 0.92);
      }
    }

    const orgSuffixes = /\b([A-Z][A-Za-z0-9&.'-]+(?:\s+[A-Z0-9][A-Za-z0-9&.'-]+){0,4}\s+(?:Pvt\.?\s*Ltd\.?|Private\s+Limited|Ltd\.?|Limited|Inc\.?|Corp\.?|Corporation|LLC|LLP|Technologies|Tech|Systems|Bank|Financial|Solutions|Services|Enterprises|Industries|Healthcare|Labs|University|Institute|Hospital|Foundation|Consultancy|Associates|FinTech))\b/g;
    while ((m = orgSuffixes.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_ORG', 'LOCAL_NER', 'Corporate / Institutional Suffix', 0.90);
    }

    const knownOrgRegex = /\b(?:UIDAI|Unique Identification Authority of India|NSDL|Income Tax Department|State Bank of India|HDFC\s*Bank|ICICI\s*Bank|Axis\s*Bank|Kotak\s*Mahindra|Infosys|TCS|Tata\s*Consultancy|Wipro|Reliance\s*Industries|Google|Microsoft|Amazon|Flipkart|Razorpay|PhonePe|Paytm)\b/gi;
    while ((m = knownOrgRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_ORG', 'LOCAL_NER', 'Known Organization / Authority', 0.91);
    }

    const contextAddressRegex = /(?:(?:Permanent\s+Address|Present\s+Address|Residential\s+Address|Current\s+Address|Address|Addr|Residence)\s*[:,\-]\s*)([^\n]{8,140})/gi;
    while ((m = contextAddressRegex.exec(text)) !== null) {
      const addrPart = m[1].trim();
      const addrStart = m.index + m[0].lastIndexOf(addrPart);
      addCandidate(addrStart, addrStart + addrPart.length, 'NER_LOCATION', 'LOCAL_NER', 'Contextual Address Trigger', 0.93);
    }

    const locPattern = /\b((?:Flat|House|H\.?\s*No\.?|Plot|Door|Room|Floor|Block|Sector|Phase)?\s*\d{1,5}[A-Za-z0-9\/\-]*[\s,]+[A-Za-z0-9.\s,\-]{2,42}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Marg|Nagar|Colony|Vihar|Enclave|Society|Residency|Apartments?|Cross|Main|Chowk|Tehsil|Taluk|District|Dist\.?|Village|Sector\s*\d+|Phase\s*\d+)(?:[\s,]+[A-Za-z\s]{2,24})*(?:\s*[-–,]?\s*\d{5,6})?)\b/gi;
    while ((m = locPattern.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_LOCATION', 'LOCAL_NER', 'Street / Locality + Postal Structure', 0.90);
    }

    const localityKeywordRegex = /\b([A-Z][A-Za-z0-9\s,\-]{2,36}\b(?:Colony|Nagar|Vihar|Enclave|Sector\s*\d+|Phase\s*\d+|Tehsil|Taluk|District|Chowk|Marg|Road|Street)\b(?:[\s,]+[A-Za-z\s]{2,20})?(?:\s*[-–,]?\s*[1-9]\d{5})?)\b/g;
    while ((m = localityKeywordRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_LOCATION', 'LOCAL_NER', 'Locality / Address Keyword', 0.88);
    }

    const pinCityPattern = /\b((?:Bengaluru|Bangalore|Mumbai|Delhi|New Delhi|Hyderabad|Chennai|Pune|Kolkata|Ahmedabad|Jaipur|Lucknow|Kanpur|Nagpur|Indore|Bhopal|Patna|Surat|Vadodara|Noida|Gurugram|Gurgaon|Chandigarh|Kochi|Karnataka|Maharashtra|Uttar Pradesh|Gujarat|Rajasthan|Tamil Nadu|Telangana|West Bengal|San Francisco|New York|London|Austin|Seattle)\s*[-–,]?\s*\d{5,6})\b/gi;
    while ((m = pinCityPattern.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_LOCATION', 'LOCAL_NER', 'Geo-Gazetteer City/State + PIN/ZIP', 0.90);
    }

    const labelledPinRegex = /\b(?:PIN|Pin\s*Code|Pincode|Postal\s*Code)\s*[:\-]?\s*([1-9]\d{5})\b/gi;
    while ((m = labelledPinRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_LOCATION', 'LOCAL_NER', 'Labelled 6-Digit PIN Code', 0.91);
    }

    return candidates;
  }

  function mergeAndResolveDetections(ruleCandidates, onnxCandidates, enabledSet) {
    const all = [...ruleCandidates];
    for (const oc of onnxCandidates || []) {
      if (!enabledSet || enabledSet.has(oc.type)) {
        all.push(oc);
      }
    }

    all.sort((a, b) => {
      const confDiff = Math.round(b.confidence * 10000) - Math.round(a.confidence * 10000);
      if (confDiff !== 0) return confDiff;
      if (a.start !== b.start) return a.start - b.start;
      return (b.end - b.start) - (a.end - a.start);
    });

    const resolved = [];
    for (const item of all) {
      const overlaps = resolved.some(r => !(item.end <= r.start || item.start >= r.end));
      if (!overlaps) {
        resolved.push(item);
      }
    }
    resolved.sort((a, b) => a.start - b.start);
    return resolved;
  }

  // -------------------------------------------------------------------------
  // 3. MASKING FORMATTER & REVERSIBLE TOKEN VAULT
  // -------------------------------------------------------------------------
  function formatMaskedValue(entity, indexCounter, mode) {
    const val = entity.value;
    if (mode === 'block') {
      return '█'.repeat(Math.min(Math.max(val.length, 6), 18));
    }
    if (mode === 'partial') {
      switch (entity.type) {
        case 'CREDIT_CARD': {
          const digits = val.replace(/\D/g, '');
          return `****-****-****-${digits.slice(-4)}`;
        }
        case 'AADHAAR': {
          const digits = val.replace(/\D/g, '');
          return `XXXX-XXXX-${digits.slice(-4)}`;
        }
        case 'PAN_CARD':
          return `${val.slice(0, 2)}XXXXX${val.slice(-2)}`;
        case 'SSN':
          return `***-**-${val.slice(-4)}`;
        case 'EMAIL': {
          const [u, d] = val.split('@');
          return `${u[0]}***@${d}`;
        }
        case 'PHONE':
          return `${val.slice(0, 4)}****${val.slice(-2)}`;
        case 'API_KEY':
          return `${val.slice(0, 6)}...${val.slice(-4)}`;
        case 'NER_PERSON':
          return val.split(/\s+/).map(p => p[0] + '***').join(' ');
        default:
          return `[${entity.type}_${indexCounter}]`;
      }
    }
    return `[${entity.type}_${indexCounter}]`;
  }

  async function sha256Hex(str) {
    try {
      const encoder = new TextEncoder();
      const data = encoder.encode(str);
      const hashBuffer = await crypto.subtle.digest('SHA-256', data);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    } catch (e) {
      let h = 0x811c9dc5;
      for (let i = 0; i < str.length; i++) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193);
      }
      return 'fallback_' + (h >>> 0).toString(16).padStart(8, '0');
    }
  }

  async function applyMaskingWithVault(rawText, detections, maskMode) {
    let result = '';
    let cursor = 0;
    const typeCounters = {};
    const enriched = [];
    const vault = {};

    for (const det of detections) {
      typeCounters[det.type] = (typeCounters[det.type] || 0) + 1;
      const idx = typeCounters[det.type];
      const canonicalToken = `[${det.type}_${idx}]`;
      const replacement = formatMaskedValue(det, idx, maskMode);

      result += rawText.slice(cursor, det.start) + replacement;
      cursor = det.end;

      const digest = await sha256Hex(det.value);
      vault[canonicalToken] = {
        rawValue: det.value,
        entityType: det.type,
        replacementShown: replacement,
        sha256: digest,
      };
      enriched.push({
        ...det,
        tokenIndex: idx,
        canonicalToken,
        replacement,
        sha256: digest,
      });
    }
    result += rawText.slice(cursor);

    return { sanitizedText: result, enrichedDetections: enriched, tokenVault: vault };
  }

  function restoreTokensFromVault(textWithTokens, vault) {
    let out = String(textWithTokens || '');
    for (const [token, meta] of Object.entries(vault || {})) {
      if (meta && meta.rawValue) {
        out = out.split(token).join(meta.rawValue);
      }
    }
    return out;
  }

  globalScope.ZeroLeakPII = {
    PII_CATEGORIES,
    validateLuhn,
    validateVerhoeff,
    generateValidVerhoeff12,
    detectRuleAndContextPII,
    mergeAndResolveDetections,
    formatMaskedValue,
    applyMaskingWithVault,
    restoreTokensFromVault,
    sha256Hex,
  };
})(typeof window !== 'undefined' ? window : globalThis);
