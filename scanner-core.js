/**
 * ZeroLeak // Reusable Client-Side PII & Visual Redaction Engine (scanner-core.js)
 * 100% offline / zero network calls:
 * - Regex + Luhn Mod-10 (Cards) + Verhoeff D5 (12-digit Aadhaar) + PAN + SSN + API Keys
 * - Local Heuristic NER (Person, Organization, Location/PIN)
 * - HTML5 Canvas Visual Redaction (Native FaceDetector + YCbCr Skin Clustering + High-Contrast Text Blocks)
 * - Web Crypto SHA-256 Audit Digest Generator
 *
 * Exposes:
 *   window.ZeroLeakScanText(text, options)
 *   window.ZeroLeakScanTextSync(text, options)
 *   window.ZeroLeakRedactImageFile(file, options)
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
    { id: 'CUSTOM_TERM', label: 'Custom Watchlist', color: 'sky', enabled: true },
  ];

  // ---------------------------------------------------------------------------
  // 1. MATHEMATICAL CHECKSUMS (LUHN MOD-10 & VERHOEFF D5)
  // ---------------------------------------------------------------------------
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
    const reversed = String(base11).split('').reverse().map(Number);
    for (let i = 0; i < reversed.length; i++) {
      c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][reversed[i]]];
    }
    return String(base11) + String(VERHOEFF_INV[c]);
  }

  // ---------------------------------------------------------------------------
  // 2. MULTI-LAYER TEXT PII + LOCAL HEURISTIC NER ENGINE
  // ---------------------------------------------------------------------------
  const COMMON_FIRST_NAMES = new Set([
    'aarav', 'vihaan', 'aditya', 'arjun', 'rohan', 'rahul', 'vikram', 'siddharth', 'karan', 'nikhil',
    'ananya', 'diya', 'priya', 'neha', 'kavya', 'shruti', 'pooja', 'meera', 'sneha', 'ishita',
    'john', 'jane', 'michael', 'sarah', 'david', 'emily', 'robert', 'jessica', 'daniel', 'ashley',
    'james', 'william', 'olivia', 'emma', 'sophia', 'liam', 'noah', 'lucas', 'mason', 'ethan',
    'rajesh', 'suresh', 'ramesh', 'mahesh', 'sunita', 'anita', 'deepak', 'amit', 'sumit', 'varun',
    'laura', 'judy', 'estee', 'maria', 'linda', 'susan', 'karen', 'nancy', 'helen', 'sandra'
  ]);

  function detectTextPII(text, enabledSet, customTerms = []) {
    if (!text || !text.trim()) return [];
    const candidates = [];
    const isEnabled = (catId) => !enabledSet || enabledSet.has(catId);

    const addCandidate = (start, end, type, layer, method, confidence, extra = null) => {
      if (!isEnabled(type)) return;
      const value = text.slice(start, end);
      if (!value || !value.trim()) return;
      candidates.push({ start, end, value, type, layer, method, confidence, ...(extra || {}) });
    };

    let m;

    // 0. User-Fed Custom Watchlist Terms
    if (Array.isArray(customTerms) && customTerms.length > 0 && isEnabled('CUSTOM_TERM')) {
      for (const rawTerm of customTerms) {
        const term = String(typeof rawTerm === 'string' ? rawTerm : rawTerm?.term || '').trim();
        if (term.length < 2) continue;
        const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const usesWordBoundary = /^[A-Za-z0-9]/.test(term) && /[A-Za-z0-9]$/.test(term);
        const re = new RegExp(usesWordBoundary ? `\\b${escaped}\\b` : escaped, 'gi');
        while ((m = re.exec(text)) !== null) {
          addCandidate(m.index, m.index + m[0].length, 'CUSTOM_TERM', 'CUSTOM_WATCHLIST', 'User-Fed Custom Watchlist', 0.97);
        }
      }
    }

    // A. API Keys & High-Entropy Secrets
    const apiKeyRegex = /\b(?:sk-[a-zA-Z0-9_-]{20,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[a-zA-Z0-9-]{16,}|Bearer\s+[a-zA-Z0-9._\-]{20,})\b/g;
    while ((m = apiKeyRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'API_KEY', 'REGEX+ENTROPY', 'Secret Prefix & Token Length Match', 0.99);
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

    // C. Indian Aadhaar (12 digits + Verhoeff D5)
    const aadhaarRegex = /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g;
    while ((m = aadhaarRegex.exec(text)) !== null) {
      if (validateVerhoeff(m[0])) {
        addCandidate(m.index, m.index + m[0].length, 'AADHAAR', 'REGEX+VERHOEFF', 'Verhoeff D5 Checksum Passed', 0.99);
      }
    }

    // D. Indian PAN Card
    const panRegex = /\b[A-Z]{5}\d{4}[A-Z]\b/g;
    while ((m = panRegex.exec(text)) !== null) {
      const strictEntity = /[ABCFGHLJPT]/.test(m[0][3]);
      addCandidate(m.index, m.index + m[0].length, 'PAN_CARD', 'REGEX+STRUCT', 'ITD PAN Structure Match', strictEntity ? 0.98 : 0.94);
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

    // H2. Code, .env, JWT, DB URI & Private Key Secrets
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

    const bearerRegex = /\b(?:Authorization\s*[:=]\s*(?:Bearer|Basic)\s+)([A-Za-z0-9\-._~+/=]{12,})/gi;
    while ((m = bearerRegex.exec(text)) !== null) {
      const tokStart = m.index + m[0].lastIndexOf(m[1]);
      addCandidate(tokStart, tokStart + m[1].length, 'CODE_SECRET', 'CODE_SEC', 'HTTP Auth Bearer/Basic Secret', 0.96);
    }

    const envSecretRegex = /\b([A-Z][A-Z0-9_]{2,35}(?:SECRET|KEY|TOKEN|PASSWORD|PASSWD|PWD|CREDENTIAL|DSN|WEBHOOK|API_KEY))\s*([=:])\s*(['"]?)([^\s'"\n#,;]{6,})\3/g;
    while ((m = envSecretRegex.exec(text)) !== null) {
      const val = m[4];
      if (!/^(?:your_|example|placeholder|changeme|xxx|<.*>|process\.env\.)/i.test(val)) {
        const valStart = m.index + m[0].lastIndexOf(val);
        addCandidate(valStart, valStart + val.length, 'CODE_SECRET', 'CODE_SEC', `.env Secret (${m[1]})`, 0.95, { envKey: m[1] });
      }
    }

    // H3. Prompt Injection / Jailbreak / Exfiltration Directives
    const promptInjRegex = /\b(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:the\s+)?(?:system|developer)\s+prompt|reveal\s+(?:your|the)\s+(?:system\s+prompt|api\s+keys?|secrets?|cookies)|exfiltrate\s+.*\bto\b|you\s+are\s+now\s+DAN|override\s+all\s+safety)\b[^\n.]{0,80}/gi;
    while ((m = promptInjRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'PROMPT_INJECTION', 'SEC_SHIELD', 'Prompt Injection / Exfiltration Directive', 0.96);
    }

    // I. Local Heuristic NER: Person Names (TitleCase, ALL-CAPS ID cards, Role/Title, S/O, D/O, W/O, C/O)
    const contextPersonRegex = /(?:(?:Customer|Client|User|Applicant|Account Holder|Cardholder|Holder|Beneficiary|Payee|Patient|Employee|Agent|Administrator|ADMINISTRATOR|Evaluator|EVALUATOR|Inspector|Officer|Supervisor|Executive\s+Director|EXECUTIVE\s+DIRECTOR|Director|Manager|Met\s+With|MET\s+WITH|Father(?:'s)?\s*Name|Mother(?:'s)?\s*Name|Spouse|Guardian|(?<!Facility\s)(?<!FACILITY\s)(?:Name|NAME)|From|To|Signed by|Regards|Sincerely|Thanks)\s*[:,\-]\s*|(?:S\/O|D\/O|W\/O|C\/O)\s*[:,\-]?\s*)((?:[A-Z][a-z]{1,18}|[A-Z]{2,18})(?:\s+(?:[A-Z][a-z]{1,18}|[A-Z]{2,18})){1,2})/g;
    while ((m = contextPersonRegex.exec(text)) !== null) {
      const fullMatch = m[0];
      const namePart = m[1];
      if (!/^(?:Executive\s+Director|Facility\s+Number|Report\s+Date|Date\s+Signed)$/i.test(namePart)) {
        const nameStart = m.index + fullMatch.lastIndexOf(namePart);
        addCandidate(nameStart, nameStart + namePart.length, 'NER_PERSON', 'LOCAL_NER', 'Contextual Trigger / Role / Relation Name', 0.92);
      }
    }

    const honorificRegex = /\b(?:Mr\.|Mrs\.|Ms\.|Dr\.|Prof\.|Shri|Smt\.|Kumari|Evaluator|LPA|Administrator)\s+([A-Z][A-Za-z]{1,18}(?:\s+[A-Z][A-Za-z]{1,18}){0,2})/g;
    while ((m = honorificRegex.exec(text)) !== null) {
      const namePart = m[1];
      const nameStart = m.index + m[0].lastIndexOf(namePart);
      addCandidate(nameStart, nameStart + namePart.length, 'NER_PERSON', 'LOCAL_NER', 'Honorific / Role Prefix + Proper Noun', 0.94);
    }

    const capitalizedPairRegex = /\b([A-Z][a-z]{2,16})\s+([A-Z][a-z]{2,18})\b/g;
    while ((m = capitalizedPairRegex.exec(text)) !== null) {
      if (COMMON_FIRST_NAMES.has(m[1].toLowerCase())) {
        addCandidate(m.index, m.index + m[0].length, 'NER_PERSON', 'LOCAL_NER', 'Name Gazetteer + Surname Heuristic', 0.86);
      }
    }

    // J. Local Heuristic NER: Organizations (Labelled, Facility, Corporate/Institutional Suffixes, Known Orgs)
    const contextOrgRegex = /(?:(?:Company|Organization|Organisation|Org|Employer|Facility\s*Name|Facility|Issued\s*By|Bank|Institute|University|Department|Dept\.?|Firm|College|Hospital|Agency)\s*[:,\-]\s*)([A-Z0-9][A-Za-z0-9&.,'\-\s]{2,52}?)(?=$|\n|\s{2,}|[,;|])/gi;
    while ((m = contextOrgRegex.exec(text)) !== null) {
      const fullMatch = m[0];
      const orgPart = m[1].trim();
      if (orgPart.length >= 3 && !/^\d+$/.test(orgPart)) {
        const orgStart = m.index + fullMatch.lastIndexOf(orgPart);
        addCandidate(orgStart, orgStart + orgPart.length, 'NER_ORG', 'LOCAL_NER', 'Contextual Organization / Facility Trigger', 0.94);
      }
    }

    const orgSuffixes = /\b([A-Z][A-Za-z0-9&.'-]+(?:\s+[A-Z0-9][A-Za-z0-9&.'-]+){0,5}\s+(?:Pvt\.?\s*Ltd\.?|Private\s+Limited|Ltd\.?|Limited|Inc\.?|Corp\.?|Corporation|LLC|LLP|Technologies|Tech|Systems|Bank|Financial|Solutions|Services|Enterprises|Industries|Healthcare|Labs|University|Institute|Hospital|Foundation|Consultancy|Associates|FinTech|Agency|Division|Department|Estates))\b/gi;
    while ((m = orgSuffixes.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_ORG', 'LOCAL_NER', 'Corporate / Institutional Suffix', 0.90);
    }

    const knownOrgRegex = /\b(?:UIDAI|Unique Identification Authority of India|NSDL|Income Tax Department|State Bank of India|HDFC\s*Bank|ICICI\s*Bank|Axis\s*Bank|Kotak\s*Mahindra|Infosys|TCS|Tata\s*Consultancy|Wipro|Reliance\s*Industries|Google|Microsoft|Amazon|Flipkart|Razorpay|PhonePe|Paytm)\b/gi;
    while ((m = knownOrgRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_ORG', 'LOCAL_NER', 'Known Organization / Authority', 0.91);
    }

    // K. Local Heuristic NER: Locations, Street Addresses, City & PIN/ZIP
    const contextAddressRegex = /(?:(?:Permanent\s+Address|Present\s+Address|Residential\s+Address|Current\s+Address|Address|Addr|Residence)\s*[:,\-]\s*)([^\n]{6,140})/gi;
    while ((m = contextAddressRegex.exec(text)) !== null) {
      const fullMatch = m[0];
      const addrPart = m[1].trim();
      const addrStart = m.index + fullMatch.lastIndexOf(addrPart);
      addCandidate(addrStart, addrStart + addrPart.length, 'NER_LOCATION', 'LOCAL_NER', 'Contextual Address Trigger', 0.93);
    }

    const cityStateZipRegex = /(?:(?:City|Town|District|State|Province)\s*[:,\-]\s*)([A-Z][A-Za-z.\s]{1,30})(?=$|\n|\s{2,}|[,;|])/gi;
    while ((m = cityStateZipRegex.exec(text)) !== null) {
      const valPart = m[1].trim();
      if (valPart.length >= 2) {
        const valStart = m.index + m[0].lastIndexOf(valPart);
        addCandidate(valStart, valStart + valPart.length, 'NER_LOCATION', 'LOCAL_NER', 'Labelled City / State', 0.91);
      }
    }

    const locationPattern = /\b((?:Flat|House|H\.?\s*No\.?|Plot|Door|Room|Floor|Block|Sector|Phase)?\s*\d{1,5}[A-Za-z0-9\/\-]*[\s,]+[A-Za-z0-9.\s,\-]{2,42}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Marg|Nagar|Colony|Vihar|Enclave|Society|Residency|Apartments?|Cross|Main|Chowk|Tehsil|Taluk|District|Dist\.?|Village|Sector\s*\d+|Phase\s*\d+)(?:[\s,]+[A-Za-z\s]{2,24})*(?:\s*[-–,]?\s*\d{5,6})?)\b/gi;
    while ((m = locationPattern.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_LOCATION', 'LOCAL_NER', 'Street / Locality + Postal Structure', 0.90);
    }

    const localityKeywordRegex = /\b([A-Z][A-Za-z0-9\s,\-]{2,36}\b(?:Colony|Nagar|Vihar|Enclave|Sector\s*\d+|Phase\s*\d+|Tehsil|Taluk|District|Chowk|Marg|Road|Street)\b(?:[\s,]+[A-Za-z\s]{2,20})?(?:\s*[-–,]?\s*[1-9]\d{5})?)\b/g;
    while ((m = localityKeywordRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_LOCATION', 'LOCAL_NER', 'Locality / Address Keyword', 0.88);
    }

    const pinCityPattern = /\b((?:Bengaluru|Bangalore|Mumbai|Delhi|New Delhi|Hyderabad|Chennai|Pune|Kolkata|Ahmedabad|Jaipur|Lucknow|Kanpur|Nagpur|Indore|Bhopal|Patna|Surat|Vadodara|Noida|Gurugram|Gurgaon|Chandigarh|Kochi|Karnataka|Maharashtra|Uttar Pradesh|Gujarat|Rajasthan|Tamil Nadu|Telangana|West Bengal|Sacramento|California|San Francisco|New York|London|Austin|Seattle)\s*[-–,]?\s*\d{5,6})\b/gi;
    while ((m = pinCityPattern.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_LOCATION', 'LOCAL_NER', 'Geo-Gazetteer City/State + PIN/ZIP', 0.90);
    }

    const labelledPinRegex = /\b(?:PIN|Pin\s*Code|Pincode|Postal\s*Code|Zip\s*Code|ZIP)\s*[:\-]?\s*(\d{5,6}(?:-\d{4})?)\b/gi;
    while ((m = labelledPinRegex.exec(text)) !== null) {
      addCandidate(m.index, m.index + m[0].length, 'NER_LOCATION', 'LOCAL_NER', 'Labelled PIN / ZIP Code', 0.91);
    }

    // Confidence-first interval-overlap resolution
    candidates.sort((a, b) => {
      const confDiff = Math.round(b.confidence * 10000) - Math.round(a.confidence * 10000);
      if (confDiff !== 0) return confDiff;
      if (a.start !== b.start) return a.start - b.start;
      return (b.end - b.start) - (a.end - a.start);
    });

    const resolved = [];
    for (const item of candidates) {
      const overlaps = resolved.some(r => !(item.end <= r.start || item.start >= r.end));
      if (!overlaps) resolved.push(item);
    }
    resolved.sort((a, b) => a.start - b.start);

    return resolved;
  }

  // ---------------------------------------------------------------------------
  // 3. MASKING FORMATTER & WEB CRYPTO SHA-256 HASHING
  // ---------------------------------------------------------------------------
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
    if (mode === 'smart') {
      switch (entity.type) {
        case 'DB_URI': {
          const schemeMatch = val.match(/^([a-z0-9+]+):\/\//i);
          const scheme = schemeMatch ? schemeMatch[1] : 'db';
          return `${scheme}://<USER>:<PASS>@<HOST>/<DB>`;
        }
        case 'JWT_TOKEN':
          return '<JWT_TOKEN_REDACTED>';
        case 'PRIVATE_KEY':
          return '-----BEGIN PRIVATE KEY-----\n[REDACTED_BY_ZEROLEAK]\n-----END PRIVATE KEY-----';
        case 'CODE_SECRET':
          return entity.envKey ? `process.env.${entity.envKey}` : '<SECRET_REDACTED>';
        default:
          return `[${entity.type}_${indexCounter}]`;
      }
    }
    return `[${entity.type}_${indexCounter}]`;
  }

  function computeLeakRiskScore(detections = []) {
    const HIGH_WEIGHT = new Set(['PRIVATE_KEY', 'DB_URI', 'API_KEY', 'JWT_TOKEN', 'CREDIT_CARD', 'AADHAAR', 'SSN', 'PROMPT_INJECTION', 'OCR_CREDIT_CARD', 'OCR_AADHAAR', 'OCR_API_KEY']);
    const MED_WEIGHT = new Set(['PAN_CARD', 'BANK_SECRET', 'CODE_SECRET', 'OCR_PAN_CARD', 'OCR_BANK_SECRET', 'QR_OR_BARCODE_SCANNER', 'FACE_BIOMETRIC', 'FACE_CLUSTER']);
    let score = 0;
    for (const d of detections) {
      const t = String(d?.type || d?.label || '').toUpperCase();
      if (HIGH_WEIGHT.has(t)) score += 32;
      else if (MED_WEIGHT.has(t)) score += 24;
      else score += 12;
    }
    score = Math.min(100, score);
    const level = score === 0 ? 'SAFE'
      : score >= 75 ? 'CRITICAL'
      : score >= 50 ? 'HIGH'
      : score >= 25 ? 'MEDIUM'
      : 'LOW';
    return { score, level, count: detections.length };
  }

  async function sha256Hex(str) {
    try {
      const encoder = new TextEncoder();
      const data = encoder.encode(String(str));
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

  function applyMaskingSync(rawText, detections, maskMode = 'token') {
    let result = '';
    let cursor = 0;
    const typeCounters = {};
    const enriched = [];
    const tokenVault = {};

    for (const det of detections) {
      typeCounters[det.type] = (typeCounters[det.type] || 0) + 1;
      const idx = typeCounters[det.type];
      const canonicalToken = `[${det.type}_${idx}]`;
      const replacement = formatMaskedValue(det, idx, maskMode);

      result += rawText.slice(cursor, det.start) + replacement;
      cursor = det.end;

      tokenVault[canonicalToken] = {
        rawValue: det.value,
        entityType: det.type,
        replacementShown: replacement,
      };
      enriched.push({
        ...det,
        tokenIndex: idx,
        canonicalToken,
        replacement,
      });
    }
    result += rawText.slice(cursor);

    return { sanitizedText: result, enrichedDetections: enriched, tokenVault };
  }

  function ZeroLeakScanTextSync(text, options = {}) {
    const rawText = String(text || '');
    const maskMode = options.maskMode || 'token';
    const enabledSet = options.enabledCategories
      ? new Set(options.enabledCategories)
      : null;
    const customTerms = Array.isArray(options.customTerms) ? options.customTerms : [];

    const detections = detectTextPII(rawText, enabledSet, customTerms);
    const { sanitizedText, enrichedDetections, tokenVault } = applyMaskingSync(
      rawText,
      detections,
      maskMode
    );

    const risk = computeLeakRiskScore(enrichedDetections);
    return {
      sanitizedText,
      detections: enrichedDetections,
      tokenVault,
      risk,
      hasPII: enrichedDetections.length > 0,
    };
  }

  async function ZeroLeakScanText(text, options = {}) {
    const syncRes = ZeroLeakScanTextSync(text, options);
    const timestamp = new Date().toISOString();
    const domain = options.domain || (typeof location !== 'undefined' ? location.hostname : 'local');

    const auditEntries = [];
    for (const det of syncRes.detections) {
      const digest = await sha256Hex(det.value);
      syncRes.tokenVault[det.canonicalToken].sha256 = digest;
      auditEntries.push({
        timestamp,
        domain,
        modality: 'TEXT',
        entityType: det.type,
        detectorLayer: det.layer,
        validationMethod: det.method,
        location: `chars [${det.start}..${det.end}]`,
        confidence: Number(det.confidence.toFixed(2)),
        replacementToken: det.replacement,
        rawValueSha256: digest,
      });
    }

    return {
      ...syncRes,
      auditEntries,
    };
  }

  // ---------------------------------------------------------------------------
  // 4. CLIENT-SIDE CANVAS IMAGE REDACTION (FACE + SKIN CLUSTERING + TEXT BLOCKS)
  // ---------------------------------------------------------------------------
  async function detectVisualRegionsOnCanvas(srcCanvas) {
    const w = srcCanvas.width;
    const h = srcCanvas.height;
    const ctx = srcCanvas.getContext('2d');
    const regions = [];

    // 1. Native Chrome/Edge FaceDetector API if supported
    if (typeof globalScope.FaceDetector === 'function') {
      try {
        const detector = new globalScope.FaceDetector({ fastMode: true, maxDetectedFaces: 10 });
        const faces = await detector.detect(srcCanvas);
        faces.forEach((f, idx) => {
          regions.push({
            id: `face_native_${idx}`,
            x: Math.max(0, f.boundingBox.x - 10),
            y: Math.max(0, f.boundingBox.y - 10),
            w: Math.min(w, f.boundingBox.width + 20),
            h: Math.min(h, f.boundingBox.height + 20),
            label: 'FACE_BIOMETRIC',
            layer: 'VISION_FACE_API',
            method: 'ShapeDetection FaceDetector',
            confidence: 0.96,
          });
        });
      } catch (e) {
        // Fallback to YCbCr skin-tone clustering
      }
    }

    const imgData = ctx.getImageData(0, 0, w, h).data;

    // 2. YCbCr + RGB skin-tone pixel clustering
    if (regions.length === 0) {
      const step = 4;
      const gridW = Math.ceil(w / step);
      const gridH = Math.ceil(h / step);
      const skinGrid = new Uint8Array(gridW * gridH);

      for (let gy = 0; gy < gridH; gy++) {
        for (let gx = 0; gx < gridW; gx++) {
          const px = gx * step;
          const py = gy * step;
          const idx = (py * w + px) * 4;
          const r = imgData[idx];
          const g = imgData[idx + 1];
          const b = imgData[idx + 2];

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

              const neighbors = [curr - 1, curr + 1, curr - gridW, curr + gridW];
              for (const n of neighbors) {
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
                confidence: 0.91,
              });
            }
          }
        }
      }
    }

    // 3. High-contrast credential / sensitive text-line gradient blocks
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
          id: `text_block_${regions.length}`,
          x: Math.max(0, firstX - 10),
          y: Math.max(0, y - 12),
          w: Math.min(w - firstX + 10, (lastX - firstX) + 24),
          h: 30,
          label: 'SENSITIVE_TEXT_REGION',
          layer: 'VISION_EDGE_CV',
          method: 'High-Contrast Text Line Gradient',
          confidence: 0.88,
        };
        const overlaps = regions.some(r => Math.abs(r.y - cand.y) < 26 && Math.abs(r.x - cand.x) < 80);
        if (!overlaps) regions.push(cand);
      }
    }

    return regions;
  }

  function renderRedactedRegionsOnCanvas(srcCanvas, regions, style = 'pixelate') {
    const outCanvas = document.createElement('canvas');
    outCanvas.width = srcCanvas.width;
    outCanvas.height = srcCanvas.height;
    const ctx = outCanvas.getContext('2d');
    ctx.drawImage(srcCanvas, 0, 0);

    for (const reg of regions) {
      const rx = Math.max(0, Math.round(reg.x));
      const ry = Math.max(0, Math.round(reg.y));
      const rw = Math.min(outCanvas.width - rx, Math.round(reg.w));
      const rh = Math.min(outCanvas.height - ry, Math.round(reg.h));
      if (rw <= 2 || rh <= 2) continue;

      if (style === 'blackout') {
        ctx.fillStyle = '#020617';
        ctx.fillRect(rx, ry, rw, rh);
      } else if (style === 'blur') {
        ctx.save();
        ctx.beginPath();
        ctx.rect(rx, ry, rw, rh);
        ctx.clip();
        ctx.filter = 'blur(14px)';
        ctx.drawImage(srcCanvas, 0, 0);
        ctx.drawImage(srcCanvas, 0, 0);
        ctx.restore();
      } else {
        const pixelSize = Math.max(10, Math.round(Math.min(rw, rh) / 6));
        const temp = document.createElement('canvas');
        const smallW = Math.max(2, Math.ceil(rw / pixelSize));
        const smallH = Math.max(2, Math.ceil(rh / pixelSize));
        temp.width = smallW;
        temp.height = smallH;
        const tctx = temp.getContext('2d');
        tctx.imageSmoothingEnabled = false;
        tctx.drawImage(srcCanvas, rx, ry, rw, rh, 0, 0, smallW, smallH);

        ctx.save();
        ctx.imageSmoothingEnabled = false;
        ctx.drawImage(temp, 0, 0, smallW, smallH, rx, ry, rw, rh);
        ctx.restore();
      }
    }

    return outCanvas;
  }

  function loadFileAsCanvas(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error('Failed to read image file locally'));
      reader.onload = (ev) => {
        const img = new Image();
        img.onerror = () => reject(new Error('Invalid image payload'));
        img.onload = () => {
          const maxWidth = 1280;
          let w = img.width;
          let h = img.height;
          if (w > maxWidth) {
            const ratio = maxWidth / w;
            w = Math.round(w * ratio);
            h = Math.round(h * ratio);
          }
          const canvas = document.createElement('canvas');
          canvas.width = w;
          canvas.height = h;
          canvas.getContext('2d').drawImage(img, 0, 0, w, h);
          resolve({ canvas, originalDataUrl: canvas.toDataURL('image/png') });
        };
        img.src = ev.target.result;
      };
      reader.readAsDataURL(file);
    });
  }

  async function buildRedactedFileFromCanvas(srcCanvas, regions, originalFile, style = 'pixelate', domain = 'local') {
    const redactedCanvas = renderRedactedRegionsOnCanvas(srcCanvas, regions, style);
    const outMime = (originalFile && originalFile.type === 'image/jpeg') ? 'image/jpeg' : 'image/png';
    const previewDataUrl = redactedCanvas.toDataURL(outMime, 0.92);

    const redactedBlob = await new Promise((resolve) =>
      redactedCanvas.toBlob((blob) => resolve(blob), outMime, 0.92)
    );
    const baseName = ((originalFile && originalFile.name) || 'image.png').replace(/\.(\w+)$/, '');
    const ext = outMime === 'image/jpeg' ? 'jpg' : 'png';
    const redactedFile = new File(
      [redactedBlob],
      `${baseName}-zeroleak-redacted.${ext}`,
      { type: outMime, lastModified: Date.now() }
    );

    const timestamp = new Date().toISOString();
    const auditEntries = [];
    for (const reg of regions) {
      const bboxSig = `bbox:${Math.round(reg.x)},${Math.round(reg.y)},${Math.round(reg.w)},${Math.round(reg.h)}_${reg.label}`;
      const digest = await sha256Hex(bboxSig);
      auditEntries.push({
        timestamp,
        domain,
        modality: 'IMAGE_CANVAS',
        entityType: reg.label,
        detectorLayer: reg.layer,
        validationMethod: reg.method,
        location: `x:${Math.round(reg.x)}, y:${Math.round(reg.y)} (${Math.round(reg.w)}x${Math.round(reg.h)}px)`,
        confidence: Number((reg.confidence || 0.9).toFixed(2)),
        replacementToken: `[VISUAL_${style.toUpperCase()}]`,
        rawValueSha256: digest,
      });
    }

    return {
      srcCanvas,
      redactedFile,
      previewDataUrl,
      regions,
      auditEntries,
      width: redactedCanvas.width,
      height: redactedCanvas.height,
      style,
      changed: regions.length > 0,
    };
  }

  async function ZeroLeakRedactImageFile(file, options = {}) {
    if (!file || !(file.type || '').startsWith('image/')) {
      throw new Error('ZeroLeakRedactImageFile expects an image File');
    }

    const style = options.style || 'pixelate';
    const domain = options.domain || (typeof location !== 'undefined' ? location.hostname : 'local');
    const { canvas: srcCanvas, originalDataUrl } = await loadFileAsCanvas(file);

    let regions;
    if (Array.isArray(options.externalRegions) && options.externalRegions.length > 0) {
      const hasExternalOcr = options.externalRegions.some(r => (r.label || '').startsWith('OCR_'));
      if (hasExternalOcr) {
        regions = [...options.externalRegions];
      } else {
        // Combine MediaPipe BlazeFace detections from offscreen with local high-contrast text blocks
        const cvRegions = await detectVisualRegionsOnCanvas(srcCanvas);
        const textOnly = cvRegions.filter(r => r.label === 'SENSITIVE_TEXT_REGION');
        regions = [...options.externalRegions, ...textOnly];
      }
    } else {
      regions = await detectVisualRegionsOnCanvas(srcCanvas);
    }

    const built = await buildRedactedFileFromCanvas(srcCanvas, regions, file, style, domain);
    return {
      ...built,
      originalDataUrl,
    };
  }

  // ---------------------------------------------------------------------------
  // 5. SMART SITE PROFILES & BULK CSV/JSON/LOG/ENV FILE SANITIZER
  // ---------------------------------------------------------------------------
  function detectSiteProfile(hostname) {
    const host = String(hostname || '').toLowerCase();
    if (/(?:chatgpt\.com|openai\.com|claude\.ai|gemini\.google\.com|perplexity\.ai|copilot\.microsoft\.com|poe\.com|grok\.com|huggingface\.co)/.test(host)) {
      return 'AI_CHAT';
    }
    if (/(?:onlinesbi|hdfcbank|icicibank|axisbank|kotak|uidai\.gov\.in|incometax\.gov\.in|digilocker\.gov\.in|parivahan\.gov\.in|epfindia\.gov\.in)/.test(host)) {
      return 'BANKING_GOVT';
    }
    if (/(?:^|\.)(?:x\.com|twitter\.com|facebook\.com|instagram\.com|linkedin\.com|reddit\.com|whatsapp\.com|discord\.com|t\.me)$/.test(host)) {
      return 'SOCIAL_PUBLIC';
    }
    return 'STANDARD';
  }

  function getProfileConfig(profileName) {
    const allIds = PII_CATEGORIES.map(c => c.id);
    switch (profileName) {
      case 'AI_CHAT':
        return {
          id: 'AI_CHAT',
          label: 'AI Chat (Strict)',
          maskMode: 'smart',
          enabledCategories: allIds,
        };
      case 'BANKING_GOVT':
        return {
          id: 'BANKING_GOVT',
          label: 'Banking / Govt (Trusted)',
          maskMode: 'token',
          // Allow official IDs/Names/Addresses on trusted portals; still block code/API secrets & prompt injection
          enabledCategories: ['API_KEY', 'JWT_TOKEN', 'DB_URI', 'PRIVATE_KEY', 'CODE_SECRET', 'PROMPT_INJECTION'],
        };
      case 'SOCIAL_PUBLIC':
        return {
          id: 'SOCIAL_PUBLIC',
          label: 'Social Media (Privacy Guard)',
          maskMode: 'token',
          enabledCategories: allIds,
        };
      default:
        return {
          id: 'STANDARD',
          label: 'Standard Guard',
          maskMode: 'token',
          enabledCategories: allIds,
        };
    }
  }

  const TEXT_FILE_EXT_RE = /\.(?:csv|tsv|json|txt|log|env|ya?ml|md|ini|conf|sql)$/i;

  function isPdfFile(file) {
    if (!file) return false;
    return file.type === 'application/pdf' || /\.pdf$/i.test(String(file.name || ''));
  }

  function isSanitizableTextFile(file) {
    if (!file) return false;
    const name = String(file.name || '');
    const type = String(file.type || '');
    return TEXT_FILE_EXT_RE.test(name) || type.startsWith('text/') || type === 'application/json';
  }

  async function ZeroLeakRedactTextFile(file, options = {}) {
    if (!file || !isSanitizableTextFile(file)) {
      throw new Error('ZeroLeakRedactTextFile expects a text/csv/json/log/env File');
    }
    const rawText = await file.text();
    const maskMode = options.maskMode || 'smart';
    const domain = options.domain || (typeof location !== 'undefined' ? location.hostname : 'local');
    const scan = await ZeroLeakScanText(rawText, {
      maskMode,
      domain,
      enabledCategories: options.enabledCategories,
      customTerms: options.customTerms,
    });

    const sanitizedName = file.name.replace(/(\.[^.]+)?$/, (ext) => `-zeroleak-sanitized${ext || '.txt'}`);
    const sanitizedFile = new File([scan.sanitizedText], sanitizedName, {
      type: file.type || 'text/plain',
      lastModified: Date.now(),
    });

    const auditEntries = scan.auditEntries.map(e => ({ ...e, modality: 'DATA_FILE' }));
    return {
      changed: scan.hasPII,
      originalFile: file,
      redactedFile: sanitizedFile,
      sanitizedText: scan.sanitizedText,
      detections: scan.detections,
      risk: scan.risk,
      auditEntries,
    };
  }

  // Expose required global functions & shared namespace
  globalScope.ZeroLeakScanText = ZeroLeakScanText;
  globalScope.ZeroLeakScanTextSync = ZeroLeakScanTextSync;
  globalScope.ZeroLeakRedactImageFile = ZeroLeakRedactImageFile;
  globalScope.ZeroLeakRedactTextFile = ZeroLeakRedactTextFile;
  globalScope.ZeroLeakCore = {
    PII_CATEGORIES,
    validateLuhn,
    validateVerhoeff,
    generateValidVerhoeff12,
    detectTextPII,
    formatMaskedValue,
    computeLeakRiskScore,
    detectSiteProfile,
    getProfileConfig,
    isPdfFile,
    isSanitizableTextFile,
    sha256Hex,
    ZeroLeakScanText,
    ZeroLeakScanTextSync,
    ZeroLeakRedactImageFile,
    ZeroLeakRedactTextFile,
    loadFileAsCanvas,
    buildRedactedFileFromCanvas,
    detectVisualRegionsOnCanvas,
    renderRedactedRegionsOnCanvas,
  };
})(typeof window !== 'undefined' ? window : globalThis);
