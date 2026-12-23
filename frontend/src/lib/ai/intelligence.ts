/**
 * Strictly client-side document classification, metadata extraction, summarization,
 * natural-language search parsing, and privacy-preserving HMAC duplicate detection.
 *
 * Zero plaintext bytes or decrypted document content leave the browser.
 */

import type { DocumentSummary } from "@/lib/api";
import { toArrayBuffer, toHex, utf8ToBytes } from "@/lib/crypto/encoding";
import type { UnlockedVaultKey } from "@/lib/crypto/vault";

export interface ClassificationResult {
  category: string;
  confidence: number;
  matchedSignals: string[];
}

export interface MetadataSuggestions {
  suggestedTitle: string;
  suggestedCategory: string;
  categoryConfidence: number;
  suggestedTags: string[];
  suggestedExpirationDate: string | null;
  matchedSignals: string[];
}

export interface DuplicateCandidateMatch {
  documentId: string;
  title: string;
  reason: "exact-hmac-fingerprint" | "similar-size-and-title";
}

export interface NaturalLanguageSearchPlan {
  q: string;
  category: string;
  ownerScope: "all" | "mine" | "shared";
  expiringWithinDays: string;
  sortBy: "created_at" | "title" | "expiration_date" | "last_accessed_at";
  sortDir: "asc" | "desc";
  explanation: string[];
}

export interface LocalDocumentSummary {
  bullets: string[];
  detectedDates: string[];
  wordCount: number;
  privacyNote: string;
}

const CATEGORY_RULES: ReadonlyArray<{
  category: string;
  defaultTags: string[];
  patterns: Array<{ regex: RegExp; weight: number; label: string }>;
}> = [
  {
    category: "aadhaar_card",
    defaultTags: ["identity", "government-id"],
    patterns: [
      { regex: /\baadhaar\b/i, weight: 0.55, label: "aadhaar" },
      { regex: /\buidai\b/i, weight: 0.45, label: "uidai" },
      { regex: /\bunique identification\b/i, weight: 0.35, label: "unique-id" },
    ],
  },
  {
    category: "pan_card",
    defaultTags: ["tax", "identity"],
    patterns: [
      { regex: /\bpermanent account number\b/i, weight: 0.6, label: "pan-full" },
      { regex: /\bincome tax department\b/i, weight: 0.45, label: "income-tax" },
      { regex: /\bpan[_\s-]?(card|doc|number)\b/i, weight: 0.5, label: "pan" },
    ],
  },
  {
    category: "passport",
    defaultTags: ["travel", "identity"],
    patterns: [
      { regex: /\bpassport\b/i, weight: 0.6, label: "passport" },
      { regex: /\brepublic of india\b|\bmrz\b|\bplace of issue\b/i, weight: 0.35, label: "travel-doc" },
      { regex: /\bvisa\b|\bimmigration\b/i, weight: 0.25, label: "travel" },
    ],
  },
  {
    category: "driving_licence",
    defaultTags: ["transport", "identity"],
    patterns: [
      { regex: /\bdriving licen[cs]e\b/i, weight: 0.65, label: "driving-licence" },
      { regex: /\bmotor vehicles\b|\brto\b|\bdl[_\s-]?\d{4}\b/i, weight: 0.35, label: "rto" },
    ],
  },
  {
    category: "voter_id",
    defaultTags: ["identity", "civic"],
    patterns: [
      { regex: /\bvoter\b|\bepic\b|\belection commission\b/i, weight: 0.6, label: "voter-id" },
    ],
  },
  {
    category: "birth_certificate",
    defaultTags: ["vital-record"],
    patterns: [
      { regex: /\bbirth certificate\b|\bdate of birth registration\b/i, weight: 0.65, label: "birth-cert" },
      { regex: /\bbirth\b/i, weight: 0.25, label: "birth" },
    ],
  },
  {
    category: "educational_certificate",
    defaultTags: ["education", "academic"],
    patterns: [
      { regex: /\bdegree\b|\bdiploma\b|\btranscript\b|\bmarksheet\b/i, weight: 0.55, label: "academic" },
      { regex: /\buniversity\b|\bb\.?tech\b|\bgraduation\b|\bcertificate of\b/i, weight: 0.35, label: "university" },
    ],
  },
  {
    category: "medical_record",
    defaultTags: ["health", "medical"],
    patterns: [
      { regex: /\bprescription\b|\bdiagnostic\b|\bhospital\b|\bpathology\b/i, weight: 0.55, label: "clinical" },
      { regex: /\bmedical\b|\bvaccine\b|\bvaccination\b|\bpatient\b/i, weight: 0.4, label: "medical" },
    ],
  },
  {
    category: "insurance_document",
    defaultTags: ["insurance", "renewal-tracked"],
    patterns: [
      { regex: /\binsurance\b|\bpolicy number\b|\bpremium\b/i, weight: 0.6, label: "insurance" },
      { regex: /\bsum assured\b|\bclaim\b|\bnominee\b/i, weight: 0.3, label: "policy" },
    ],
  },
  {
    category: "bank_document",
    defaultTags: ["finance", "banking"],
    patterns: [
      { regex: /\bbank\b|\baccount statement\b|\bifsc\b|\bfd receipt\b/i, weight: 0.55, label: "bank" },
      { regex: /\bpassbook\b|\bcheque\b|\btax return\b|\bform 16\b/i, weight: 0.4, label: "finance" },
    ],
  },
  {
    category: "property_document",
    defaultTags: ["property", "legal"],
    patterns: [
      { regex: /\bproperty\b|\bsale deed\b|\blease\b|\brent agreement\b/i, weight: 0.6, label: "property" },
      { regex: /\bregistry\b|\bstamp duty\b|\bmortgage\b/i, weight: 0.35, label: "deed" },
    ],
  },
  {
    category: "vehicle_document",
    defaultTags: ["vehicle", "registration"],
    patterns: [
      { regex: /\bregistration certificate\b|\brc book\b|\bpuc\b/i, weight: 0.55, label: "vehicle-rc" },
      { regex: /\bvehicle\b|\bchassis\b|\bengine number\b/i, weight: 0.4, label: "vehicle" },
    ],
  },
  {
    category: "employment_record",
    defaultTags: ["career", "employment"],
    patterns: [
      { regex: /\boffer letter\b|\bpayslip\b|\bsalary\b|\bexperience letter\b/i, weight: 0.6, label: "employment" },
      { regex: /\bemployment\b|\bjoining\b|\bemployee id\b/i, weight: 0.35, label: "work" },
    ],
  },
];

const EXPIRY_CONTEXT_REGEX =
  /(?:valid\s*(?:until|thru|till|upto)|expiry|expires(?:\s+on)?|expiration(?:\s+date)?|renewal(?:\s+due)?)\D{0,24}(\d{4}-\d{2}-\d{2}|\d{2}[/-]\d{2}[/-]\d{4})/i;
const ISO_DATE_REGEX = /\b(20\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b/g;
const DMY_DATE_REGEX = /\b(0[1-9]|[12]\d|3[01])[/-](0[1-9]|1[0-2])[/-](20\d{2})\b/g;

function normalizeExtractedDate(raw: string): string | null {
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) {
    return raw;
  }
  const dmyMatch = raw.match(/^(\d{2})[/-](\d{2})[/-](\d{4})$/);
  if (dmyMatch) {
    const [, day, month, year] = dmyMatch;
    return `${year}-${month}-${day}`;
  }
  return null;
}

function cleanTitleFromFilename(fileName: string): string {
  const withoutExt = fileName.replace(/\.[a-zA-Z0-9]{1,8}$/, "");
  const cleaned = withoutExt
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return "Family Document";
  return cleaned
    .split(" ")
    .map((word) => (word.length > 0 ? word[0].toUpperCase() + word.slice(1) : ""))
    .join(" ")
    .slice(0, 200);
}

/** Mask sensitive government/account digit patterns before rendering local text previews. */
export function redactSensitiveNumbers(text: string): string {
  return text
    .replace(/\b\d{4}\s?\d{4}\s?\d{4}\b/g, "XXXX-XXXX-XXXX")
    .replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g, "XXXXX0000X");
}

export function classifyDocument(fileName: string, extractedText: string): ClassificationResult {
  const corpus = `${fileName.replace(/[_.-]+/g, " ")} ${extractedText}`.trim();
  let bestCategory = "other";
  let bestScore = 0;
  let bestSignals: string[] = [];

  for (const rule of CATEGORY_RULES) {
    let score = 0;
    const signals: string[] = [];
    for (const pattern of rule.patterns) {
      if (pattern.regex.test(corpus)) {
        score += pattern.weight;
        signals.push(pattern.label);
      }
    }
    if (score > bestScore) {
      bestScore = score;
      bestCategory = rule.category;
      bestSignals = signals;
    }
  }

  return {
    category: bestCategory,
    confidence: Math.min(0.99, Number(bestScore.toFixed(2))),
    matchedSignals: bestSignals,
  };
}

export function extractMetadataSuggestions(params: {
  fileName: string;
  extractedText: string;
}): MetadataSuggestions {
  const classification = classifyDocument(params.fileName, params.extractedText);
  const corpus = `${params.fileName} ${params.extractedText}`;

  let suggestedExpirationDate: string | null = null;
  const contextMatch = corpus.match(EXPIRY_CONTEXT_REGEX);
  if (contextMatch?.[1]) {
    suggestedExpirationDate = normalizeExtractedDate(contextMatch[1]);
  } else {
    const isoMatches = Array.from(corpus.matchAll(ISO_DATE_REGEX)).map((m) => m[0]);
    const dmyMatches = Array.from(corpus.matchAll(DMY_DATE_REGEX))
      .map((m) => normalizeExtractedDate(m[0]))
      .filter((d): d is string => Boolean(d));
    const futureCandidates = [...isoMatches, ...dmyMatches].sort();
    const todayIso = new Date().toISOString().slice(0, 10);
    suggestedExpirationDate =
      futureCandidates.find((d) => d > todayIso) ?? futureCandidates[futureCandidates.length - 1] ?? null;
  }

  const rule = CATEGORY_RULES.find((r) => r.category === classification.category);
  const tags = new Set<string>(rule?.defaultTags ?? []);
  if (suggestedExpirationDate) {
    tags.add("renewal-tracked");
  }

  return {
    suggestedTitle: cleanTitleFromFilename(params.fileName),
    suggestedCategory: classification.category,
    categoryConfidence: classification.confidence,
    suggestedTags: Array.from(tags).slice(0, 5),
    suggestedExpirationDate,
    matchedSignals: classification.matchedSignals,
  };
}

/**
 * Derive a privacy-preserving per-user HMAC-SHA256 fingerprint from the user's unlocked
 * Vault Key so identical plaintext files can be flagged without leaking raw SHA-256 hashes.
 */
export async function computeVaultPlaintextFingerprint(
  plaintextBytes: Uint8Array,
  unlockedKey: UnlockedVaultKey,
): Promise<string> {
  const hkdfBase = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(unlockedKey.privateKeyPkcs8),
    "HKDF",
    false,
    ["deriveKey"],
  );
  const hmacKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(utf8ToBytes(unlockedKey.userId)),
      info: toArrayBuffer(utf8ToBytes("familyvault-v1-duplicate-hmac")),
    },
    hkdfBase,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", hmacKey, toArrayBuffer(plaintextBytes));
  return toHex(new Uint8Array(signature));
}

export function findPotentialDuplicates(params: {
  fileSizeBytes: number;
  title: string;
  plaintextFingerprint: string | null;
  existingDocs: DocumentSummary[];
}): DuplicateCandidateMatch[] {
  const matches: DuplicateCandidateMatch[] = [];
  const normalizedTarget = params.title.trim().toLowerCase();

  for (const doc of params.existingDocs) {
    if (doc.deleted_at !== null) continue;
    if (
      params.plaintextFingerprint &&
      doc.plaintext_fingerprint &&
      doc.plaintext_fingerprint.toLowerCase() === params.plaintextFingerprint.toLowerCase()
    ) {
      matches.push({
        documentId: doc.id,
        title: doc.title,
        reason: "exact-hmac-fingerprint",
      });
      continue;
    }

    const sameSize = doc.original_size_bytes === params.fileSizeBytes;
    const docNorm = doc.title.trim().toLowerCase();
    if (sameSize && normalizedTarget && (docNorm === normalizedTarget || docNorm.includes(normalizedTarget))) {
      matches.push({
        documentId: doc.id,
        title: doc.title,
        reason: "similar-size-and-title",
      });
    }
  }

  return matches;
}

const NL_CATEGORY_SYNONYMS: ReadonlyArray<[RegExp, string]> = [
  [/\baadhaar\b/i, "aadhaar_card"],
  [/\bpan\b/i, "pan_card"],
  [/\bpassports?\b/i, "passport"],
  [/\bdriv(?:ing|er'?s)\s+licen[cs]e\b|\blicen[cs]es?\b/i, "driving_licence"],
  [/\bvoter\b/i, "voter_id"],
  [/\bbirth\b/i, "birth_certificate"],
  [/\beducation(?:al)?\b|\bdegrees?\b|\bdiplomas?\b|\btranscripts?\b/i, "educational_certificate"],
  [/\bmedical\b|\bhealth\b|\bprescriptions?\b/i, "medical_record"],
  [/\binsurance\b|\bpolic(?:y|ies)\b/i, "insurance_document"],
  [/\bbank(?:ing)?\b|\btax\b|\bfinancial\b/i, "bank_document"],
  [/\bpropert(?:y|ies)\b|\bdeeds?\b|\blease\b/i, "property_document"],
  [/\bvehicles?\b|\bcars?\b/i, "vehicle_document"],
  [/\bemploy(?:ment|er)\b|\bsalary\b|\bpayslips?\b/i, "employment_record"],
];

const NL_STOP_WORDS = new Set([
  "find",
  "show",
  "me",
  "my",
  "all",
  "the",
  "documents",
  "document",
  "docs",
  "files",
  "file",
  "with",
  "shared",
  "from",
  "in",
  "within",
  "next",
  "days",
  "day",
  "expiring",
  "expire",
  "soon",
  "oldest",
  "newest",
  "recent",
  "recently",
  "accessed",
  "sorted",
  "by",
  "title",
]);

/**
 * Translate a natural-language search prompt into structured FamilyVault search filters locally.
 */
export function parseNaturalLanguageQuery(rawInput: string): NaturalLanguageSearchPlan {
  let working = rawInput.trim();
  const explanation: string[] = [];

  let ownerScope: NaturalLanguageSearchPlan["ownerScope"] = "all";
  if (/\bshared\s+with\s+me\b|\bshared\b/i.test(working)) {
    ownerScope = "shared";
    explanation.push("scope: shared with me");
  } else if (/\bmy\b|\bmine\b|\bprivate\b/i.test(working)) {
    ownerScope = "mine";
    explanation.push("scope: my documents");
  }

  let category = "";
  for (const [pattern, catValue] of NL_CATEGORY_SYNONYMS) {
    if (pattern.test(working)) {
      category = catValue;
      explanation.push(`category: ${catValue}`);
      working = working.replace(pattern, " ");
      break;
    }
  }

  let expiringWithinDays = "";
  const daysMatch = working.match(/\bexpir(?:ing|es?)\D{0,16}(\d{1,3})\s*days?\b/i);
  if (daysMatch?.[1]) {
    expiringWithinDays = daysMatch[1];
    explanation.push(`expiring within ${expiringWithinDays}d`);
    working = working.replace(daysMatch[0], " ");
  } else if (/\bexpir(?:ing|es?)\s*(?:soon)?\b/i.test(working)) {
    expiringWithinDays = "30";
    explanation.push("expiring within 30d");
    working = working.replace(/\bexpir(?:ing|es?)\s*(?:soon)?\b/i, " ");
  }

  let sortBy: NaturalLanguageSearchPlan["sortBy"] = "created_at";
  let sortDir: NaturalLanguageSearchPlan["sortDir"] = "desc";
  if (/\boldest\b/i.test(working)) {
    sortBy = "created_at";
    sortDir = "asc";
    explanation.push("sort: oldest first");
  } else if (/\brecently\s+accessed\b/i.test(working)) {
    sortBy = "last_accessed_at";
    sortDir = "desc";
    explanation.push("sort: recently accessed");
  } else if (expiringWithinDays) {
    sortBy = "expiration_date";
    sortDir = "asc";
    explanation.push("sort: nearest expiration");
  }

  const remainingTokens = working
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, " ")
    .split(/\s+/)
    .filter((tok) => tok.length > 1 && !NL_STOP_WORDS.has(tok));

  return {
    q: remainingTokens.join(" "),
    category,
    ownerScope,
    expiringWithinDays,
    sortBy,
    sortDir,
    explanation,
  };
}

/**
 * Produce an extractive 2–4 bullet summary strictly in browser memory with ID redaction.
 */
export function summarizeDocumentText(fileName: string, extractedText: string): LocalDocumentSummary {
  const safeText = redactSensitiveNumbers(extractedText).trim();
  const dates = Array.from(
    new Set([
      ...(safeText.match(ISO_DATE_REGEX) ?? []),
      ...(safeText.match(DMY_DATE_REGEX) ?? [])
        .map(normalizeExtractedDate)
        .filter((d): d is string => Boolean(d)),
    ]),
  ).slice(0, 5);

  if (!safeText) {
    return {
      bullets: [
        `No embedded readable text detected inside "${fileName}" (for example, a scanned image PDF).`,
        "Classification and duplicate detection still run locally using metadata and your Vault HMAC key.",
      ],
      detectedDates: dates,
      wordCount: 0,
      privacyNote: "Generated strictly in browser memory. Zero bytes sent off-device.",
    };
  }

  const words = safeText.split(/\s+/).filter(Boolean);
  const sentences = safeText
    .split(/(?<=[.!?])\s+|\s{2,}/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 20);

  const selected = (sentences.length > 0 ? sentences : [safeText.slice(0, 220)])
    .slice(0, 3)
    .map((line) => (line.length > 180 ? `${line.slice(0, 177)}...` : line));

  const classification = classifyDocument(fileName, safeText);
  if (classification.category !== "other") {
    selected.unshift(
      `Likely category: ${classification.category.replace(/_/g, " ")} (signals: ${classification.matchedSignals.join(", ")}).`,
    );
  }

  return {
    bullets: selected.slice(0, 4),
    detectedDates: dates,
    wordCount: words.length,
    privacyNote: "Generated strictly in browser memory. Zero bytes sent off-device.",
  };
}
