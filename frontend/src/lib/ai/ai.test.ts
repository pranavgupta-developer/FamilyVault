import { describe, expect, it } from "vitest";

import type { DocumentSummary } from "@/lib/api";
import { utf8ToBytes } from "@/lib/crypto/encoding";
import { initializeVaultKeyBundle } from "@/lib/crypto/vault";

import {
  classifyDocument,
  computeVaultPlaintextFingerprint,
  extractMetadataSuggestions,
  findPotentialDuplicates,
  parseNaturalLanguageQuery,
  redactSensitiveNumbers,
  summarizeDocumentText,
} from "./intelligence";
import { extractLocalDocumentText, extractTextFromPdfBytes } from "./ocr";

const FAST_ARGON2_PARAMS = {
  t: 1,
  m: 1024,
  p: 1,
  dkLen: 32,
};

describe("FamilyVault Phase 10 Optional On-Device AI", () => {
  it("extracts text from local PDF literal operators without network calls", async () => {
    const samplePdf = utf8ToBytes(
      "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nBT (Republic of India Passport Valid Until 2031-08-15) Tj ET\n%%EOF",
    );
    const extracted = await extractTextFromPdfBytes(samplePdf);
    expect(extracted).toContain("Passport");
    expect(extracted).toContain("2031-08-15");

    const localOcr = await extractLocalDocumentText({
      fileName: "scan.pdf",
      mimeType: "application/pdf",
      bytes: samplePdf,
    });
    expect(localOcr.method).toBe("pdf-local-stream");
    expect(localOcr.wordCount).toBeGreaterThan(3);
  });

  it("classifies family documents and extracts title, tags, and expiry metadata", () => {
    const suggestions = extractMetadataSuggestions({
      fileName: "pranav_passport_renewal.pdf",
      extractedText: "Passport Travel Document Expiry 15/08/2031",
    });

    expect(suggestions.suggestedTitle).toBe("Pranav Passport Renewal");
    expect(suggestions.suggestedCategory).toBe("passport");
    expect(suggestions.categoryConfidence).toBeGreaterThan(0.5);
    expect(suggestions.suggestedExpirationDate).toBe("2031-08-15");
    expect(suggestions.suggestedTags).toContain("travel");

    expect(classifyDocument("uidai_card.png", "Aadhaar 1234 5678 9012").category).toBe(
      "aadhaar_card",
    );
    expect(classifyDocument("term_policy.pdf", "Insurance Policy Number").category).toBe(
      "insurance_document",
    );
  });

  it("computes user-scoped HMAC duplicate fingerprints unlinkable across accounts", async () => {
    const alice = await initializeVaultKeyBundle({
      userId: "user-alice",
      passphrase: "AliceStrongPassphrase#1",
      kdfParams: FAST_ARGON2_PARAMS,
    });
    const bob = await initializeVaultKeyBundle({
      userId: "user-bob",
      passphrase: "BobStrongPassphrase#2",
      kdfParams: FAST_ARGON2_PARAMS,
    });

    const content = utf8ToBytes("identical-insurance-policy-pdf-bytes");
    const aliceFp1 = await computeVaultPlaintextFingerprint(content, alice.unlocked);
    const aliceFp2 = await computeVaultPlaintextFingerprint(content, alice.unlocked);
    const bobFp = await computeVaultPlaintextFingerprint(content, bob.unlocked);

    expect(aliceFp1).toMatch(/^[0-9a-f]{64}$/);
    expect(aliceFp1).toBe(aliceFp2);
    expect(bobFp).not.toBe(aliceFp1);

    const existingDocs: DocumentSummary[] = [
      {
        id: "doc-1",
        family_id: "fam-1",
        owner_user_id: "user-alice",
        title: "Family Health Insurance",
        category: "insurance_document",
        tags: ["insurance"],
        mime_type: "application/pdf",
        original_size_bytes: content.byteLength,
        ciphertext_size_bytes: content.byteLength + 40,
        ciphertext_sha256: "a".repeat(64),
        plaintext_fingerprint: aliceFp1,
        encryption_version: 1,
        cipher_algorithm: "AES-256-GCM",
        expiration_date: null,
        last_accessed_at: null,
        deleted_at: null,
        created_at: "2026-12-01T00:00:00Z",
        updated_at: "2026-12-01T00:00:00Z",
      },
    ];

    const matches = findPotentialDuplicates({
      fileSizeBytes: content.byteLength,
      title: "Different Filename Copy",
      plaintextFingerprint: aliceFp2,
      existingDocs,
    });
    expect(matches).toHaveLength(1);
    expect(matches[0].reason).toBe("exact-hmac-fingerprint");
  });

  it("parses natural-language queries locally into structured search filters", () => {
    const plan1 = parseNaturalLanguageQuery("my passports expiring in next 30 days");
    expect(plan1.ownerScope).toBe("mine");
    expect(plan1.category).toBe("passport");
    expect(plan1.expiringWithinDays).toBe("30");
    expect(plan1.sortBy).toBe("expiration_date");
    expect(plan1.sortDir).toBe("asc");

    const plan2 = parseNaturalLanguageQuery("shared medical receipts oldest");
    expect(plan2.ownerScope).toBe("shared");
    expect(plan2.category).toBe("medical_record");
    expect(plan2.sortBy).toBe("created_at");
    expect(plan2.sortDir).toBe("asc");
    expect(plan2.q).toBe("receipts");
  });

  it("redacts Aadhaar and PAN identifiers inside local extractive summaries", () => {
    const raw =
      "Aadhaar Holder Enrollment Slip. Number 1234 5678 9012 and PAN ABCDE1234F issued on 2024-05-10.";
    expect(redactSensitiveNumbers(raw)).not.toContain("1234 5678 9012");
    expect(redactSensitiveNumbers(raw)).not.toContain("ABCDE1234F");

    const summary = summarizeDocumentText("aadhaar.pdf", raw);
    expect(summary.bullets.join(" ")).not.toContain("1234 5678 9012");
    expect(summary.bullets.join(" ")).not.toContain("ABCDE1234F");
    expect(summary.detectedDates).toContain("2024-05-10");
    expect(summary.privacyNote).toContain("Zero bytes sent off-device");
  });
});
