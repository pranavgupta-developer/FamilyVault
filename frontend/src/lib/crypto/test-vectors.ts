/**
 * Known-answer deterministic cryptographic test vectors for FamilyVault v1.
 * Used to verify cross-environment correctness of Argon2id KDF and AES-256-GCM envelopes.
 */

import { TEST_ARGON2ID_PARAMS } from "./constants";

export const ARGON2ID_VECTOR_V1 = {
  passphrase: "FamilyVault-Vector-Passphrase-2026",
  saltHex: "000102030405060708090a0b0c0d0e0f",
  params: TEST_ARGON2ID_PARAMS,
  expectedKeyHex: "c17f82b31ddf456d026a09e7fffa4ad3d323b2ff3ac9d3eb2e399651c3975ce7",
} as const;

export const DOCUMENT_ENVELOPE_VECTOR_V1 = {
  documentId: "doc-vector-001",
  keyVersion: 1,
  dekHex: "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
  ivHex: "a0a1a2a3a4a5a6a7a8a9aaab",
  plaintext: "FamilyVault test vector document payload",
  expectedEnvelopeHex:
    "4656454e4330310101a0a1a2a3a4a5a6a7a8a9aaabefae529f12564a72a9617ff7fe60f0cf4c51861f14bf77a01233fb02600969db0d875f51047b2c13710c0438fdcb47ca4b015c90b3c69c7f",
} as const;
