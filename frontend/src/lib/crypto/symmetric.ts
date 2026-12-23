/** Authenticated symmetric encryption (AES-256-GCM) and versioned document envelopes. */

import {
  AES_GCM_NONCE_BYTES,
  AES_GCM_TAG_BYTES,
  AES_KEY_BYTES,
  CRYPTO_FORMAT_VERSION,
  DOCUMENT_CIPHER_ALG_ID,
  DOCUMENT_ENVELOPE_MAGIC,
} from "./constants";
import { bytesToUtf8, concatBytes, toArrayBuffer, utf8ToBytes } from "./encoding";
import { CryptoIntegrityError, CryptoValidationError, generateRandomBytes } from "./kdf";

const MAGIC_BYTES = utf8ToBytes(DOCUMENT_ENVELOPE_MAGIC);
const HEADER_LENGTH = MAGIC_BYTES.length + 2 + AES_GCM_NONCE_BYTES;
const MIN_ENVELOPE_BYTES = HEADER_LENGTH + AES_GCM_TAG_BYTES;

export function generateDocumentKey(): Uint8Array {
  return generateRandomBytes(AES_KEY_BYTES);
}

export function buildDocumentAad(documentId: string, keyVersion: number): Uint8Array {
  if (!documentId.trim()) {
    throw new CryptoValidationError("documentId is required for AAD binding.");
  }
  return utf8ToBytes(`familyvault-doc-v1|${documentId}|${keyVersion}`);
}

export async function encryptWithAesGcm(
  keyBytes: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
  explicitIv?: Uint8Array,
): Promise<{ iv: Uint8Array; ciphertext: Uint8Array }> {
  if (keyBytes.length !== AES_KEY_BYTES) {
    throw new CryptoValidationError(`AES-256-GCM key must be ${AES_KEY_BYTES} bytes.`);
  }

  const iv = explicitIv ?? generateRandomBytes(AES_GCM_NONCE_BYTES);
  if (iv.length !== AES_GCM_NONCE_BYTES) {
    throw new CryptoValidationError(`AES-GCM nonce must be exactly ${AES_GCM_NONCE_BYTES} bytes.`);
  }

  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(keyBytes),
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );

  const encrypted = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
      tagLength: AES_GCM_TAG_BYTES * 8,
    },
    key,
    toArrayBuffer(plaintext),
  );

  return {
    iv: new Uint8Array(iv),
    ciphertext: new Uint8Array(encrypted),
  };
}

export async function decryptWithAesGcm(
  keyBytes: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  if (keyBytes.length !== AES_KEY_BYTES) {
    throw new CryptoValidationError(`AES-256-GCM key must be ${AES_KEY_BYTES} bytes.`);
  }
  if (iv.length !== AES_GCM_NONCE_BYTES) {
    throw new CryptoValidationError(`AES-GCM nonce must be exactly ${AES_GCM_NONCE_BYTES} bytes.`);
  }
  if (ciphertext.length < AES_GCM_TAG_BYTES) {
    throw new CryptoValidationError("Ciphertext is truncated or missing authentication tag.");
  }

  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(keyBytes),
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );

  try {
    const plaintext = await globalThis.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(aad),
        tagLength: AES_GCM_TAG_BYTES * 8,
      },
      key,
      toArrayBuffer(ciphertext),
    );
    return new Uint8Array(plaintext);
  } catch {
    throw new CryptoIntegrityError(
      "Decryption failed: invalid key, wrong nonce/AAD, or modified ciphertext.",
    );
  }
}

/**
 * Seal plaintext document bytes into a versioned authenticated envelope:
 * [7B "FVENC01"] [1B version] [1B alg] [12B IV] [ciphertext + 16B GCM tag]
 */
export async function sealDocumentEnvelope(params: {
  dek: Uint8Array;
  plaintext: Uint8Array;
  documentId: string;
  keyVersion?: number;
  explicitIv?: Uint8Array;
}): Promise<Uint8Array> {
  const keyVersion = params.keyVersion ?? CRYPTO_FORMAT_VERSION;
  const aad = buildDocumentAad(params.documentId, keyVersion);
  const { iv, ciphertext } = await encryptWithAesGcm(
    params.dek,
    params.plaintext,
    aad,
    params.explicitIv,
  );

  const meta = new Uint8Array([CRYPTO_FORMAT_VERSION, DOCUMENT_CIPHER_ALG_ID]);
  return concatBytes(MAGIC_BYTES, meta, iv, ciphertext);
}

/** Validate envelope header/version and decrypt document bytes. */
export async function openDocumentEnvelope(params: {
  dek: Uint8Array;
  envelope: Uint8Array;
  documentId: string;
  keyVersion?: number;
}): Promise<Uint8Array> {
  if (params.envelope.length < MIN_ENVELOPE_BYTES) {
    throw new CryptoValidationError("Encrypted file is corrupted or truncated.");
  }

  let magic = "";
  try {
    magic = bytesToUtf8(params.envelope.subarray(0, MAGIC_BYTES.length));
  } catch {
    throw new CryptoValidationError("Invalid encrypted file header.");
  }

  if (magic !== DOCUMENT_ENVELOPE_MAGIC) {
    throw new CryptoValidationError("Unrecognized encrypted file format magic header.");
  }

  const version = params.envelope[MAGIC_BYTES.length];
  const algId = params.envelope[MAGIC_BYTES.length + 1];

  if (version !== CRYPTO_FORMAT_VERSION) {
    throw new CryptoValidationError(`Unsupported cryptographic format version: ${version}.`);
  }
  if (algId !== DOCUMENT_CIPHER_ALG_ID) {
    throw new CryptoValidationError(`Unsupported cipher algorithm ID: ${algId}.`);
  }

  const ivStart = MAGIC_BYTES.length + 2;
  const iv = params.envelope.subarray(ivStart, ivStart + AES_GCM_NONCE_BYTES);
  const ciphertext = params.envelope.subarray(ivStart + AES_GCM_NONCE_BYTES);
  const keyVersion = params.keyVersion ?? version;
  const aad = buildDocumentAad(params.documentId, keyVersion);

  return decryptWithAesGcm(params.dek, iv, ciphertext, aad);
}
