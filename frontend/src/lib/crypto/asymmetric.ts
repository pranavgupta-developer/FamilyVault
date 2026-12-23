/** Asymmetric key generation, private-key wrapping, and ECIES document key wrapping. */

import {
  AES_KEY_BYTES,
  CRYPTO_FORMAT_VERSION,
  IDENTITY_KEY_ALGORITHM,
  KDF_SALT_BYTES,
} from "./constants";
import { fromBase64, toArrayBuffer, toBase64, utf8ToBytes } from "./encoding";
import { CryptoValidationError, deriveSubkeyHkdfSha256, generateRandomBytes } from "./kdf";
import { decryptWithAesGcm, encryptWithAesGcm } from "./symmetric";

export interface IdentityKeyPairBytes {
  publicKeySpkiB64: string;
  privateKeyPkcs8: Uint8Array;
}

export interface WrappedPrivateKeyEnvelope {
  version: typeof CRYPTO_FORMAT_VERSION;
  alg: "AES-256-GCM";
  iv: string;
  ciphertext: string;
  salt: string;
}

export interface WrappedDocumentKeyEnvelope {
  version: typeof CRYPTO_FORMAT_VERSION;
  alg: typeof IDENTITY_KEY_ALGORITHM;
  ephemeralPublicKeySpkiB64: string;
  salt: string;
  iv: string;
  wrappedDek: string;
  recipientKeyVersion: number;
}

export async function generateIdentityKeyPair(): Promise<IdentityKeyPairBytes> {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );

  const spki = await globalThis.crypto.subtle.exportKey("spki", keyPair.publicKey);
  const pkcs8 = await globalThis.crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

  return {
    publicKeySpkiB64: toBase64(new Uint8Array(spki)),
    privateKeyPkcs8: new Uint8Array(pkcs8),
  };
}

export async function generateDeviceSigningKeyPair(): Promise<{
  publicKeySpkiB64: string;
  privateKey: CryptoKey;
}> {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"],
  );
  const spki = await globalThis.crypto.subtle.exportKey("spki", keyPair.publicKey);
  return {
    publicKeySpkiB64: toBase64(new Uint8Array(spki)),
    privateKey: keyPair.privateKey,
  };
}

function buildPrivateKeyWrapAad(userId: string, keyVersion: number, purpose: string): Uint8Array {
  return utf8ToBytes(`familyvault-privkey-v1|${userId}|${keyVersion}|${purpose}`);
}

export async function wrapPrivateKeyWithSecret(params: {
  privateKeyPkcs8: Uint8Array;
  wrappingKeyBytes: Uint8Array;
  salt: Uint8Array;
  userId: string;
  keyVersion: number;
  purpose: "passphrase" | "recovery";
  explicitIv?: Uint8Array;
}): Promise<WrappedPrivateKeyEnvelope> {
  const aad = buildPrivateKeyWrapAad(params.userId, params.keyVersion, params.purpose);
  const { iv, ciphertext } = await encryptWithAesGcm(
    params.wrappingKeyBytes,
    params.privateKeyPkcs8,
    aad,
    params.explicitIv,
  );

  return {
    version: CRYPTO_FORMAT_VERSION,
    alg: "AES-256-GCM",
    iv: toBase64(iv),
    ciphertext: toBase64(ciphertext),
    salt: toBase64(params.salt),
  };
}

export async function unwrapPrivateKeyWithSecret(params: {
  envelope: WrappedPrivateKeyEnvelope;
  wrappingKeyBytes: Uint8Array;
  userId: string;
  keyVersion: number;
  purpose: "passphrase" | "recovery";
}): Promise<Uint8Array> {
  if (params.envelope.version !== CRYPTO_FORMAT_VERSION) {
    throw new CryptoValidationError(
      `Unsupported private key wrap version: ${params.envelope.version}.`,
    );
  }

  const iv = fromBase64(params.envelope.iv);
  const ciphertext = fromBase64(params.envelope.ciphertext);
  const aad = buildPrivateKeyWrapAad(params.userId, params.keyVersion, params.purpose);

  return decryptWithAesGcm(params.wrappingKeyBytes, iv, ciphertext, aad);
}

function buildDekWrapAad(
  documentId: string,
  recipientUserId: string,
  recipientKeyVersion: number,
): Uint8Array {
  return utf8ToBytes(
    `familyvault-dek-wrap-v1|${documentId}|${recipientUserId}|${recipientKeyVersion}`,
  );
}

/**
 * Wrap a 256-bit DEK for an authorized recipient using Ephemeral-Static ECDH P-256
 * + HKDF-SHA-256 + AES-256-GCM with AAD binding.
 */
export async function wrapDocumentKeyForRecipient(params: {
  dek: Uint8Array;
  recipientPublicKeySpkiB64: string;
  recipientUserId: string;
  recipientKeyVersion: number;
  documentId: string;
  explicitEphemeralKeyPair?: CryptoKeyPair;
  explicitSalt?: Uint8Array;
  explicitIv?: Uint8Array;
}): Promise<WrappedDocumentKeyEnvelope> {
  if (params.dek.length !== AES_KEY_BYTES) {
    throw new CryptoValidationError(`DEK must be ${AES_KEY_BYTES} bytes.`);
  }

  const recipientPublicKey = await globalThis.crypto.subtle.importKey(
    "spki",
    toArrayBuffer(fromBase64(params.recipientPublicKeySpkiB64)),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );

  const ephemeralPair =
    params.explicitEphemeralKeyPair ??
    (await globalThis.crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"],
    ));

  const sharedBits = await globalThis.crypto.subtle.deriveBits(
    { name: "ECDH", public: recipientPublicKey },
    ephemeralPair.privateKey,
    256,
  );

  const salt = params.explicitSalt ?? generateRandomBytes(KDF_SALT_BYTES);
  const kek = await deriveSubkeyHkdfSha256(
    new Uint8Array(sharedBits),
    salt,
    "familyvault-v1-dek-wrap",
    AES_KEY_BYTES,
  );

  const aad = buildDekWrapAad(
    params.documentId,
    params.recipientUserId,
    params.recipientKeyVersion,
  );
  const { iv, ciphertext } = await encryptWithAesGcm(
    kek,
    params.dek,
    aad,
    params.explicitIv,
  );

  const ephemeralSpki = await globalThis.crypto.subtle.exportKey("spki", ephemeralPair.publicKey);

  return {
    version: CRYPTO_FORMAT_VERSION,
    alg: IDENTITY_KEY_ALGORITHM,
    ephemeralPublicKeySpkiB64: toBase64(new Uint8Array(ephemeralSpki)),
    salt: toBase64(salt),
    iv: toBase64(iv),
    wrappedDek: toBase64(ciphertext),
    recipientKeyVersion: params.recipientKeyVersion,
  };
}

/** Unwrap a recipient-wrapped DEK using the recipient's unlocked ECDH private key. */
export async function unwrapDocumentKeyAsRecipient(params: {
  wrappedKey: WrappedDocumentKeyEnvelope;
  recipientPrivateKeyPkcs8: Uint8Array;
  recipientUserId: string;
  recipientKeyVersion: number;
  documentId: string;
}): Promise<Uint8Array> {
  if (params.wrappedKey.version !== CRYPTO_FORMAT_VERSION) {
    throw new CryptoValidationError(
      `Unsupported wrapped DEK version: ${params.wrappedKey.version}.`,
    );
  }
  if (params.wrappedKey.recipientKeyVersion !== params.recipientKeyVersion) {
    throw new CryptoValidationError("Wrapped DEK key version mismatch.");
  }

  const recipientPrivateKey = await globalThis.crypto.subtle.importKey(
    "pkcs8",
    toArrayBuffer(params.recipientPrivateKeyPkcs8),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );

  const ephemeralPublicKey = await globalThis.crypto.subtle.importKey(
    "spki",
    toArrayBuffer(fromBase64(params.wrappedKey.ephemeralPublicKeySpkiB64)),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );

  const sharedBits = await globalThis.crypto.subtle.deriveBits(
    { name: "ECDH", public: ephemeralPublicKey },
    recipientPrivateKey,
    256,
  );

  const kek = await deriveSubkeyHkdfSha256(
    new Uint8Array(sharedBits),
    fromBase64(params.wrappedKey.salt),
    "familyvault-v1-dek-wrap",
    AES_KEY_BYTES,
  );

  const aad = buildDekWrapAad(
    params.documentId,
    params.recipientUserId,
    params.recipientKeyVersion,
  );

  return decryptWithAesGcm(
    kek,
    fromBase64(params.wrappedKey.iv),
    fromBase64(params.wrappedKey.wrappedDek),
    aad,
  );
}
