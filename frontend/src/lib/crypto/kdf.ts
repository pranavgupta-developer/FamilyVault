/** Key derivation (Argon2id + HKDF-SHA-256) and recovery code encoding. */

import { argon2id } from "@noble/hashes/argon2.js";

import {
  AES_KEY_BYTES,
  type Argon2idParams,
  DEFAULT_ARGON2ID_PARAMS,
  KDF_SALT_BYTES,
  RECOVERY_SECRET_BYTES,
} from "./constants";
import { toArrayBuffer, utf8ToBytes } from "./encoding";

const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RECOVERY_PREFIX = "FV1";

export class CryptoValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CryptoValidationError";
  }
}

export class CryptoIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CryptoIntegrityError";
  }
}

export function generateRandomBytes(length: number): Uint8Array {
  if (!Number.isInteger(length) || length <= 0) {
    throw new CryptoValidationError("Random byte length must be a positive integer.");
  }
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export function deriveKeyArgon2id(
  passphrase: string,
  salt: Uint8Array,
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
): Uint8Array {
  if (!passphrase || passphrase.length < 8) {
    throw new CryptoValidationError("Vault passphrase must be at least 8 characters long.");
  }
  if (salt.length < KDF_SALT_BYTES) {
    throw new CryptoValidationError(`KDF salt must be at least ${KDF_SALT_BYTES} bytes.`);
  }
  if (params.m < 1024 || params.t < 1 || params.p < 1 || params.dkLen !== AES_KEY_BYTES) {
    throw new CryptoValidationError("Invalid Argon2id parameters.");
  }

  return argon2id(utf8ToBytes(passphrase), salt, {
    m: params.m,
    t: params.t,
    p: params.p,
    dkLen: params.dkLen,
  });
}

export async function deriveSubkeyHkdfSha256(
  inputKeyMaterial: Uint8Array,
  salt: Uint8Array,
  info: string,
  lengthBytes: number = AES_KEY_BYTES,
): Promise<Uint8Array> {
  if (inputKeyMaterial.length === 0) {
    throw new CryptoValidationError("HKDF input key material must not be empty.");
  }
  if (salt.length < KDF_SALT_BYTES) {
    throw new CryptoValidationError(`HKDF salt must be at least ${KDF_SALT_BYTES} bytes.`);
  }

  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(inputKeyMaterial),
    "HKDF",
    false,
    ["deriveBits"],
  );

  const bits = await globalThis.crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(utf8ToBytes(info)),
    },
    baseKey,
    lengthBytes * 8,
  );

  return new Uint8Array(bits);
}

function encodeCrockfordBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";

  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += CROCKFORD_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += CROCKFORD_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function decodeCrockfordBase32(encoded: string, expectedBytes: number): Uint8Array {
  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (const rawChar of encoded) {
    const ch = rawChar.toUpperCase();
    const index = CROCKFORD_ALPHABET.indexOf(ch);
    if (index === -1) {
      throw new CryptoValidationError("Recovery code contains invalid characters.");
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  if (output.length !== expectedBytes) {
    throw new CryptoValidationError("Recovery code has an invalid length.");
  }
  return new Uint8Array(output);
}

/** Generate a 256-bit human-readable recovery code grouped into 4-character blocks. */
export function generateRecoveryCode(): { recoveryCode: string; recoverySecret: Uint8Array } {
  const recoverySecret = generateRandomBytes(RECOVERY_SECRET_BYTES);
  const encoded = encodeCrockfordBase32(recoverySecret);
  const groups = encoded.match(/.{1,4}/g) ?? [];
  return {
    recoveryCode: `${RECOVERY_PREFIX}-${groups.join("-")}`,
    recoverySecret,
  };
}

/** Normalize and decode a user-entered recovery code back into its 32-byte secret. */
export function decodeRecoveryCode(recoveryCode: string): Uint8Array {
  const cleaned = recoveryCode.trim().toUpperCase().replace(/\s+/g, "");
  if (!cleaned.startsWith(`${RECOVERY_PREFIX}-`)) {
    throw new CryptoValidationError("Recovery code must start with FV1-.");
  }
  const body = cleaned.slice(RECOVERY_PREFIX.length + 1).replace(/-/g, "");
  if (body.length !== 52) {
    throw new CryptoValidationError("Recovery code is incomplete or malformed.");
  }
  return decodeCrockfordBase32(body, RECOVERY_SECRET_BYTES);
}
