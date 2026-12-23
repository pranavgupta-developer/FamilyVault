import { z } from "zod";

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "";

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code = "api_error") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export const livenessSchema = z.object({
  status: z.literal("ok"),
  service: z.string(),
  version: z.string(),
  environment: z.string(),
});

export const readinessSchema = z.object({
  status: z.enum(["ready", "not_ready"]),
  database: z.enum(["connected", "disconnected"]),
});

export const systemInfoSchema = z.object({
  name: z.string(),
  version: z.string(),
  environment: z.string(),
  phase: z.number(),
  e2ee_architecture: z.string(),
});

export const familyRoleSchema = z.enum(["admin", "member", "viewer"]);

export const userSummarySchema = z.object({
  id: z.string().uuid(),
  email: z.string().email(),
  full_name: z.string(),
  is_active: z.boolean(),
  mfa_enabled: z.boolean().optional().default(false),
  created_at: z.string(),
});

export const userFamilySummarySchema = z.object({
  family_id: z.string().uuid(),
  family_name: z.string(),
  role: familyRoleSchema,
  joined_at: z.string(),
});

export const userProfileSchema = z.object({
  user: userSummarySchema,
  families: z.array(userFamilySummarySchema),
});

export const authResponseSchema = z.object({
  mfa_required: z.literal(false).optional().default(false),
  user_id: z.string().uuid(),
  email: z.string().email(),
  full_name: z.string(),
  session_id: z.string().uuid(),
  expires_at: z.string(),
  joined_family_id: z.string().uuid().nullable().optional(),
});

export const loginMfaRequiredSchema = z.object({
  mfa_required: z.literal(true),
  mfa_challenge_token: z.string(),
  expires_at: z.string(),
});

export const loginResultSchema = z.union([authResponseSchema, loginMfaRequiredSchema]);

export const mfaSetupSchema = z.object({
  secret: z.string(),
  otpauth_uri: z.string(),
});

export const mfaStatusSchema = z.object({
  mfa_enabled: z.boolean(),
});

export const auditLogSchema = z.object({
  id: z.string().uuid(),
  user_id: z.string().uuid().nullable(),
  family_id: z.string().uuid().nullable(),
  action: z.string(),
  resource_type: z.string(),
  resource_id: z.string().nullable(),
  outcome: z.string(),
  ip_address: z.string().nullable(),
  details: z.record(z.unknown()),
  created_at: z.string(),
});

export const sessionInfoSchema = z.object({
  id: z.string().uuid(),
  user_agent: z.string().nullable(),
  ip_address: z.string().nullable(),
  created_at: z.string(),
  last_seen_at: z.string(),
  expires_at: z.string(),
  is_current: z.boolean(),
});

export const familySchema = z.object({
  id: z.string().uuid(),
  name: z.string(),
  my_role: familyRoleSchema,
  created_at: z.string(),
});

export const familyMemberSchema = z.object({
  user_id: z.string().uuid(),
  email: z.string().email(),
  full_name: z.string(),
  role: familyRoleSchema,
  joined_at: z.string(),
});

export const invitationStatusSchema = z.enum(["pending", "accepted", "revoked", "expired"]);

export const invitationSummarySchema = z.object({
  id: z.string().uuid(),
  family_id: z.string().uuid(),
  invitee_email: z.string().email(),
  role: familyRoleSchema,
  status: invitationStatusSchema,
  expires_at: z.string(),
  created_at: z.string(),
});

export const invitationCreatedSchema = invitationSummarySchema.extend({
  invite_token: z.string(),
});

export const invitationPreviewSchema = z.object({
  family_id: z.string().uuid(),
  family_name: z.string(),
  invitee_email: z.string().email(),
  role: familyRoleSchema,
  status: invitationStatusSchema,
  expires_at: z.string(),
});

export type LivenessStatus = z.infer<typeof livenessSchema>;
export type ReadinessStatus = z.infer<typeof readinessSchema>;
export type SystemInfo = z.infer<typeof systemInfoSchema>;
export type FamilyRole = z.infer<typeof familyRoleSchema>;
export type UserProfile = z.infer<typeof userProfileSchema>;
export type UserSummary = z.infer<typeof userSummarySchema>;
export type AuthResponse = z.infer<typeof authResponseSchema>;
export type LoginResult = z.infer<typeof loginResultSchema>;
export type MfaSetup = z.infer<typeof mfaSetupSchema>;
export type MfaStatus = z.infer<typeof mfaStatusSchema>;
export type AuditLogItem = z.infer<typeof auditLogSchema>;
export type SessionInfo = z.infer<typeof sessionInfoSchema>;
export type Family = z.infer<typeof familySchema>;
export type FamilyMember = z.infer<typeof familyMemberSchema>;
export type InvitationSummary = z.infer<typeof invitationSummarySchema>;
export type InvitationCreated = z.infer<typeof invitationCreatedSchema>;
export type InvitationPreview = z.infer<typeof invitationPreviewSchema>;

const apiErrorBodySchema = z.object({
  error: z.object({
    code: z.string(),
    message: z.string(),
  }),
});

function getCookie(name: string): string | null {
  if (typeof document === "undefined") return null;
  const prefix = `${name}=`;
  for (const part of document.cookie.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return null;
}

let csrfFetchPromise: Promise<string | null> | null = null;

async function ensureCsrfToken(): Promise<string | null> {
  const existing = getCookie("familyvault_csrf");
  if (existing) {
    return existing;
  }
  if (typeof fetch === "undefined") {
    return null;
  }
  if (!csrfFetchPromise) {
    csrfFetchPromise = fetch(`${API_BASE_URL}/api/v1/auth/csrf`, {
      method: "GET",
      credentials: "include",
      headers: { Accept: "application/json" },
    })
      .then(async (res) => {
        if (!res.ok) {
          return getCookie("familyvault_csrf");
        }
        const data = (await res.json().catch(() => null)) as { csrf_token?: unknown } | null;
        return (
          getCookie("familyvault_csrf") ??
          (typeof data?.csrf_token === "string" ? data.csrf_token : null)
        );
      })
      .catch(() => getCookie("familyvault_csrf"))
      .finally(() => {
        csrfFetchPromise = null;
      });
  }
  return csrfFetchPromise;
}

async function csrfHeaders(method?: string): Promise<Record<string, string>> {
  const upper = (method ?? "GET").toUpperCase();
  if (!["POST", "PUT", "PATCH", "DELETE"].includes(upper)) {
    return {};
  }
  const token = await ensureCsrfToken();
  return token ? { "X-CSRF-Token": token } : {};
}

async function requestJson<T>(
  path: string,
  schema: z.ZodType<T, z.ZodTypeDef, unknown>,
  options: RequestInit = {},
): Promise<T> {
  const securityHeaders = await csrfHeaders(options.method);
  const response = await fetch(`${API_BASE_URL}${path}`, {
    credentials: "include",
    ...options,
    headers: {
      Accept: "application/json",
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...securityHeaders,
      ...options.headers,
    },
  });

  if (response.status === 204) {
    return schema.parse(undefined);
  }

  const rawBody: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const parsedError = apiErrorBodySchema.safeParse(rawBody);
    if (parsedError.success) {
      throw new ApiError(
        parsedError.data.error.message,
        response.status,
        parsedError.data.error.code,
      );
    }
    throw new ApiError(`Request failed (${response.status})`, response.status);
  }

  return schema.parse(rawBody);
}

export function fetchLiveness(): Promise<LivenessStatus> {
  return requestJson("/health", livenessSchema);
}

export function fetchReadiness(): Promise<ReadinessStatus> {
  return requestJson("/health/ready", readinessSchema);
}

export function fetchSystemInfo(): Promise<SystemInfo> {
  return requestJson("/api/v1/info", systemInfoSchema);
}

export function registerUser(payload: {
  email: string;
  full_name: string;
  password: string;
}): Promise<AuthResponse> {
  return requestJson("/api/v1/auth/register", authResponseSchema, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function registerViaInvite(payload: {
  token: string;
  full_name: string;
  password: string;
}): Promise<AuthResponse> {
  return requestJson("/api/v1/auth/register-invite", authResponseSchema, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function loginUser(payload: { email: string; password: string }): Promise<LoginResult> {
  return requestJson("/api/v1/auth/login", loginResultSchema, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function verifyMfaLogin(payload: {
  mfa_challenge_token: string;
  code: string;
}): Promise<AuthResponse> {
  return requestJson("/api/v1/auth/login/mfa", authResponseSchema, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function setupMfa(): Promise<MfaSetup> {
  return requestJson("/api/v1/auth/mfa/setup", mfaSetupSchema, { method: "POST" });
}

export function verifyMfaSetup(code: string): Promise<MfaStatus> {
  return requestJson("/api/v1/auth/mfa/verify-setup", mfaStatusSchema, {
    method: "POST",
    body: JSON.stringify({ code }),
  });
}

export function disableMfa(payload: { password: string; code: string }): Promise<MfaStatus> {
  return requestJson("/api/v1/auth/mfa/disable", mfaStatusSchema, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function revokeOtherSessions(): Promise<{ revoked_count: number }> {
  return requestJson(
    "/api/v1/auth/sessions/revoke-others",
    z.object({ revoked_count: z.number() }),
    { method: "POST" },
  );
}

export function fetchMyAuditLogs(limit = 100): Promise<AuditLogItem[]> {
  return requestJson(`/api/v1/audit-logs?limit=${limit}`, z.array(auditLogSchema));
}

export function fetchFamilyAuditLogs(familyId: string, limit = 100): Promise<AuditLogItem[]> {
  return requestJson(
    `/api/v1/families/${familyId}/audit-logs?limit=${limit}`,
    z.array(auditLogSchema),
  );
}

export function logoutUser(): Promise<void> {
  return requestJson("/api/v1/auth/logout", z.undefined(), { method: "POST" });
}

export function fetchProfile(): Promise<UserProfile> {
  return requestJson("/api/v1/users/me", userProfileSchema);
}

export function updateProfile(payload: { full_name: string }): Promise<UserSummary> {
  return requestJson("/api/v1/users/me", userSummarySchema, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export function fetchSessions(): Promise<SessionInfo[]> {
  return requestJson("/api/v1/auth/sessions", z.array(sessionInfoSchema));
}

export function revokeSession(sessionId: string): Promise<void> {
  return requestJson(`/api/v1/auth/sessions/${sessionId}`, z.undefined(), {
    method: "DELETE",
  });
}

export function fetchFamilies(): Promise<Family[]> {
  return requestJson("/api/v1/families", z.array(familySchema));
}

export function createFamily(payload: { name: string }): Promise<Family> {
  return requestJson("/api/v1/families", familySchema, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function fetchFamilyMembers(familyId: string): Promise<FamilyMember[]> {
  return requestJson(`/api/v1/families/${familyId}/members`, z.array(familyMemberSchema));
}

export function createInvitation(
  familyId: string,
  payload: { email: string; role: FamilyRole },
): Promise<InvitationCreated> {
  return requestJson(`/api/v1/families/${familyId}/invitations`, invitationCreatedSchema, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function fetchInvitations(familyId: string): Promise<InvitationSummary[]> {
  return requestJson(
    `/api/v1/families/${familyId}/invitations`,
    z.array(invitationSummarySchema),
  );
}

export function revokeInvitation(familyId: string, invitationId: string): Promise<void> {
  return requestJson(`/api/v1/families/${familyId}/invitations/${invitationId}`, z.undefined(), {
    method: "DELETE",
  });
}

export function previewInvitation(token: string): Promise<InvitationPreview> {
  const query = new URLSearchParams({ token });
  return requestJson(`/api/v1/invitations/preview?${query.toString()}`, invitationPreviewSchema);
}

export function acceptInvitation(token: string): Promise<Family> {
  return requestJson("/api/v1/invitations/accept", familySchema, {
    method: "POST",
    body: JSON.stringify({ token }),
  });
}

export function updateMemberRole(
  familyId: string,
  memberUserId: string,
  role: FamilyRole,
): Promise<FamilyMember> {
  return requestJson(
    `/api/v1/families/${familyId}/members/${memberUserId}/role`,
    familyMemberSchema,
    {
      method: "PATCH",
      body: JSON.stringify({ role }),
    },
  );
}

export function removeMember(familyId: string, memberUserId: string): Promise<void> {
  return requestJson(`/api/v1/families/${familyId}/members/${memberUserId}`, z.undefined(), {
    method: "DELETE",
  });
}

export const argon2idParamsSchema = z.object({
  m: z.number(),
  t: z.number(),
  p: z.number(),
  dkLen: z.number(),
});

export const passphraseBackupSchema = z.object({
  version: z.literal(1),
  alg: z.literal("AES-256-GCM"),
  iv: z.string(),
  ciphertext: z.string(),
  salt: z.string(),
  kdf: z.literal("argon2id"),
  kdfParams: argon2idParamsSchema,
});

export const recoveryBackupSchema = z.object({
  version: z.literal(1),
  alg: z.literal("AES-256-GCM"),
  iv: z.string(),
  ciphertext: z.string(),
  salt: z.string(),
  kdf: z.literal("hkdf-sha256"),
});

export const identityKeyBundleSchema = z.object({
  id: z.string().uuid(),
  user_id: z.string().uuid(),
  key_version: z.number(),
  algorithm: z.string(),
  public_key_spki_b64: z.string(),
  encrypted_private_key_passphrase: passphraseBackupSchema,
  encrypted_private_key_recovery: recoveryBackupSchema,
  status: z.string(),
  created_at: z.string(),
});

export const identityKeyHistorySchema = z.object({
  id: z.string().uuid(),
  key_version: z.number(),
  algorithm: z.string(),
  status: z.string(),
  created_at: z.string(),
  revoked_at: z.string().nullable(),
});

export const deviceSchema = z.object({
  id: z.string().uuid(),
  device_name: z.string(),
  algorithm: z.string(),
  fingerprint_sha256: z.string(),
  status: z.string(),
  created_at: z.string(),
  last_seen_at: z.string(),
  revoked_at: z.string().nullable(),
});

export type IdentityKeyBundle = z.infer<typeof identityKeyBundleSchema>;
export type IdentityKeyHistory = z.infer<typeof identityKeyHistorySchema>;
export type UserDevice = z.infer<typeof deviceSchema>;

export function fetchMyIdentityKey(): Promise<IdentityKeyBundle> {
  return requestJson("/api/v1/keys/identity/me", identityKeyBundleSchema);
}

export function fetchMyIdentityKeyHistory(): Promise<IdentityKeyHistory[]> {
  return requestJson("/api/v1/keys/identity/history", z.array(identityKeyHistorySchema));
}

export function uploadIdentityKey(payload: {
  key_version: number;
  algorithm: string;
  public_key_spki_b64: string;
  encrypted_private_key_passphrase: z.infer<typeof passphraseBackupSchema>;
  encrypted_private_key_recovery: z.infer<typeof recoveryBackupSchema>;
}): Promise<IdentityKeyBundle> {
  return requestJson("/api/v1/keys/identity", identityKeyBundleSchema, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function updatePassphraseBackup(
  keyId: string,
  encrypted_private_key_passphrase: z.infer<typeof passphraseBackupSchema>,
): Promise<IdentityKeyBundle> {
  return requestJson(`/api/v1/keys/identity/${keyId}/passphrase-backup`, identityKeyBundleSchema, {
    method: "PATCH",
    body: JSON.stringify({ encrypted_private_key_passphrase }),
  });
}

export function revokeIdentityKey(keyId: string): Promise<IdentityKeyHistory> {
  return requestJson(`/api/v1/keys/identity/${keyId}/revoke`, identityKeyHistorySchema, {
    method: "POST",
  });
}

export function fetchDevices(): Promise<UserDevice[]> {
  return requestJson("/api/v1/devices", z.array(deviceSchema));
}

export function registerDevice(payload: {
  device_name: string;
  algorithm: "ECDSA-P256";
  device_public_key_spki_b64: string;
}): Promise<UserDevice> {
  return requestJson("/api/v1/devices", deviceSchema, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function revokeDevice(deviceId: string): Promise<UserDevice> {
  return requestJson(`/api/v1/devices/${deviceId}/revoke`, deviceSchema, {
    method: "POST",
  });
}

export const wrappedDekEnvelopeSchema = z.object({
  version: z.literal(1),
  alg: z.literal("ECDH-P256-HKDF-SHA256-AES256GCM"),
  ephemeralPublicKeySpkiB64: z.string(),
  salt: z.string(),
  iv: z.string(),
  wrappedDek: z.string(),
  recipientKeyVersion: z.number(),
});

export const documentCategoryOptionSchema = z.object({
  value: z.string(),
  label: z.string(),
});

export const documentSummarySchema = z.object({
  id: z.string().uuid(),
  family_id: z.string().uuid(),
  owner_user_id: z.string().uuid(),
  title: z.string(),
  category: z.string(),
  tags: z.array(z.string()),
  mime_type: z.string(),
  original_size_bytes: z.number(),
  ciphertext_size_bytes: z.number(),
  ciphertext_sha256: z.string(),
  plaintext_fingerprint: z.string().nullable().optional(),
  encryption_version: z.number(),
  cipher_algorithm: z.string(),
  expiration_date: z.string().nullable(),
  last_accessed_at: z.string().nullable().optional(),
  deleted_at: z.string().nullable(),
  created_at: z.string(),
  updated_at: z.string(),
});

export const documentDetailSchema = documentSummarySchema.extend({
  my_permission: z.enum(["owner", "view", "download"]).optional().default("owner"),
  wrapped_dek: wrappedDekEnvelopeSchema,
});

export const storageQuotaSchema = z.object({
  used_bytes: z.number(),
  quota_bytes: z.number(),
  active_count: z.number(),
  deleted_count: z.number(),
});

export type DocumentCategoryOption = z.infer<typeof documentCategoryOptionSchema>;
export type DocumentSummary = z.infer<typeof documentSummarySchema>;
export type DocumentDetail = z.infer<typeof documentDetailSchema>;
export type StorageQuota = z.infer<typeof storageQuotaSchema>;

export function fetchDocumentCategories(): Promise<DocumentCategoryOption[]> {
  return requestJson("/api/v1/documents/categories", z.array(documentCategoryOptionSchema));
}

export function fetchDocuments(
  familyId: string,
  params?: { includeDeleted?: boolean; category?: string; tag?: string; q?: string },
): Promise<DocumentSummary[]> {
  const query = new URLSearchParams();
  if (params?.includeDeleted) query.set("include_deleted", "true");
  if (params?.category) query.set("category", params.category);
  if (params?.tag) query.set("tag", params.tag);
  if (params?.q) query.set("q", params.q);
  const qs = query.toString();
  return requestJson(
    `/api/v1/families/${familyId}/documents${qs ? `?${qs}` : ""}`,
    z.array(documentSummarySchema),
  );
}

export function fetchStorageQuota(familyId: string): Promise<StorageQuota> {
  return requestJson(`/api/v1/families/${familyId}/documents/quota`, storageQuotaSchema);
}

export function fetchDocumentDetail(familyId: string, documentId: string): Promise<DocumentDetail> {
  return requestJson(`/api/v1/families/${familyId}/documents/${documentId}`, documentDetailSchema);
}

export async function uploadEncryptedDocument(
  familyId: string,
  payload: {
    envelopeBytes: Uint8Array;
    metadata: {
      document_id: string;
      title: string;
      category: string;
      tags: string[];
      mime_type: string;
      original_size_bytes: number;
      ciphertext_sha256: string;
      plaintext_fingerprint?: string | null;
      expiration_date: string | null;
      wrapped_dek: z.infer<typeof wrappedDekEnvelopeSchema>;
    };
  },
): Promise<DocumentSummary> {
  const formData = new FormData();
  const safeCopy = new Uint8Array(payload.envelopeBytes.byteLength);
  safeCopy.set(payload.envelopeBytes);
  formData.append(
    "file",
    new Blob([safeCopy.buffer], { type: "application/octet-stream" }),
    `${payload.metadata.document_id}.fvenc`,
  );
  formData.append("metadata", JSON.stringify(payload.metadata));

  const securityHeaders = await csrfHeaders("POST");
  const response = await fetch(`${API_BASE_URL}/api/v1/families/${familyId}/documents`, {
    method: "POST",
    credentials: "include",
    headers: securityHeaders,
    body: formData,
  });

  const rawBody: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const parsedError = apiErrorBodySchema.safeParse(rawBody);
    if (parsedError.success) {
      throw new ApiError(
        parsedError.data.error.message,
        response.status,
        parsedError.data.error.code,
      );
    }
    throw new ApiError(`Upload failed (${response.status})`, response.status);
  }
  return documentSummarySchema.parse(rawBody);
}

export async function downloadEncryptedDocumentBytes(
  familyId: string,
  documentId: string,
): Promise<Uint8Array> {
  const response = await fetch(
    `${API_BASE_URL}/api/v1/families/${familyId}/documents/${documentId}/download`,
    { credentials: "include" },
  );
  if (!response.ok) {
    const rawBody: unknown = await response.json().catch(() => null);
    const parsedError = apiErrorBodySchema.safeParse(rawBody);
    if (parsedError.success) {
      throw new ApiError(
        parsedError.data.error.message,
        response.status,
        parsedError.data.error.code,
      );
    }
    throw new ApiError(`Download failed (${response.status})`, response.status);
  }
  return new Uint8Array(await response.arrayBuffer());
}

export function updateDocumentMetadata(
  familyId: string,
  documentId: string,
  payload: { title?: string; category?: string; tags?: string[]; expiration_date?: string | null },
): Promise<DocumentSummary> {
  return requestJson(`/api/v1/families/${familyId}/documents/${documentId}`, documentSummarySchema, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export function softDeleteDocument(familyId: string, documentId: string): Promise<DocumentSummary> {
  return requestJson(`/api/v1/families/${familyId}/documents/${documentId}`, documentSummarySchema, {
    method: "DELETE",
  });
}

export function restoreDocument(familyId: string, documentId: string): Promise<DocumentSummary> {
  return requestJson(
    `/api/v1/families/${familyId}/documents/${documentId}/restore`,
    documentSummarySchema,
    { method: "POST" },
  );
}

export function permanentlyDeleteDocument(familyId: string, documentId: string): Promise<void> {
  return requestJson(
    `/api/v1/families/${familyId}/documents/${documentId}/permanent`,
    z.undefined(),
    { method: "DELETE" },
  );
}

export async function viewEncryptedDocumentBytes(
  familyId: string,
  documentId: string,
): Promise<Uint8Array> {
  const response = await fetch(
    `${API_BASE_URL}/api/v1/families/${familyId}/documents/${documentId}/view`,
    { credentials: "include" },
  );
  if (!response.ok) {
    const rawBody: unknown = await response.json().catch(() => null);
    const parsedError = apiErrorBodySchema.safeParse(rawBody);
    if (parsedError.success) {
      throw new ApiError(
        parsedError.data.error.message,
        response.status,
        parsedError.data.error.code,
      );
    }
    throw new ApiError(`View failed (${response.status})`, response.status);
  }
  return new Uint8Array(await response.arrayBuffer());
}

export const familyMemberPublicKeySchema = z.object({
  user_id: z.string().uuid(),
  full_name: z.string(),
  email: z.string().email(),
  role: familyRoleSchema,
  key_version: z.number().nullable(),
  algorithm: z.string().nullable(),
  public_key_spki_b64: z.string().nullable(),
});

export const sharePermissionSchema = z.enum(["view", "download"]);
export const shareScopeSchema = z.enum(["member", "family"]);

export const shareSummarySchema = z.object({
  id: z.string().uuid(),
  document_id: z.string().uuid(),
  family_id: z.string().uuid(),
  recipient_user_id: z.string().uuid(),
  recipient_email: z.string().email(),
  recipient_full_name: z.string(),
  permission: sharePermissionSchema,
  share_scope: shareScopeSchema,
  status: z.enum(["active", "expired", "revoked"]),
  expires_at: z.string().nullable(),
  revoked_at: z.string().nullable(),
  created_at: z.string(),
});

export const sharedWithMeItemSchema = z.object({
  share_id: z.string().uuid(),
  document_id: z.string().uuid(),
  family_id: z.string().uuid(),
  family_name: z.string(),
  owner_user_id: z.string().uuid(),
  owner_name: z.string(),
  owner_email: z.string().email(),
  title: z.string(),
  category: z.string(),
  tags: z.array(z.string()),
  mime_type: z.string(),
  original_size_bytes: z.number(),
  ciphertext_size_bytes: z.number(),
  ciphertext_sha256: z.string(),
  plaintext_fingerprint: z.string().nullable().optional(),
  encryption_version: z.number(),
  permission: sharePermissionSchema,
  share_scope: shareScopeSchema,
  expires_at: z.string().nullable(),
  shared_at: z.string(),
});

export type FamilyMemberPublicKey = z.infer<typeof familyMemberPublicKeySchema>;
export type SharePermission = z.infer<typeof sharePermissionSchema>;
export type ShareScope = z.infer<typeof shareScopeSchema>;
export type ShareSummary = z.infer<typeof shareSummarySchema>;
export type SharedWithMeItem = z.infer<typeof sharedWithMeItemSchema>;

export function fetchFamilyPublicKeys(familyId: string): Promise<FamilyMemberPublicKey[]> {
  return requestJson(
    `/api/v1/families/${familyId}/public-keys`,
    z.array(familyMemberPublicKeySchema),
  );
}

export function fetchDocumentShares(
  familyId: string,
  documentId: string,
): Promise<ShareSummary[]> {
  return requestJson(
    `/api/v1/families/${familyId}/documents/${documentId}/shares`,
    z.array(shareSummarySchema),
  );
}

export function shareDocumentWithRecipients(
  familyId: string,
  documentId: string,
  payload: {
    share_scope: ShareScope;
    recipients: Array<{
      recipient_user_id: string;
      permission: SharePermission;
      expires_at: string | null;
      wrapped_dek: z.infer<typeof wrappedDekEnvelopeSchema>;
    }>;
  },
): Promise<ShareSummary[]> {
  return requestJson(
    `/api/v1/families/${familyId}/documents/${documentId}/shares`,
    z.array(shareSummarySchema),
    {
      method: "POST",
      body: JSON.stringify(payload),
    },
  );
}

export function updateDocumentShare(
  familyId: string,
  documentId: string,
  shareId: string,
  payload: { permission?: SharePermission; expires_at?: string | null },
): Promise<ShareSummary> {
  return requestJson(
    `/api/v1/families/${familyId}/documents/${documentId}/shares/${shareId}`,
    shareSummarySchema,
    {
      method: "PATCH",
      body: JSON.stringify(payload),
    },
  );
}

export function revokeDocumentShare(
  familyId: string,
  documentId: string,
  shareId: string,
): Promise<void> {
  return requestJson(
    `/api/v1/families/${familyId}/documents/${documentId}/shares/${shareId}`,
    z.undefined(),
    { method: "DELETE" },
  );
}

export function makeDocumentPrivate(familyId: string, documentId: string): Promise<void> {
  return requestJson(
    `/api/v1/families/${familyId}/documents/${documentId}/make-private`,
    z.undefined(),
    { method: "POST" },
  );
}

export function fetchSharedWithMe(): Promise<SharedWithMeItem[]> {
  return requestJson("/api/v1/shared-with-me", z.array(sharedWithMeItemSchema));
}

export const accessibleDocumentSchema = documentSummarySchema.extend({
  owner_name: z.string(),
  owner_email: z.string().email(),
  access_type: z.enum(["owner", "view", "download"]),
});

export const categoryCountSchema = z.object({
  value: z.string(),
  label: z.string(),
  count: z.number(),
});

export const dashboardSummarySchema = z.object({
  total_owned_documents: z.number(),
  total_shared_with_me: z.number(),
  storage_used_bytes: z.number(),
  storage_quota_bytes: z.number(),
  upcoming_expirations_count: z.number(),
  unread_notifications_count: z.number(),
  recent_uploads: z.array(accessibleDocumentSchema),
  recently_accessed: z.array(accessibleDocumentSchema),
  upcoming_expirations: z.array(accessibleDocumentSchema),
});

export const notificationItemSchema = z.object({
  id: z.string().uuid(),
  family_id: z.string().uuid(),
  document_id: z.string().uuid(),
  notification_type: z.string(),
  reminder_window_days: z.number(),
  title: z.string(),
  message: z.string(),
  is_read: z.boolean(),
  emailed_at: z.string().nullable(),
  created_at: z.string(),
});

export const notificationListSchema = z.object({
  unread_count: z.number(),
  items: z.array(notificationItemSchema),
});

export const expirationCheckSchema = z.object({
  generated_count: z.number(),
  emailed_count: z.number(),
  smtp_enabled: z.boolean(),
  unread_count: z.number(),
});

export type AccessibleDocument = z.infer<typeof accessibleDocumentSchema>;
export type CategoryCount = z.infer<typeof categoryCountSchema>;
export type DashboardSummary = z.infer<typeof dashboardSummarySchema>;
export type NotificationItem = z.infer<typeof notificationItemSchema>;
export type NotificationList = z.infer<typeof notificationListSchema>;
export type ExpirationCheckResult = z.infer<typeof expirationCheckSchema>;

export function searchAccessibleDocuments(
  familyId: string,
  params?: {
    q?: string;
    category?: string;
    owner_scope?: "all" | "mine" | "shared";
    tag?: string;
    expiring_within_days?: number;
    sort_by?: "created_at" | "updated_at" | "expiration_date" | "title" | "last_accessed_at";
    sort_dir?: "asc" | "desc";
  },
): Promise<AccessibleDocument[]> {
  const query = new URLSearchParams();
  if (params?.q) query.set("q", params.q);
  if (params?.category) query.set("category", params.category);
  if (params?.owner_scope) query.set("owner_scope", params.owner_scope);
  if (params?.tag) query.set("tag", params.tag);
  if (params?.expiring_within_days !== undefined) {
    query.set("expiring_within_days", String(params.expiring_within_days));
  }
  if (params?.sort_by) query.set("sort_by", params.sort_by);
  if (params?.sort_dir) query.set("sort_dir", params.sort_dir);
  const qs = query.toString();
  return requestJson(
    `/api/v1/families/${familyId}/documents/search${qs ? `?${qs}` : ""}`,
    z.array(accessibleDocumentSchema),
  );
}

export function fetchCategorySummary(familyId: string): Promise<CategoryCount[]> {
  return requestJson(
    `/api/v1/families/${familyId}/documents/categories/summary`,
    z.array(categoryCountSchema),
  );
}

export function fetchDashboardSummary(): Promise<DashboardSummary> {
  return requestJson("/api/v1/dashboard/summary", dashboardSummarySchema);
}

export function fetchNotifications(unreadOnly = false): Promise<NotificationList> {
  const qs = unreadOnly ? "?unread_only=true" : "";
  return requestJson(`/api/v1/notifications${qs}`, notificationListSchema);
}

export function checkExpirations(): Promise<ExpirationCheckResult> {
  return requestJson("/api/v1/notifications/check-expirations", expirationCheckSchema, {
    method: "POST",
  });
}

export function markNotificationRead(notificationId: string): Promise<NotificationItem> {
  return requestJson(`/api/v1/notifications/${notificationId}/read`, notificationItemSchema, {
    method: "PATCH",
  });
}

export function markAllNotificationsRead(): Promise<{ marked_read: number }> {
  return requestJson("/api/v1/notifications/mark-all-read", z.object({ marked_read: z.number() }), {
    method: "POST",
  });
}
