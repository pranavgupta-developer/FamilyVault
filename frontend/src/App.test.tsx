import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";
import { logoutUser } from "./lib/api";

function mockUnauthenticatedWithStatus() {
  return vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
    const url = String(input);
    if (url.endsWith("/api/v1/users/me")) {
      return Promise.resolve(
        new Response(
          JSON.stringify({ error: { code: "unauthenticated", message: "Authentication required." } }),
          { status: 401 },
        ),
      );
    }
    if (url.endsWith("/health")) {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            status: "ok",
            service: "FamilyVault",
            version: "0.1.0",
            environment: "development",
          }),
          { status: 200 },
        ),
      );
    }
    if (url.endsWith("/health/ready")) {
      return Promise.resolve(
        new Response(JSON.stringify({ status: "ready", database: "connected" }), { status: 200 }),
      );
    }
    if (url.endsWith("/api/v1/info")) {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            name: "FamilyVault",
            version: "0.1.0",
            environment: "development",
            phase: 2,
            e2ee_architecture: "client-side-zero-knowledge-planned",
          }),
          { status: 200 },
        ),
      );
    }
    return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
  });
}

describe("FamilyVault Phase 2 UI", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    document.documentElement.classList.remove("dark");
    window.history.pushState({}, "", "/");
  });

  it("renders system foundation status at /status and toggles dark mode", async () => {
    window.history.pushState({}, "", "/status");
    mockUnauthenticatedWithStatus();

    render(<App />);

    expect(screen.getByText("System Foundation Status")).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText("Online")).toBeInTheDocument();
      expect(screen.getByText("Connected")).toBeInTheDocument();
    });

    const themeButton = screen.getByRole("button", { name: /switch to dark mode/i });
    fireEvent.click(themeButton);
    expect(document.documentElement.classList.contains("dark")).toBe(true);
  });

  it("redirects unauthenticated users to login and signs in to dashboard", async () => {
    window.history.pushState({}, "", "/dashboard");
    let authenticated = false;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/login") && init?.method === "POST") {
        authenticated = true;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              user_id: "11111111-1111-4111-8111-111111111111",
              email: "alice@example.com",
              full_name: "Alice Sharma",
              session_id: "22222222-2222-4222-8222-222222222222",
              expires_at: "2026-12-23T12:00:00Z",
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/users/me")) {
        if (!authenticated) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                error: { code: "unauthenticated", message: "Authentication required." },
              }),
              { status: 401 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              user: {
                id: "11111111-1111-4111-8111-111111111111",
                email: "alice@example.com",
                full_name: "Alice Sharma",
                is_active: true,
                created_at: "2026-12-22T10:00:00Z",
              },
              families: [
                {
                  family_id: "33333333-3333-4333-8333-333333333333",
                  family_name: "Sharma Family Vault",
                  role: "admin",
                  joined_at: "2026-12-22T10:05:00Z",
                },
              ],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/families")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "33333333-3333-4333-8333-333333333333",
                name: "Sharma Family Vault",
                my_role: "admin",
                created_at: "2026-12-22T10:05:00Z",
              },
            ]),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Sign in to FamilyVault")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "alice@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "CorrectHorse99BatteryStaple" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign In" }));

    await waitFor(() => {
      expect(screen.getByText("Welcome, Alice Sharma")).toBeInTheDocument();
      expect(screen.getByText("Sharma Family Vault")).toBeInTheDocument();
    });
  });

  it("previews invitation details on the registration page", async () => {
    window.history.pushState({}, "", "/register?invite=test-invite-token-123456");

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/users/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ error: { code: "unauthenticated", message: "Auth required" } }),
            { status: 401 },
          ),
        );
      }
      if (url.includes("/api/v1/invitations/preview")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              family_id: "33333333-3333-4333-8333-333333333333",
              family_name: "Gupta Family",
              invitee_email: "priya@example.com",
              role: "member",
              status: "pending",
              expires_at: "2026-12-25T10:00:00Z",
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Gupta Family")).toBeInTheDocument();
      expect(screen.getByText("Role: member")).toBeInTheDocument();
    });
  });

  it("renders Vault Encryption Keys & Devices page when authenticated", async () => {
    window.history.pushState({}, "", "/keys");

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/users/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              user: {
                id: "11111111-1111-4111-8111-111111111111",
                email: "alice@example.com",
                full_name: "Alice Sharma",
                is_active: true,
                created_at: "2026-12-22T10:00:00Z",
              },
              families: [],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/keys/identity/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: { code: "identity_key_not_initialized", message: "No key" },
            }),
            { status: 404 },
          ),
        );
      }
      if (url.endsWith("/api/v1/keys/identity/history") || url.endsWith("/api/v1/devices")) {
        return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Vault Encryption Keys & Devices")).toBeInTheDocument();
      expect(screen.getByText("Generate Identity Key & Recovery Code")).toBeInTheDocument();
      expect(screen.getByText("Trusted Devices")).toBeInTheDocument();
    });
  });

  it("renders My Encrypted Documents page with quota and document list", async () => {
    window.history.pushState({}, "", "/documents");

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/users/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              user: {
                id: "11111111-1111-4111-8111-111111111111",
                email: "alice@example.com",
                full_name: "Alice Sharma",
                is_active: true,
                created_at: "2026-12-22T10:00:00Z",
              },
              families: [],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/families")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "33333333-3333-4333-8333-333333333333",
                name: "Sharma Family Vault",
                my_role: "admin",
                created_at: "2026-12-22T10:05:00Z",
              },
            ]),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/documents/categories")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([{ value: "passport", label: "Passport" }]),
            { status: 200 },
          ),
        );
      }
      if (url.includes("/documents/quota")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              used_bytes: 2048,
              quota_bytes: 1048576,
              active_count: 1,
              deleted_count: 0,
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes("/documents")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "44444444-4444-4444-8444-444444444444",
                family_id: "33333333-3333-4333-8333-333333333333",
                owner_user_id: "11111111-1111-4111-8111-111111111111",
                title: "Passport Scan",
                category: "passport",
                tags: ["travel"],
                mime_type: "application/pdf",
                original_size_bytes: 1500,
                ciphertext_size_bytes: 2048,
                ciphertext_sha256: "a".repeat(64),
                encryption_version: 1,
                cipher_algorithm: "AES-256-GCM",
                expiration_date: null,
                deleted_at: null,
                created_at: "2026-12-22T10:05:00Z",
                updated_at: "2026-12-22T10:05:00Z",
              },
            ]),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "My Encrypted Documents" })).toBeInTheDocument();
      expect(screen.getByText(/Storage Quota:/)).toBeInTheDocument();
      expect(screen.getByText("Passport Scan")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "View" })).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Download" })).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Add Document" })).toHaveAttribute("href", "/upload");
    });

    // Test Grid/List toggle and Edit Metadata dialog
    fireEvent.click(screen.getByRole("button", { name: "Grid view" }));
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText("Edit Document Metadata")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Test Mobile Navigation Drawer opens and closes cleanly
    fireEvent.click(screen.getByRole("button", { name: "Open navigation menu" }));
    expect(screen.getByRole("dialog", { name: "Mobile navigation" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close navigation menu" }));
    expect(screen.queryByRole("dialog", { name: "Mobile navigation" })).not.toBeInTheDocument();

    // Navigate to dedicated /upload page and verify pre-upload file preview
    fireEvent.click(screen.getByRole("link", { name: "Add Document" }));
    const fileInput = await screen.findByLabelText("Choose document file");

    const createUrlMock = vi.fn(() => "blob:mock-preview-url");
    const revokeUrlMock = vi.fn();
    URL.createObjectURL = createUrlMock;
    URL.revokeObjectURL = revokeUrlMock;

    const samplePdf = new File(["%PDF-1.4"], "aadhaar.pdf", { type: "application/pdf" });
    fireEvent.change(fileInput, { target: { files: [samplePdf] } });

    const previewBtn = await screen.findByRole("button", { name: /preview file/i });
    fireEvent.click(previewBtn);

    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText("Local File Preview (Before Upload)")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /close preview/i }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(revokeUrlMock).toHaveBeenCalledWith("blob:mock-preview-url");
  });

  it("renders Shared With Me page with view-only permission indicator", async () => {
    window.history.pushState({}, "", "/shared");

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/users/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              user: {
                id: "22222222-2222-4222-8222-222222222222",
                email: "bob@example.com",
                full_name: "Bob Member",
                is_active: true,
                created_at: "2026-12-22T10:00:00Z",
              },
              families: [],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/shared-with-me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                share_id: "55555555-5555-4555-8555-555555555555",
                document_id: "44444444-4444-4444-8444-444444444444",
                family_id: "33333333-3333-4333-8333-333333333333",
                family_name: "Sharma Family Vault",
                owner_user_id: "11111111-1111-4111-8111-111111111111",
                owner_name: "Alice Sharma",
                owner_email: "alice@example.com",
                title: "Family Insurance Policy",
                category: "insurance_document",
                tags: ["health"],
                mime_type: "application/pdf",
                original_size_bytes: 1500,
                ciphertext_size_bytes: 2048,
                ciphertext_sha256: "a".repeat(64),
                encryption_version: 1,
                permission: "view",
                share_scope: "family",
                expires_at: null,
                shared_at: "2026-12-22T10:05:00Z",
              },
            ]),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Authorized Shared Documents")).toBeInTheDocument();
      expect(screen.getByText("Family Insurance Policy")).toBeInTheDocument();
      expect(screen.getByText("Decrypt & View")).toBeInTheDocument();
    });
  });

  it("renders Categories and Notifications pages", async () => {
    window.history.pushState({}, "", "/notifications");

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/users/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              user: {
                id: "11111111-1111-4111-8111-111111111111",
                email: "alice@example.com",
                full_name: "Alice Sharma",
                is_active: true,
                created_at: "2026-12-22T10:00:00Z",
              },
              families: [],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes("/api/v1/notifications")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              unread_count: 1,
              items: [
                {
                  id: "66666666-6666-4666-8666-666666666666",
                  family_id: "33333333-3333-4333-8333-333333333333",
                  document_id: "44444444-4444-4444-8444-444444444444",
                  notification_type: "expiration_upcoming",
                  reminder_window_days: 7,
                  title: "Renewal reminder: Passport Scan",
                  message: "Expires in 5 day(s).",
                  is_read: false,
                  emailed_at: null,
                  created_at: "2026-12-22T10:05:00Z",
                },
              ],
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Expiration & Renewal Reminders")).toBeInTheDocument();
      expect(screen.getByText("Renewal reminder: Passport Scan")).toBeInTheDocument();
      expect(screen.getByText("1 unread")).toBeInTheDocument();
    });
  });

  it("handles MFA login challenge flow and renders Security Audit History", async () => {
    window.history.pushState({}, "", "/login");
    let authenticated = false;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/login") && init?.method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              mfa_required: true,
              mfa_challenge_token: "challenge-token-1234567890",
              expires_at: "2026-12-23T12:00:00Z",
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/auth/login/mfa") && init?.method === "POST") {
        authenticated = true;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              mfa_required: false,
              user_id: "11111111-1111-4111-8111-111111111111",
              email: "alice@example.com",
              full_name: "Alice Sharma",
              session_id: "22222222-2222-4222-8222-222222222222",
              expires_at: "2026-12-23T12:00:00Z",
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/users/me")) {
        if (!authenticated) {
          return Promise.resolve(
            new Response(
              JSON.stringify({ error: { code: "unauthenticated", message: "Auth required" } }),
              { status: 401 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              user: {
                id: "11111111-1111-4111-8111-111111111111",
                email: "alice@example.com",
                full_name: "Alice Sharma",
                is_active: true,
                mfa_enabled: true,
                created_at: "2026-12-22T10:00:00Z",
              },
              families: [],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/families")) {
        return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
      }
      if (url.endsWith("/api/v1/dashboard/summary")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              total_owned_documents: 0,
              total_shared_with_me: 0,
              storage_used_bytes: 0,
              storage_quota_bytes: 1048576,
              upcoming_expirations_count: 0,
              unread_notifications_count: 0,
              recent_uploads: [],
              recently_accessed: [],
              upcoming_expirations: [],
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Sign in to FamilyVault")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "alice@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "CorrectHorse99BatteryStaple" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign In" }));

    await waitFor(() => {
      expect(screen.getByText("Two-Factor Verification")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Authenticator Code"), {
      target: { value: "123456" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Verify & Sign In" }));

    await waitFor(() => {
      expect(screen.getByText("Welcome, Alice Sharma")).toBeInTheDocument();
    });
  });

  it("bootstraps missing CSRF token before sending unsafe requests", async () => {
    document.cookie = "familyvault_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/";
    const capturedHeaders: Record<string, string>[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/csrf")) {
        document.cookie = "familyvault_csrf=bootstrapped-csrf-token; path=/";
        return Promise.resolve(
          new Response(JSON.stringify({ csrf_token: "bootstrapped-csrf-token" }), { status: 200 }),
        );
      }
      if (url.endsWith("/api/v1/auth/logout") && init?.method === "POST") {
        capturedHeaders.push((init.headers as Record<string, string>) ?? {});
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });

    await logoutUser();

    expect(capturedHeaders).toHaveLength(1);
    expect(capturedHeaders[0]["X-CSRF-Token"]).toBe("bootstrapped-csrf-token");
    document.cookie = "familyvault_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/";
  });

  it("renders Family Documents and Document Details routes with confirmation dialogs", async () => {
    window.history.pushState({}, "", "/family-documents");

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/users/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              user: {
                id: "11111111-1111-4111-8111-111111111111",
                email: "alice@example.com",
                full_name: "Alice Sharma",
                is_active: true,
                mfa_enabled: false,
                created_at: "2026-12-22T10:00:00Z",
              },
              families: [],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/families")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "33333333-3333-4333-8333-333333333333",
                name: "Sharma Family Vault",
                my_role: "admin",
                created_at: "2026-12-22T10:05:00Z",
              },
            ]),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/documents/categories")) {
        return Promise.resolve(
          new Response(JSON.stringify([{ value: "passport", label: "Passport" }]), { status: 200 }),
        );
      }
      if (url.includes("/documents/search")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "44444444-4444-4444-8444-444444444444",
                family_id: "33333333-3333-4333-8333-333333333333",
                owner_user_id: "11111111-1111-4111-8111-111111111111",
                title: "Family Passport Archive",
                category: "passport",
                tags: ["travel"],
                mime_type: "application/pdf",
                original_size_bytes: 1500,
                ciphertext_size_bytes: 2048,
                ciphertext_sha256: "a".repeat(64),
                encryption_version: 1,
                cipher_algorithm: "AES-256-GCM",
                expiration_date: "2030-01-01",
                deleted_at: null,
                created_at: "2026-12-22T10:05:00Z",
                updated_at: "2026-12-22T10:05:00Z",
                owner_name: "Alice Sharma",
                owner_email: "alice@example.com",
                access_type: "owner",
              },
            ]),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/documents/44444444-4444-4444-8444-444444444444")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "44444444-4444-4444-8444-444444444444",
              family_id: "33333333-3333-4333-8333-333333333333",
              owner_user_id: "11111111-1111-4111-8111-111111111111",
              title: "Family Passport Archive",
              category: "passport",
              tags: ["travel"],
              mime_type: "application/pdf",
              original_size_bytes: 1500,
              ciphertext_size_bytes: 2048,
              ciphertext_sha256: "a".repeat(64),
              encryption_version: 1,
              cipher_algorithm: "AES-256-GCM",
              expiration_date: "2030-01-01",
              deleted_at: null,
              created_at: "2026-12-22T10:05:00Z",
              updated_at: "2026-12-22T10:05:00Z",
              my_permission: "owner",
              wrapped_dek: {
                version: 1,
                alg: "ECDH-P256-HKDF-SHA256-AES256GCM",
                ephemeralPublicKeySpkiB64: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFakeKey",
                salt: "U2FsdEZvclRlc3RpbmdBZ2Fpbg==",
                iv: "AAAAAAAAAAAAAAAA",
                wrappedDek: "V3JhcHBlZERFa1BheWxvYWRGb3JUZXN0aW5nMTIzNDU=",
                recipientKeyVersion: 1,
              },
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/shares")) {
        return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Family Documents" })).toBeInTheDocument();
      expect(screen.getByText("Family Passport Archive")).toBeInTheDocument();
    });

    // Click into Document Details view and verify Move to Trash asks confirmation
    fireEvent.click(screen.getByRole("link", { name: "Details" }));
    await waitFor(() => {
      expect(screen.getByText("Cryptographic Integrity & Sharing")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
    expect(screen.getByText("Move document to Trash?")).toBeInTheDocument();
  });
});
