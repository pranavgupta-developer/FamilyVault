import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, KeyRound, ShieldCheck, Sparkles, Trash2, User } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { useNavigate } from "react-router-dom";
import { z } from "zod";

import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { LoadingState, PageHeader } from "@/components/ui/page-header";
import { useToast } from "@/components/ui/toast";
import { useLocalAiPreference } from "@/lib/ai/preferences";
import {
  ApiError,
  type MfaSetup,
  disableMfa,
  fetchSessions,
  revokeOtherSessions,
  revokeSession,
  setupMfa,
  updateProfile,
  verifyMfaSetup,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";

const profileSchema = z.object({
  full_name: z.string().trim().min(2, "Name must be at least 2 characters.").max(120),
});

export function SecurityPage() {
  const { profile, refreshAuth, logout } = useAuth();
  const { aiEnabled, setAiEnabled } = useLocalAiPreference();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const [mfaSetupData, setMfaSetupData] = useState<MfaSetup | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [disablePassword, setDisablePassword] = useState("");
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [mfaMessage, setMfaMessage] = useState<string | null>(null);
  const [confirmRevokeOthers, setConfirmRevokeOthers] = useState(false);

  const sessionsQuery = useQuery({
    queryKey: ["auth", "sessions"],
    queryFn: fetchSessions,
  });

  const form = useForm<z.infer<typeof profileSchema>>({
    resolver: zodResolver(profileSchema),
    values: { full_name: profile?.user.full_name ?? "" },
  });

  const profileMutation = useMutation({
    mutationFn: updateProfile,
    onSuccess: async () => {
      await refreshAuth();
      notify({ title: "Profile updated", variant: "success" });
    },
    onError: (err) => {
      notify({
        title: "Profile update failed",
        description: err instanceof ApiError ? err.message : "Could not save profile.",
        variant: "error",
      });
    },
  });

  const setupMfaMutation = useMutation({
    mutationFn: setupMfa,
    onSuccess: (data) => {
      setMfaError(null);
      setCopiedSecret(false);
      setMfaSetupData(data);
    },
    onError: (err) => {
      setMfaError(err instanceof ApiError ? err.message : "Could not initialize MFA.");
    },
  });

  const verifyMfaMutation = useMutation({
    mutationFn: () => verifyMfaSetup(totpCode.trim()),
    onSuccess: async () => {
      setMfaError(null);
      setMfaMessage("Two-factor authentication is now enabled.");
      setMfaSetupData(null);
      setTotpCode("");
      await refreshAuth();
      notify({ title: "TOTP MFA enabled", variant: "success" });
    },
    onError: (err) => {
      setMfaError(err instanceof ApiError ? err.message : "Invalid TOTP code.");
    },
  });

  const disableMfaMutation = useMutation({
    mutationFn: () => disableMfa({ password: disablePassword, code: totpCode.trim() }),
    onSuccess: async () => {
      setMfaError(null);
      setMfaMessage("Two-factor authentication has been disabled.");
      setDisablePassword("");
      setTotpCode("");
      await refreshAuth();
      notify({ title: "TOTP MFA disabled", variant: "info" });
    },
    onError: (err) => {
      setMfaError(err instanceof ApiError ? err.message : "Could not disable MFA.");
    },
  });

  const revokeMutation = useMutation({
    mutationFn: async ({ id, isCurrent }: { id: string; isCurrent: boolean }) => {
      await revokeSession(id);
      return isCurrent;
    },
    onSuccess: async (wasCurrent) => {
      if (wasCurrent) {
        await logout();
        navigate("/login");
        return;
      }
      await queryClient.invalidateQueries({ queryKey: ["auth", "sessions"] });
      notify({ title: "Session revoked", variant: "info" });
    },
    onError: (err) => {
      notify({
        title: "Failed to revoke session",
        description: err instanceof ApiError ? err.message : "Try again.",
        variant: "error",
      });
    },
  });

  const revokeOthersMutation = useMutation({
    mutationFn: revokeOtherSessions,
    onSuccess: async (res) => {
      setConfirmRevokeOthers(false);
      await queryClient.invalidateQueries({ queryKey: ["auth", "sessions"] });
      notify({
        title: "Other sessions signed out",
        description: `${res.revoked_count} session(s) revoked.`,
        variant: "success",
      });
    },
    onError: (err) => {
      setConfirmRevokeOthers(false);
      notify({
        title: "Revocation failed",
        description: err instanceof ApiError ? err.message : "Could not revoke other sessions.",
        variant: "error",
      });
    },
  });

  const handleCopySecret = async () => {
    if (!mfaSetupData) return;
    try {
      await navigator.clipboard.writeText(mfaSetupData.secret);
      setCopiedSecret(true);
      notify({ title: "TOTP secret copied", variant: "success" });
    } catch {
      notify({ title: "Copy manually", description: mfaSetupData.secret, variant: "info" });
    }
  };

  const mfaEnabled = profile?.user.mfa_enabled ?? false;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings, MFA & Active Sessions"
        description="Manage your account profile, two-factor authentication, on-device AI controls, and browser sessions."
        breadcrumbs={[{ label: "Dashboard", to: "/dashboard" }, { label: "Settings & Security" }]}
      />

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <User className="h-5 w-5 text-primary" aria-hidden="true" />
              <CardTitle>Profile Details</CardTitle>
            </div>
            <CardDescription>Signed in as {profile?.user.email}</CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="space-y-2"
              onSubmit={form.handleSubmit((values) => profileMutation.mutate(values))}
              noValidate
            >
              <label htmlFor="profile-full-name" className="text-xs font-medium">
                Display Name
              </label>
              <div className="flex gap-2">
                <Input id="profile-full-name" {...form.register("full_name")} />
                <Button type="submit" disabled={profileMutation.isPending}>
                  {profileMutation.isPending ? "Saving..." : "Save"}
                </Button>
              </div>
              {form.formState.errors.full_name && (
                <p className="text-xs text-rose-600 dark:text-rose-400">
                  {form.formState.errors.full_name.message}
                </p>
              )}
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-primary" aria-hidden="true" />
                <CardTitle>Two-Factor Authentication (TOTP)</CardTitle>
              </div>
              <Badge variant={mfaEnabled ? "success" : "secondary"}>
                {mfaEnabled ? "Enabled" : "Disabled"}
              </Badge>
            </div>
            <CardDescription>
              Protect sign-ins with an authenticator app (RFC 6238 TOTP).
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {mfaError && <Alert variant="error">{mfaError}</Alert>}
            {mfaMessage && <Alert variant="success">{mfaMessage}</Alert>}

            {!mfaEnabled && !mfaSetupData && (
              <Button
                type="button"
                onClick={() => setupMfaMutation.mutate()}
                disabled={setupMfaMutation.isPending}
              >
                {setupMfaMutation.isPending ? "Generating Secret..." : "Enable TOTP MFA"}
              </Button>
            )}

            {!mfaEnabled && mfaSetupData && (
              <div className="space-y-3 text-xs">
                <div className="rounded-lg border border-border bg-muted/40 p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-medium text-foreground">
                      Add this secret to your authenticator app:
                    </p>
                    <Button type="button" size="sm" variant="outline" onClick={handleCopySecret}>
                      {copiedSecret ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                      {copiedSecret ? "Copied" : "Copy"}
                    </Button>
                  </div>
                  <code className="block break-all font-mono text-foreground">
                    {mfaSetupData.secret}
                  </code>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Input
                    aria-label="Enter 6-digit authenticator code"
                    placeholder="Enter 6-digit code"
                    inputMode="numeric"
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    className="flex-1"
                  />
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => {
                      setMfaSetupData(null);
                      setTotpCode("");
                    }}
                  >
                    Cancel
                  </Button>
                  <Button
                    type="button"
                    onClick={() => verifyMfaMutation.mutate()}
                    disabled={verifyMfaMutation.isPending || !/^\d{6}$/.test(totpCode.trim())}
                  >
                    {verifyMfaMutation.isPending ? "Verifying..." : "Verify & Enable"}
                  </Button>
                </div>
              </div>
            )}

            {mfaEnabled && (
              <div className="space-y-2">
                <Input
                  aria-label="Account password to disable MFA"
                  type="password"
                  placeholder="Account password to disable MFA"
                  value={disablePassword}
                  onChange={(e) => setDisablePassword(e.target.value)}
                />
                <div className="flex gap-2">
                  <Input
                    aria-label="Current 6-digit TOTP code"
                    placeholder="Current 6-digit TOTP code"
                    inputMode="numeric"
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                  />
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => disableMfaMutation.mutate()}
                    disabled={
                      disableMfaMutation.isPending ||
                      !disablePassword ||
                      !/^\d{6}$/.test(totpCode.trim())
                    }
                  >
                    {disableMfaMutation.isPending ? "Disabling..." : "Disable MFA"}
                  </Button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound className="h-5 w-5 text-primary" aria-hidden="true" />
              <CardTitle>Active Sessions</CardTitle>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setConfirmRevokeOthers(true)}
              disabled={revokeOthersMutation.isPending || (sessionsQuery.data?.length ?? 0) <= 1}
            >
              Revoke All Other Sessions
            </Button>
          </div>
          <CardDescription>
            Sessions are stored as SHA-256 digests and issued in HttpOnly cookies with CSRF
            protection.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {sessionsQuery.isLoading ? (
            <LoadingState message="Loading active sessions..." />
          ) : (
            sessionsQuery.data?.map((session) => (
              <div
                key={session.id}
                className="flex flex-col justify-between gap-2 rounded-lg border border-border p-3.5 sm:flex-row sm:items-center"
              >
                <div className="space-y-0.5 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-foreground">
                      {session.user_agent || "Unknown browser"}
                    </span>
                    {session.is_current && <Badge variant="success">Current</Badge>}
                  </div>
                  <p className="text-muted-foreground">
                    IP: {session.ip_address || "unknown"} • Last seen:{" "}
                    {new Date(session.last_seen_at).toLocaleString()}
                  </p>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={revokeMutation.isPending}
                  onClick={() =>
                    revokeMutation.mutate({ id: session.id, isCurrent: session.is_current })
                  }
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Revoke
                </Button>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Sparkles className="h-5 w-5 text-primary" aria-hidden="true" />
              <CardTitle>Optional On-Device AI Assistant</CardTitle>
            </div>
            <Badge variant={aiEnabled ? "success" : "secondary"}>
              {aiEnabled ? "On-Device Only" : "Disabled"}
            </Badge>
          </div>
          <CardDescription>
            Local browser text/OCR extraction, document classification, keyed HMAC duplicate
            detection, summaries, and natural-language query parsing.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-xs text-muted-foreground">
            External AI APIs are never contacted. When enabled, analysis runs strictly in volatile
            browser memory on files you already unlocked locally.
          </p>
          <Button
            type="button"
            variant={aiEnabled ? "outline" : "default"}
            size="sm"
            onClick={() => {
              const next = !aiEnabled;
              setAiEnabled(next);
              notify({
                title: next ? "On-device AI assistant enabled" : "On-device AI assistant disabled",
                variant: "info",
              });
            }}
          >
            {aiEnabled ? "Disable Local AI" : "Enable Local AI"}
          </Button>
        </CardContent>
      </Card>

      <ConfirmDialog
        open={confirmRevokeOthers}
        onClose={() => setConfirmRevokeOthers(false)}
        onConfirm={() => revokeOthersMutation.mutate()}
        title="Sign out all other devices?"
        description="Every other active session will immediately require re-authentication and TOTP verification if MFA is enabled."
        confirmLabel="Revoke Other Sessions"
        destructive
        isPending={revokeOthersMutation.isPending}
      />
    </div>
  );
}
