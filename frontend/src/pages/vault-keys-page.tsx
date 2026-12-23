import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, KeyRound, Laptop, Lock, RotateCw, ShieldAlert, Unlock } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";

import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { LoadingState, PageHeader } from "@/components/ui/page-header";
import { useToast } from "@/components/ui/toast";
import {
  ApiError,
  fetchDevices,
  fetchMyIdentityKey,
  fetchMyIdentityKeyHistory,
  registerDevice,
  revokeDevice,
  revokeIdentityKey,
  updatePassphraseBackup,
  uploadIdentityKey,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { generateDeviceSigningKeyPair } from "@/lib/crypto/asymmetric";
import { CryptoIntegrityError, CryptoValidationError } from "@/lib/crypto/kdf";
import {
  initializeVaultKeyBundle,
  recoverVaultWithCode,
  unlockVaultWithPassphrase,
} from "@/lib/crypto/vault";

const passphraseFormSchema = z.object({
  passphrase: z.string().min(8, "Vault passphrase must be at least 8 characters."),
});

const recoveryFormSchema = z.object({
  recoveryCode: z.string().trim().min(10, "Enter your FV1-... recovery code."),
  newPassphrase: z.string().min(8, "New passphrase must be at least 8 characters."),
});

const deviceFormSchema = z.object({
  deviceName: z.string().trim().min(2, "Device name must be at least 2 characters.").max(120),
});

export function VaultKeysPage() {
  const { profile, unlockedKey, setUnlockedVaultKey, lockVault } = useAuth();
  const { notify } = useToast();
  const queryClient = useQueryClient();

  const [oneTimeRecoveryCode, setOneTimeRecoveryCode] = useState<string | null>(null);
  const [copiedRecovery, setCopiedRecovery] = useState(false);
  const [cryptoError, setCryptoError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [revokeKeyId, setRevokeKeyId] = useState<string | null>(null);
  const [revokeDeviceId, setRevokeDeviceId] = useState<string | null>(null);

  const userId = profile?.user.id ?? "";

  const activeKeyQuery = useQuery({
    queryKey: ["keys", "me"],
    queryFn: fetchMyIdentityKey,
    retry: false,
  });

  const historyQuery = useQuery({
    queryKey: ["keys", "history"],
    queryFn: fetchMyIdentityKeyHistory,
  });

  const devicesQuery = useQuery({
    queryKey: ["devices"],
    queryFn: fetchDevices,
  });

  const initForm = useForm<z.infer<typeof passphraseFormSchema>>({
    resolver: zodResolver(passphraseFormSchema),
    defaultValues: { passphrase: "" },
  });

  const unlockForm = useForm<z.infer<typeof passphraseFormSchema>>({
    resolver: zodResolver(passphraseFormSchema),
    defaultValues: { passphrase: "" },
  });

  const recoveryForm = useForm<z.infer<typeof recoveryFormSchema>>({
    resolver: zodResolver(recoveryFormSchema),
    defaultValues: { recoveryCode: "", newPassphrase: "" },
  });

  const deviceForm = useForm<z.infer<typeof deviceFormSchema>>({
    resolver: zodResolver(deviceFormSchema),
    defaultValues: { deviceName: "" },
  });

  const initOrRotateMutation = useMutation({
    mutationFn: async ({ passphrase, nextVersion }: { passphrase: string; nextVersion: number }) => {
      const { bundle, recoveryCode, unlocked } = await initializeVaultKeyBundle({
        userId,
        passphrase,
        keyVersion: nextVersion,
      });

      const uploaded = await uploadIdentityKey({
        key_version: bundle.keyVersion,
        algorithm: bundle.algorithm,
        public_key_spki_b64: bundle.publicKeySpkiB64,
        encrypted_private_key_passphrase: bundle.encryptedPrivateKeyPassphrase,
        encrypted_private_key_recovery: bundle.encryptedPrivateKeyRecovery,
      });

      return { uploaded, recoveryCode, unlocked };
    },
    onSuccess: async ({ recoveryCode, unlocked }) => {
      setCryptoError(null);
      setOneTimeRecoveryCode(recoveryCode);
      setCopiedRecovery(false);
      setUnlockedVaultKey(unlocked);
      setStatusMessage("Identity key generated client-side and encrypted backups saved.");
      initForm.reset();
      await queryClient.invalidateQueries({ queryKey: ["keys"] });
      notify({
        title: "Vault identity key generated",
        description: "Save your one-time recovery code safely offline.",
        variant: "success",
      });
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : "Failed to initialize vault keys.";
      setCryptoError(msg);
      notify({ title: "Key initialization failed", description: msg, variant: "error" });
    },
  });

  const unlockMutation = useMutation({
    mutationFn: async ({ passphrase }: { passphrase: string }) => {
      const bundle = activeKeyQuery.data;
      if (!bundle) {
        throw new Error("No active identity key found.");
      }
      return unlockVaultWithPassphrase({
        userId,
        keyVersion: bundle.key_version,
        publicKeySpkiB64: bundle.public_key_spki_b64,
        passphraseBackup: bundle.encrypted_private_key_passphrase,
        passphrase,
      });
    },
    onSuccess: (unlocked) => {
      setCryptoError(null);
      setUnlockedVaultKey(unlocked);
      setStatusMessage("Vault unlocked in volatile browser memory only.");
      unlockForm.reset();
      notify({ title: "Vault unlocked", variant: "success" });
    },
    onError: (err) => {
      const msg =
        err instanceof CryptoIntegrityError || err instanceof CryptoValidationError
          ? "Incorrect vault passphrase."
          : "Unable to unlock vault.";
      setCryptoError(msg);
      notify({ title: "Unlock failed", description: msg, variant: "error" });
    },
  });

  const recoverMutation = useMutation({
    mutationFn: async (values: z.infer<typeof recoveryFormSchema>) => {
      const bundle = activeKeyQuery.data;
      if (!bundle) {
        throw new Error("No active identity key found.");
      }
      const recovered = await recoverVaultWithCode({
        userId,
        keyVersion: bundle.key_version,
        publicKeySpkiB64: bundle.public_key_spki_b64,
        recoveryBackup: bundle.encrypted_private_key_recovery,
        recoveryCode: values.recoveryCode,
        newPassphrase: values.newPassphrase,
      });
      await updatePassphraseBackup(bundle.id, recovered.newPassphraseBackup);
      return recovered.unlocked;
    },
    onSuccess: async (unlocked) => {
      setCryptoError(null);
      setUnlockedVaultKey(unlocked);
      setStatusMessage("Recovery succeeded! Your passphrase backup has been re-wrapped.");
      recoveryForm.reset();
      await queryClient.invalidateQueries({ queryKey: ["keys"] });
      notify({ title: "Vault key recovered", variant: "success" });
    },
    onError: (err) => {
      const msg =
        err instanceof CryptoValidationError ||
        err instanceof CryptoIntegrityError ||
        err instanceof ApiError
          ? err.message
          : "Recovery failed.";
      setCryptoError(msg);
      notify({ title: "Recovery failed", description: msg, variant: "error" });
    },
  });

  const revokeKeyMutation = useMutation({
    mutationFn: revokeIdentityKey,
    onSuccess: async () => {
      setRevokeKeyId(null);
      setCryptoError(null);
      lockVault();
      await queryClient.invalidateQueries({ queryKey: ["keys"] });
      notify({ title: "Identity key revoked", variant: "info" });
    },
    onError: (err) => {
      setRevokeKeyId(null);
      const msg = err instanceof ApiError ? err.message : "Failed to revoke identity key.";
      setCryptoError(msg);
      notify({ title: "Revocation failed", description: msg, variant: "error" });
    },
  });

  const registerDeviceMutation = useMutation({
    mutationFn: async ({ deviceName }: { deviceName: string }) => {
      const { publicKeySpkiB64 } = await generateDeviceSigningKeyPair();
      return registerDevice({
        device_name: deviceName,
        algorithm: "ECDSA-P256",
        device_public_key_spki_b64: publicKeySpkiB64,
      });
    },
    onSuccess: async () => {
      setCryptoError(null);
      setStatusMessage("Trusted device registered successfully.");
      deviceForm.reset();
      await queryClient.invalidateQueries({ queryKey: ["devices"] });
      notify({ title: "Device registered", variant: "success" });
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : "Failed to register device.";
      setCryptoError(msg);
      notify({ title: "Device error", description: msg, variant: "error" });
    },
  });

  const revokeDeviceMutation = useMutation({
    mutationFn: revokeDevice,
    onSuccess: async () => {
      setRevokeDeviceId(null);
      setCryptoError(null);
      await queryClient.invalidateQueries({ queryKey: ["devices"] });
      notify({ title: "Trusted device revoked", variant: "info" });
    },
    onError: (err) => {
      setRevokeDeviceId(null);
      const msg = err instanceof ApiError ? err.message : "Failed to revoke device.";
      setCryptoError(msg);
      notify({ title: "Device revocation failed", description: msg, variant: "error" });
    },
  });

  const handleCopyRecovery = async () => {
    if (!oneTimeRecoveryCode) return;
    try {
      await navigator.clipboard.writeText(oneTimeRecoveryCode);
      setCopiedRecovery(true);
      notify({ title: "Recovery code copied", variant: "success" });
    } catch {
      notify({ title: "Copy failed", description: "Write down the recovery code manually.", variant: "error" });
    }
  };

  const activeBundle = activeKeyQuery.data;
  const maxVersion = historyQuery.data?.[0]?.key_version ?? 0;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Vault Encryption Keys & Devices"
        description="Private keys are derived with Argon2id and held strictly in volatile memory—never in localStorage or plaintext on the server."
        breadcrumbs={[{ label: "Dashboard", to: "/dashboard" }, { label: "Vault Keys & Recovery" }]}
        actions={
          <Badge variant={unlockedKey ? "success" : "warning"}>
            {unlockedKey ? `Unlocked (v${unlockedKey.keyVersion})` : "Vault Locked"}
          </Badge>
        }
      />

      {cryptoError && <Alert variant="error">{cryptoError}</Alert>}
      {statusMessage && <Alert variant="success">{statusMessage}</Alert>}

      {oneTimeRecoveryCode && (
        <Alert variant="warning" title="Save Your Recovery Code Offline (Shown Once)">
          <div className="space-y-3 pt-1">
            <p className="text-xs">
              If you forget your Vault Passphrase and lose this code, neither FamilyVault nor your
              family administrator can decrypt your private documents.
            </p>
            <div className="flex flex-wrap items-center gap-2 rounded-md border border-border bg-card p-3">
              <code className="flex-1 break-all font-mono text-sm font-semibold tracking-wider text-foreground">
                {oneTimeRecoveryCode}
              </code>
              <Button type="button" size="sm" variant="outline" onClick={handleCopyRecovery}>
                {copiedRecovery ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedRecovery ? "Copied" : "Copy"}
              </Button>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setOneTimeRecoveryCode(null)}
            >
              I have saved this recovery code safely
            </Button>
          </div>
        </Alert>
      )}

      {activeKeyQuery.isLoading ? (
        <LoadingState message="Checking vault key state..." />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <KeyRound className="h-5 w-5 text-primary" aria-hidden="true" />
                <CardTitle>Identity Key Lifecycle</CardTitle>
              </div>
              <CardDescription>
                {activeBundle
                  ? `Active Key v${activeBundle.key_version} (${activeBundle.algorithm})`
                  : "No active E2EE identity key initialized yet."}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {!activeBundle ? (
                <form
                  className="space-y-3"
                  onSubmit={initForm.handleSubmit((v) =>
                    initOrRotateMutation.mutate({
                      passphrase: v.passphrase,
                      nextVersion: maxVersion + 1,
                    }),
                  )}
                  noValidate
                >
                  <div className="space-y-1">
                    <label htmlFor="init-passphrase" className="text-sm font-medium">
                      Choose Vault Passphrase
                    </label>
                    <Input
                      id="init-passphrase"
                      type="password"
                      placeholder="At least 8 characters"
                      {...initForm.register("passphrase")}
                    />
                    {initForm.formState.errors.passphrase && (
                      <p className="text-xs text-rose-600 dark:text-rose-400">
                        {initForm.formState.errors.passphrase.message}
                      </p>
                    )}
                  </div>
                  <Button type="submit" disabled={initOrRotateMutation.isPending}>
                    {initOrRotateMutation.isPending
                      ? "Generating Keys..."
                      : "Generate Identity Key & Recovery Code"}
                  </Button>
                </form>
              ) : unlockedKey ? (
                <div className="space-y-4">
                  <div className="flex flex-wrap gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => {
                        lockVault();
                        notify({ title: "Vault keys wiped from browser memory", variant: "info" });
                      }}
                    >
                      <Lock className="h-4 w-4" aria-hidden="true" />
                      Lock Vault Memory
                    </Button>
                  </div>

                  <form
                    className="space-y-2 border-t border-border pt-4"
                    onSubmit={initForm.handleSubmit((v) =>
                      initOrRotateMutation.mutate({
                        passphrase: v.passphrase,
                        nextVersion: maxVersion + 1,
                      }),
                    )}
                    noValidate
                  >
                    <label htmlFor="rotate-passphrase" className="text-xs font-medium text-muted-foreground">
                      Rotate Identity Key (creates v{maxVersion + 1} + new recovery code)
                    </label>
                    <div className="flex gap-2">
                      <Input
                        id="rotate-passphrase"
                        type="password"
                        placeholder="Passphrase for new key (8+ chars)"
                        {...initForm.register("passphrase")}
                      />
                      <Button type="submit" variant="outline" disabled={initOrRotateMutation.isPending}>
                        <RotateCw className="h-4 w-4" aria-hidden="true" />
                        {initOrRotateMutation.isPending ? "Rotating..." : "Rotate"}
                      </Button>
                    </div>
                    {initForm.formState.errors.passphrase && (
                      <p className="text-xs text-rose-600 dark:text-rose-400">
                        {initForm.formState.errors.passphrase.message}
                      </p>
                    )}
                  </form>
                </div>
              ) : (
                <div className="space-y-4">
                  <form
                    className="space-y-2"
                    onSubmit={unlockForm.handleSubmit((v) => unlockMutation.mutate(v))}
                    noValidate
                  >
                    <label htmlFor="unlock-passphrase" className="text-sm font-medium">
                      Unlock with Vault Passphrase
                    </label>
                    <div className="flex gap-2">
                      <Input
                        id="unlock-passphrase"
                        type="password"
                        placeholder="Enter vault passphrase"
                        {...unlockForm.register("passphrase")}
                      />
                      <Button type="submit" disabled={unlockMutation.isPending}>
                        <Unlock className="h-4 w-4" aria-hidden="true" />
                        {unlockMutation.isPending ? "Unlocking..." : "Unlock"}
                      </Button>
                    </div>
                    {unlockForm.formState.errors.passphrase && (
                      <p className="text-xs text-rose-600 dark:text-rose-400">
                        {unlockForm.formState.errors.passphrase.message}
                      </p>
                    )}
                  </form>

                  <form
                    className="space-y-2 border-t border-border pt-4"
                    onSubmit={recoveryForm.handleSubmit((v) => recoverMutation.mutate(v))}
                    noValidate
                  >
                    <p className="text-xs font-medium text-muted-foreground">
                      Forgot passphrase? Recover using your FV1-... Recovery Code
                    </p>
                    <Input
                      aria-label="Recovery Code"
                      placeholder="FV1-XXXX-XXXX-..."
                      {...recoveryForm.register("recoveryCode")}
                    />
                    {recoveryForm.formState.errors.recoveryCode && (
                      <p className="text-xs text-rose-600 dark:text-rose-400">
                        {recoveryForm.formState.errors.recoveryCode.message}
                      </p>
                    )}
                    <Input
                      aria-label="New Vault Passphrase"
                      type="password"
                      placeholder="Set new vault passphrase (8+ chars)"
                      {...recoveryForm.register("newPassphrase")}
                    />
                    {recoveryForm.formState.errors.newPassphrase && (
                      <p className="text-xs text-rose-600 dark:text-rose-400">
                        {recoveryForm.formState.errors.newPassphrase.message}
                      </p>
                    )}
                    <Button type="submit" variant="outline" disabled={recoverMutation.isPending}>
                      {recoverMutation.isPending ? "Recovering..." : "Recover & Re-wrap Key"}
                    </Button>
                  </form>
                </div>
              )}

              {historyQuery.data && historyQuery.data.length > 0 && (
                <div className="space-y-2 border-t border-border pt-4">
                  <p className="text-xs font-medium text-muted-foreground">Key Version History</p>
                  {historyQuery.data.map((item) => (
                    <div
                      key={item.id}
                      className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-xs"
                    >
                      <span>
                        v{item.key_version} • {item.status}
                      </span>
                      {item.status === "active" && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={revokeKeyMutation.isPending}
                          onClick={() => setRevokeKeyId(item.id)}
                        >
                          Revoke
                        </Button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <Laptop className="h-5 w-5 text-primary" aria-hidden="true" />
                <CardTitle>Trusted Devices</CardTitle>
              </div>
              <CardDescription>
                Register device public keys and revoke lost or untrusted browsers.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <form
                className="space-y-2"
                onSubmit={deviceForm.handleSubmit((v) => registerDeviceMutation.mutate(v))}
                noValidate
              >
                <div className="flex gap-2">
                  <Input
                    aria-label="Trusted device name"
                    placeholder="e.g., Home Linux Laptop"
                    {...deviceForm.register("deviceName")}
                  />
                  <Button type="submit" disabled={registerDeviceMutation.isPending}>
                    {registerDeviceMutation.isPending ? "Registering..." : "Register Device"}
                  </Button>
                </div>
                {deviceForm.formState.errors.deviceName && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {deviceForm.formState.errors.deviceName.message}
                  </p>
                )}
              </form>

              <div className="space-y-2">
                {devicesQuery.data && devicesQuery.data.length > 0 ? (
                  devicesQuery.data.map((device) => (
                    <div
                      key={device.id}
                      className="flex items-center justify-between gap-2 rounded-md border border-border px-3 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <p className="font-medium text-foreground">{device.device_name}</p>
                        <p className="truncate text-muted-foreground">
                          {device.status} • SHA-256: {device.fingerprint_sha256.slice(0, 16)}...
                        </p>
                      </div>
                      {device.status === "active" && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={revokeDeviceMutation.isPending}
                          onClick={() => setRevokeDeviceId(device.id)}
                        >
                          Revoke
                        </Button>
                      )}
                    </div>
                  ))
                ) : (
                  <p className="text-sm text-muted-foreground">No registered devices yet.</p>
                )}
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      <Alert variant="info" title="Security Reminder">
        <div className="flex items-center gap-2 text-xs">
          <ShieldAlert className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
          <span>
            Vault passphrases are never transmitted to the server. Always keep a printed copy of your
            24-character recovery code stored safely offline.
          </span>
        </div>
      </Alert>

      <ConfirmDialog
        open={Boolean(revokeKeyId)}
        onClose={() => setRevokeKeyId(null)}
        onConfirm={() => revokeKeyId && revokeKeyMutation.mutate(revokeKeyId)}
        title="Revoke active identity key?"
        description="Revoking your active identity key clears your unlocked vault memory and marks this key version revoked."
        confirmLabel="Revoke Key"
        destructive
        isPending={revokeKeyMutation.isPending}
      />

      <ConfirmDialog
        open={Boolean(revokeDeviceId)}
        onClose={() => setRevokeDeviceId(null)}
        onConfirm={() => revokeDeviceId && revokeDeviceMutation.mutate(revokeDeviceId)}
        title="Revoke trusted device?"
        description="This device public key will be marked revoked in your audit trail."
        confirmLabel="Revoke Device"
        destructive
        isPending={revokeDeviceMutation.isPending}
      />
    </div>
  );
}
