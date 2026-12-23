import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Lock, Share2, ShieldAlert, Trash2, Users } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { EmptyState, LoadingState, PageHeader } from "@/components/ui/page-header";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";
import {
  ApiError,
  type SharePermission,
  fetchDocumentDetail,
  fetchDocumentShares,
  fetchFamilyPublicKeys,
  makeDocumentPrivate,
  revokeDocumentShare,
  shareDocumentWithRecipients,
  updateDocumentShare,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { wrapDocumentKeyForRecipients } from "@/lib/crypto/documents";

export function DocumentSharePage() {
  const { familyId = "", documentId = "" } = useParams();
  const { profile, unlockedKey } = useAuth();
  const { notify } = useToast();
  const queryClient = useQueryClient();

  const [selectedUserId, setSelectedUserId] = useState("");
  const [selectedPermission, setSelectedPermission] = useState<SharePermission>("view");
  const [expiresAtInput, setExpiresAtInput] = useState("");
  const [familyPermission, setFamilyPermission] = useState<SharePermission>("view");
  const [familyExpiresInput, setFamilyExpiresInput] = useState("");
  const [confirmMakePrivateOpen, setConfirmMakePrivateOpen] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const detailQuery = useQuery({
    queryKey: ["documents", familyId, documentId, "detail"],
    queryFn: () => fetchDocumentDetail(familyId, documentId),
    enabled: Boolean(familyId && documentId),
  });

  const publicKeysQuery = useQuery({
    queryKey: ["families", familyId, "public-keys"],
    queryFn: () => fetchFamilyPublicKeys(familyId),
    enabled: Boolean(familyId),
  });

  const sharesQuery = useQuery({
    queryKey: ["documents", familyId, documentId, "shares"],
    queryFn: () => fetchDocumentShares(familyId, documentId),
    enabled: Boolean(familyId && documentId),
  });

  const availableMembers = (publicKeysQuery.data ?? []).filter(
    (m) => m.user_id !== profile?.user.id,
  );
  const initializedMembers = availableMembers.filter(
    (m) => m.public_key_spki_b64 !== null && m.key_version !== null,
  );

  const shareMutation = useMutation({
    mutationFn: async (params: {
      scope: "member" | "family";
      targets: typeof initializedMembers;
      permission: SharePermission;
      expiresAt: string;
    }) => {
      if (!unlockedKey) {
        throw new Error("Unlock your Vault Keys first so the DEK can be wrapped for recipients.");
      }
      if (!detailQuery.data) {
        throw new Error("Document metadata not loaded.");
      }
      if (params.targets.length === 0) {
        throw new Error("No family members with initialized E2EE keys selected.");
      }

      const wrappedList = await wrapDocumentKeyForRecipients({
        documentId,
        ownerWrappedDek: detailQuery.data.wrapped_dek,
        unlockedKey,
        recipients: params.targets.map((t) => ({
          userId: t.user_id,
          publicKeySpkiB64: t.public_key_spki_b64!,
          keyVersion: t.key_version!,
        })),
      });

      const isoExpiry = params.expiresAt ? new Date(params.expiresAt).toISOString() : null;
      return shareDocumentWithRecipients(familyId, documentId, {
        share_scope: params.scope,
        recipients: wrappedList.map((w) => ({
          recipient_user_id: w.recipientUserId,
          permission: params.permission,
          expires_at: isoExpiry,
          wrapped_dek: w.wrappedDek,
        })),
      });
    },
    onSuccess: async () => {
      setErrorMsg(null);
      await queryClient.invalidateQueries({
        queryKey: ["documents", familyId, documentId, "shares"],
      });
      notify({
        title: "Sharing permissions updated",
        description: "Recipient DEKs wrapped locally with ECDH P-256.",
        variant: "success",
      });
    },
    onError: (err) => {
      const msg = err instanceof ApiError || err instanceof Error ? err.message : "Share failed.";
      setErrorMsg(msg);
      notify({ title: "Sharing failed", description: msg, variant: "error" });
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ shareId, permission }: { shareId: string; permission: SharePermission }) =>
      updateDocumentShare(familyId, documentId, shareId, { permission }),
    onSuccess: async () => {
      setErrorMsg(null);
      await queryClient.invalidateQueries({
        queryKey: ["documents", familyId, documentId, "shares"],
      });
      notify({ title: "Permission updated", variant: "success" });
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : "Could not update share permission.";
      setErrorMsg(msg);
      notify({ title: "Update failed", description: msg, variant: "error" });
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (shareId: string) => revokeDocumentShare(familyId, documentId, shareId),
    onSuccess: async () => {
      setErrorMsg(null);
      await queryClient.invalidateQueries({
        queryKey: ["documents", familyId, documentId, "shares"],
      });
      notify({
        title: "Share revoked",
        description: "Recipient wrapped DEK deleted from server.",
        variant: "info",
      });
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : "Could not revoke share.";
      setErrorMsg(msg);
      notify({ title: "Revocation failed", description: msg, variant: "error" });
    },
  });

  const makePrivateMutation = useMutation({
    mutationFn: () => makeDocumentPrivate(familyId, documentId),
    onSuccess: async () => {
      setConfirmMakePrivateOpen(false);
      setErrorMsg(null);
      await queryClient.invalidateQueries({
        queryKey: ["documents", familyId, documentId, "shares"],
      });
      notify({
        title: "Document made private",
        description: "All recipient shares and wrapped DEKs were removed.",
        variant: "success",
      });
    },
    onError: (err) => {
      setConfirmMakePrivateOpen(false);
      const msg = err instanceof ApiError ? err.message : "Could not make document private.";
      setErrorMsg(msg);
      notify({ title: "Operation failed", description: msg, variant: "error" });
    },
  });

  if (detailQuery.isLoading) {
    return <LoadingState message="Loading sharing configuration..." />;
  }

  const targetUser =
    initializedMembers.find((m) => m.user_id === selectedUserId) ?? initializedMembers[0];

  return (
    <div className="space-y-6">
      <PageHeader
        title={`Sharing Management${detailQuery.data ? `: ${detailQuery.data.title}` : ""}`}
        description="Wrap this document's encryption key directly for selected family members or your entire family."
        breadcrumbs={[
          { label: "My Documents", to: "/documents" },
          ...(detailQuery.data
            ? [{ label: detailQuery.data.title, to: `/families/${familyId}/documents/${documentId}` }]
            : []),
          { label: "Share" },
        ]}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Link
              to={`/families/${familyId}/documents/${documentId}`}
              className={buttonVariants({ variant: "outline", size: "sm" })}
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              Back to Details
            </Link>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => setConfirmMakePrivateOpen(true)}
              disabled={makePrivateMutation.isPending}
            >
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              Make Private (Revoke All)
            </Button>
          </div>
        }
      />

      {!unlockedKey && (
        <Alert variant="warning" title="Vault Locked">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Unlock your Vault Keys to wrap this document&apos;s DEK for family members.</span>
            <Link to="/keys" className={buttonVariants({ variant: "outline", size: "sm" })}>
              Open Vault Keys
            </Link>
          </div>
        </Alert>
      )}

      {errorMsg && <Alert variant="error">{errorMsg}</Alert>}

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Share2 className="h-5 w-5 text-primary" aria-hidden="true" />
              <CardTitle>Share with Selected Member</CardTitle>
            </div>
            <CardDescription>
              Only family members who have initialized their E2EE keys can receive wrapped keys.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {initializedMembers.length > 0 ? (
              <>
                <div className="space-y-1">
                  <label htmlFor="share-member-select" className="text-xs font-medium">
                    Recipient Member
                  </label>
                  <Select
                    id="share-member-select"
                    value={targetUser?.user_id ?? ""}
                    onChange={(e) => setSelectedUserId(e.target.value)}
                  >
                    {initializedMembers.map((m) => (
                      <option key={m.user_id} value={m.user_id}>
                        {m.full_name} ({m.email})
                      </option>
                    ))}
                  </Select>
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  <Select
                    aria-label="Selected member permission"
                    value={selectedPermission}
                    onChange={(e) => setSelectedPermission(e.target.value as SharePermission)}
                  >
                    <option value="view">View Only</option>
                    <option value="download">View & Download</option>
                  </Select>
                  <Input
                    aria-label="Share expiration"
                    type="datetime-local"
                    value={expiresAtInput}
                    onChange={(e) => setExpiresAtInput(e.target.value)}
                  />
                </div>
                <Button
                  type="button"
                  className="w-full"
                  disabled={!unlockedKey || shareMutation.isPending || !targetUser}
                  onClick={() =>
                    targetUser &&
                    shareMutation.mutate({
                      scope: "member",
                      targets: [targetUser],
                      permission: selectedPermission,
                      expiresAt: expiresAtInput,
                    })
                  }
                >
                  {shareMutation.isPending ? "Wrapping Key..." : "Wrap Key & Share"}
                </Button>
              </>
            ) : (
              <p className="text-sm text-muted-foreground">
                No other family members have initialized E2EE keys yet.
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Users className="h-5 w-5 text-primary" aria-hidden="true" />
              <CardTitle>Share with Entire Family</CardTitle>
            </div>
            <CardDescription>
              Wraps the document DEK separately for all {initializedMembers.length} initialized
              family members.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-2 sm:grid-cols-2">
              <Select
                aria-label="Family share permission"
                value={familyPermission}
                onChange={(e) => setFamilyPermission(e.target.value as SharePermission)}
              >
                <option value="view">View Only</option>
                <option value="download">View & Download</option>
              </Select>
              <Input
                aria-label="Family share expiration"
                type="datetime-local"
                value={familyExpiresInput}
                onChange={(e) => setFamilyExpiresInput(e.target.value)}
              />
            </div>
            <Button
              type="button"
              variant="outline"
              className="w-full"
              disabled={!unlockedKey || shareMutation.isPending || initializedMembers.length === 0}
              onClick={() =>
                shareMutation.mutate({
                  scope: "family",
                  targets: initializedMembers,
                  permission: familyPermission,
                  expiresAt: familyExpiresInput,
                })
              }
            >
              {shareMutation.isPending ? "Wrapping Keys..." : "Share with All Initialized Members"}
            </Button>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Share Access Grants</CardTitle>
          <CardDescription className="flex items-start gap-1.5">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
            <span>
              Revoking deletes the recipient&apos;s wrapped DEK and blocks future downloads, though
              E2EE cannot erase copies an authorized recipient previously saved locally.
            </span>
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {sharesQuery.data && sharesQuery.data.length > 0 ? (
            sharesQuery.data.map((share) => (
              <div
                key={share.id}
                className="flex flex-col justify-between gap-2 rounded-lg border border-border p-3 text-sm sm:flex-row sm:items-center"
              >
                <div>
                  <p className="font-medium">
                    {share.recipient_full_name}{" "}
                    <span className="text-xs text-muted-foreground">({share.recipient_email})</span>
                  </p>
                  <p className="text-xs text-muted-foreground">
                    Scope: {share.share_scope} • Status: {share.status}
                    {share.expires_at
                      ? ` • Expires: ${new Date(share.expires_at).toLocaleString()}`
                      : ""}
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  {share.status === "active" ? (
                    <>
                      <Select
                        aria-label={`Permission for ${share.recipient_email}`}
                        value={share.permission}
                        disabled={updateMutation.isPending}
                        onChange={(e) =>
                          updateMutation.mutate({
                            shareId: share.id,
                            permission: e.target.value as SharePermission,
                          })
                        }
                        className="h-8 w-28 text-xs"
                      >
                        <option value="view">view</option>
                        <option value="download">download</option>
                      </Select>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        aria-label={`Revoke share for ${share.recipient_email}`}
                        disabled={revokeMutation.isPending}
                        onClick={() => revokeMutation.mutate(share.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        Revoke
                      </Button>
                    </>
                  ) : (
                    <Badge variant="secondary">{share.status}</Badge>
                  )}
                </div>
              </div>
            ))
          ) : (
            <EmptyState
              icon={Lock}
              title="Document is Private"
              description="This document is not shared with any other family members yet."
            />
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={confirmMakePrivateOpen}
        onClose={() => setConfirmMakePrivateOpen(false)}
        onConfirm={() => makePrivateMutation.mutate()}
        title="Make document private?"
        description="This immediately revokes all active shares and removes every recipient's wrapped DEK from the server."
        confirmLabel="Revoke All Shares"
        destructive
        isPending={makePrivateMutation.isPending}
      />
    </div>
  );
}
