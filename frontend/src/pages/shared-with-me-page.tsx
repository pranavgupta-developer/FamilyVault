import { useMutation, useQuery } from "@tanstack/react-query";
import { Download, Eye, Lock, Share2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";

import {
  DocumentPreviewPanel,
  type DocumentPreviewState,
} from "@/components/documents/document-preview-panel";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState, LoadingState, PageHeader } from "@/components/ui/page-header";
import { useToast } from "@/components/ui/toast";
import { summarizeDocumentText } from "@/lib/ai/intelligence";
import { extractLocalDocumentText } from "@/lib/ai/ocr";
import { useLocalAiPreference } from "@/lib/ai/preferences";
import {
  ApiError,
  type SharedWithMeItem,
  downloadEncryptedDocumentBytes,
  fetchDocumentDetail,
  fetchSharedWithMe,
  viewEncryptedDocumentBytes,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { decryptDownloadedDocument } from "@/lib/crypto/documents";
import { toArrayBuffer, wipeBytes } from "@/lib/crypto/encoding";
import { CryptoIntegrityError, CryptoValidationError } from "@/lib/crypto/kdf";

function extensionForMime(mimeType: string): string {
  if (mimeType === "application/pdf") return "pdf";
  if (mimeType === "image/jpeg") return "jpg";
  if (mimeType === "image/png") return "png";
  return "bin";
}

export function SharedWithMePage() {
  const { unlockedKey } = useAuth();
  const { aiEnabled } = useLocalAiPreference();
  const { notify } = useToast();
  const [preview, setPreview] = useState<DocumentPreviewState | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const sharedQuery = useQuery({
    queryKey: ["shared-with-me"],
    queryFn: fetchSharedWithMe,
  });

  const closePreview = useCallback(() => {
    setPreview((current) => {
      if (current) URL.revokeObjectURL(current.objectUrl);
      return null;
    });
  }, []);

  useEffect(() => {
    return () => {
      if (preview) URL.revokeObjectURL(preview.objectUrl);
    };
  }, [preview]);

  const viewMutation = useMutation({
    mutationFn: async (item: SharedWithMeItem) => {
      if (!unlockedKey) {
        throw new CryptoValidationError("Unlock your Vault Keys first to decrypt shared files.");
      }
      const [detail, encryptedBytes] = await Promise.all([
        fetchDocumentDetail(item.family_id, item.document_id),
        viewEncryptedDocumentBytes(item.family_id, item.document_id),
      ]);
      const plaintext = await decryptDownloadedDocument({
        documentId: detail.id,
        expectedCiphertextSha256: detail.ciphertext_sha256,
        encryptionVersion: detail.encryption_version,
        wrappedDek: detail.wrapped_dek,
        encryptedBytes,
        unlockedKey,
      });
      try {
        let localSummary = null;
        if (aiEnabled) {
          const ocr = await extractLocalDocumentText({
            fileName: detail.title,
            mimeType: detail.mime_type,
            bytes: plaintext,
          });
          localSummary = summarizeDocumentText(detail.title, ocr.text);
        }
        const blob = new Blob([toArrayBuffer(plaintext)], { type: detail.mime_type });
        return {
          title: detail.title,
          mimeType: detail.mime_type,
          objectUrl: URL.createObjectURL(blob),
          sourceLabel: `Shared by ${item.owner_name} (${item.permission})`,
          summary: localSummary,
        };
      } finally {
        wipeBytes(plaintext);
      }
    },
    onSuccess: (nextPreview) => {
      setErrorMsg(null);
      setPreview((current) => {
        if (current) URL.revokeObjectURL(current.objectUrl);
        return nextPreview;
      });
    },
    onError: (err) => {
      const msg =
        err instanceof CryptoValidationError ||
        err instanceof CryptoIntegrityError ||
        err instanceof ApiError
          ? err.message
          : "Unable to decrypt shared document.";
      setErrorMsg(msg);
      notify({ title: "Decryption failed", description: msg, variant: "error" });
    },
  });

  const downloadMutation = useMutation({
    mutationFn: async (item: SharedWithMeItem) => {
      if (!unlockedKey) {
        throw new CryptoValidationError("Unlock your Vault Keys first to decrypt shared files.");
      }
      const [detail, encryptedBytes] = await Promise.all([
        fetchDocumentDetail(item.family_id, item.document_id),
        downloadEncryptedDocumentBytes(item.family_id, item.document_id),
      ]);
      const plaintext = await decryptDownloadedDocument({
        documentId: detail.id,
        expectedCiphertextSha256: detail.ciphertext_sha256,
        encryptionVersion: detail.encryption_version,
        wrappedDek: detail.wrapped_dek,
        encryptedBytes,
        unlockedKey,
      });
      try {
        const blob = new Blob([toArrayBuffer(plaintext)], { type: detail.mime_type });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = `${detail.title.replace(/[^a-zA-Z0-9._-]+/g, "_")}.${extensionForMime(detail.mime_type)}`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
        return detail.title;
      } finally {
        wipeBytes(plaintext);
      }
    },
    onSuccess: (title) => {
      setErrorMsg(null);
      notify({ title: `Downloaded "${title}"`, variant: "success" });
    },
    onError: (err) => {
      const msg =
        err instanceof CryptoValidationError ||
        err instanceof CryptoIntegrityError ||
        err instanceof ApiError
          ? err.message
          : "Unable to download shared document.";
      setErrorMsg(msg);
      notify({ title: "Download failed", description: msg, variant: "error" });
    },
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Shared With Me"
        description="Documents explicitly shared with you via client-side DEK wrapping. Decrypted locally in your browser."
        breadcrumbs={[{ label: "Dashboard", to: "/dashboard" }, { label: "Shared With Me" }]}
        actions={
          <Badge variant={unlockedKey ? "success" : "warning"}>
            {unlockedKey ? `Vault Unlocked (v${unlockedKey.keyVersion})` : "Vault Locked"}
          </Badge>
        }
      />

      {!unlockedKey && (
        <Alert variant="warning" title="Vault Locked">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Unlock your Vault Keys to unwrap shared decryption keys.</span>
            <Link to="/keys" className={buttonVariants({ variant: "outline", size: "sm" })}>
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              Open Vault Keys
            </Link>
          </div>
        </Alert>
      )}

      {errorMsg && <Alert variant="error">{errorMsg}</Alert>}

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Share2 className="h-5 w-5 text-primary" aria-hidden="true" />
            <CardTitle>Authorized Shared Documents</CardTitle>
          </div>
          <CardDescription>
            View-only shares allow in-app decryption preview while blocking attachment downloads.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {sharedQuery.isLoading ? (
            <LoadingState message="Loading shared documents..." />
          ) : sharedQuery.data && sharedQuery.data.length > 0 ? (
            sharedQuery.data.map((item) => (
              <div
                key={item.share_id}
                className="flex flex-col justify-between gap-3 rounded-lg border border-border p-3.5 sm:flex-row sm:items-center"
              >
                <div className="min-w-0 space-y-1">
                  <Link
                    to={`/families/${item.family_id}/documents/${item.document_id}`}
                    className="truncate text-sm font-semibold hover:text-primary hover:underline"
                  >
                    {item.title}
                  </Link>
                  <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                    <Badge variant="secondary">{item.family_name}</Badge>
                    <Badge variant={item.permission === "download" ? "success" : "secondary"}>
                      {item.permission}
                    </Badge>
                    <span>Owner: {item.owner_name}</span>
                    {item.expires_at && (
                      <span>• Expires: {new Date(item.expires_at).toLocaleDateString()}</span>
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <Link
                    to={`/families/${item.family_id}/documents/${item.document_id}`}
                    className={buttonVariants({ variant: "outline", size: "sm" })}
                  >
                    Details
                  </Link>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={!unlockedKey || viewMutation.isPending}
                    onClick={() => viewMutation.mutate(item)}
                  >
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                    Decrypt & View
                  </Button>
                  {item.permission === "download" && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={!unlockedKey || downloadMutation.isPending}
                      onClick={() => downloadMutation.mutate(item)}
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      Download
                    </Button>
                  )}
                </div>
              </div>
            ))
          ) : (
            <EmptyState
              icon={Share2}
              title="No Shared Documents"
              description="Documents shared with you by family members will appear here."
            />
          )}
        </CardContent>
      </Card>

      <DocumentPreviewPanel preview={preview} onClose={closePreview} />
    </div>
  );
}
