import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  Calendar,
  Download,
  Edit3,
  Eye,
  FileLock2,
  Lock,
  Share2,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { Link, useNavigate, useParams } from "react-router-dom";
import { z } from "zod";

import {
  DocumentPreviewPanel,
  type DocumentPreviewState,
} from "@/components/documents/document-preview-panel";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ConfirmDialog, Dialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { LoadingState, PageHeader } from "@/components/ui/page-header";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";
import { summarizeDocumentText } from "@/lib/ai/intelligence";
import { extractLocalDocumentText } from "@/lib/ai/ocr";
import { useLocalAiPreference } from "@/lib/ai/preferences";
import {
  ApiError,
  downloadEncryptedDocumentBytes,
  fetchDocumentCategories,
  fetchDocumentDetail,
  fetchDocumentShares,
  softDeleteDocument,
  updateDocumentMetadata,
  viewEncryptedDocumentBytes,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { decryptDownloadedDocument } from "@/lib/crypto/documents";
import { toArrayBuffer, wipeBytes } from "@/lib/crypto/encoding";
import { CryptoIntegrityError, CryptoValidationError } from "@/lib/crypto/kdf";

const editMetadataSchema = z.object({
  title: z.string().trim().min(1, "Document title is required.").max(200),
  category: z.string().min(1),
  tags: z.string().optional(),
  expirationDate: z.string().optional(),
});

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function extensionForMime(mimeType: string): string {
  if (mimeType === "application/pdf") return "pdf";
  if (mimeType === "image/jpeg") return "jpg";
  if (mimeType === "image/png") return "png";
  return "bin";
}

export function DocumentDetailsPage() {
  const { familyId = "", documentId = "" } = useParams();
  const { unlockedKey } = useAuth();
  const { aiEnabled } = useLocalAiPreference();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const [preview, setPreview] = useState<DocumentPreviewState | null>(null);
  const [editOpen, setEditOpen] = useState(false);
  const [confirmTrashOpen, setConfirmTrashOpen] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const closePreview = useCallback(() => {
    setPreview((curr) => {
      if (curr) URL.revokeObjectURL(curr.objectUrl);
      return null;
    });
  }, []);

  useEffect(() => {
    return () => {
      if (preview) URL.revokeObjectURL(preview.objectUrl);
    };
  }, [preview]);

  const detailQuery = useQuery({
    queryKey: ["documents", familyId, documentId, "detail"],
    queryFn: () => fetchDocumentDetail(familyId, documentId),
    enabled: Boolean(familyId && documentId),
  });

  const categoriesQuery = useQuery({
    queryKey: ["documents", "categories"],
    queryFn: fetchDocumentCategories,
  });

  const isOwner = detailQuery.data?.my_permission === "owner";

  const sharesQuery = useQuery({
    queryKey: ["documents", familyId, documentId, "shares"],
    queryFn: () => fetchDocumentShares(familyId, documentId),
    enabled: Boolean(familyId && documentId && isOwner),
  });

  const editForm = useForm<z.infer<typeof editMetadataSchema>>({
    resolver: zodResolver(editMetadataSchema),
    values: {
      title: detailQuery.data?.title ?? "",
      category: detailQuery.data?.category ?? "other",
      tags: (detailQuery.data?.tags ?? []).join(", "),
      expirationDate: detailQuery.data?.expiration_date ?? "",
    },
  });

  const viewMutation = useMutation({
    mutationFn: async () => {
      const detail = detailQuery.data;
      if (!detail || !unlockedKey) {
        throw new CryptoValidationError("Unlock your Vault Keys first to view this document.");
      }
      const encryptedBytes = await viewEncryptedDocumentBytes(familyId, documentId);
      const plaintext = await decryptDownloadedDocument({
        documentId: detail.id,
        expectedCiphertextSha256: detail.ciphertext_sha256,
        encryptionVersion: detail.encryption_version,
        wrappedDek: detail.wrapped_dek,
        encryptedBytes,
        unlockedKey,
      });
      try {
        let summary = null;
        if (aiEnabled) {
          const ocr = await extractLocalDocumentText({
            fileName: detail.title,
            mimeType: detail.mime_type,
            bytes: plaintext,
          });
          summary = summarizeDocumentText(detail.title, ocr.text);
        }
        const blob = new Blob([toArrayBuffer(plaintext)], { type: detail.mime_type });
        return {
          title: detail.title,
          mimeType: detail.mime_type,
          objectUrl: URL.createObjectURL(blob),
          sourceLabel: "Decrypted In-Browser",
          summary,
        };
      } finally {
        wipeBytes(plaintext);
      }
    },
    onSuccess: (next) => {
      setErrorMsg(null);
      setPreview((curr) => {
        if (curr) URL.revokeObjectURL(curr.objectUrl);
        return next;
      });
    },
    onError: (err) => {
      const msg =
        err instanceof CryptoValidationError ||
        err instanceof CryptoIntegrityError ||
        err instanceof ApiError
          ? err.message
          : "Unable to decrypt document.";
      setErrorMsg(msg);
      notify({ title: "Preview failed", description: msg, variant: "error" });
    },
  });

  const downloadMutation = useMutation({
    mutationFn: async () => {
      const detail = detailQuery.data;
      if (!detail || !unlockedKey) {
        throw new CryptoValidationError("Unlock your Vault Keys first to download.");
      }
      const encryptedBytes = await downloadEncryptedDocumentBytes(familyId, documentId);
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
      notify({ title: `Decrypted "${title}" locally`, variant: "success" });
    },
    onError: (err) => {
      const msg =
        err instanceof CryptoValidationError ||
        err instanceof CryptoIntegrityError ||
        err instanceof ApiError
          ? err.message
          : "Unable to download document.";
      setErrorMsg(msg);
      notify({ title: "Download failed", description: msg, variant: "error" });
    },
  });

  const updateMutation = useMutation({
    mutationFn: (values: z.infer<typeof editMetadataSchema>) =>
      updateDocumentMetadata(familyId, documentId, {
        title: values.title,
        category: values.category,
        tags: (values.tags ?? "")
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
        expiration_date: values.expirationDate || null,
      }),
    onSuccess: async () => {
      setEditOpen(false);
      await queryClient.invalidateQueries({ queryKey: ["documents"] });
      notify({ title: "Document metadata updated", variant: "success" });
    },
    onError: (err) => {
      notify({
        title: "Update failed",
        description: err instanceof ApiError ? err.message : "Could not save metadata.",
        variant: "error",
      });
    },
  });

  const trashMutation = useMutation({
    mutationFn: () => softDeleteDocument(familyId, documentId),
    onSuccess: async () => {
      setConfirmTrashOpen(false);
      await queryClient.invalidateQueries({ queryKey: ["documents"] });
      notify({ title: "Document moved to Trash", variant: "info" });
      navigate("/documents");
    },
    onError: (err) => {
      notify({
        title: "Delete failed",
        description: err instanceof ApiError ? err.message : "Could not move document to Trash.",
        variant: "error",
      });
    },
  });

  if (detailQuery.isLoading) {
    return <LoadingState message="Loading encrypted document details..." />;
  }

  if (detailQuery.isError || !detailQuery.data) {
    return (
      <div className="space-y-4">
        <Alert variant="error" title="Document Unavailable">
          {detailQuery.error instanceof ApiError
            ? detailQuery.error.message
            : "This document could not be loaded or you do not have access."}
        </Alert>
        <Link to="/documents" className={buttonVariants({ variant: "outline", size: "sm" })}>
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Back to My Documents
        </Link>
      </div>
    );
  }

  const doc = detailQuery.data;
  const activeShares = (sharesQuery.data ?? []).filter((s) => s.status === "active");

  return (
    <div className="space-y-6">
      <PageHeader
        title={doc.title}
        description="Encrypted document metadata, cryptographic integrity details, and authorized actions."
        breadcrumbs={[
          { label: "Dashboard", to: "/dashboard" },
          { label: "My Documents", to: "/documents" },
          { label: doc.title },
        ]}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!unlockedKey || viewMutation.isPending}
              onClick={() => viewMutation.mutate()}
            >
              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
              {viewMutation.isPending ? "Decrypting..." : "View"}
            </Button>
            {doc.my_permission !== "view" && (
              <Button
                type="button"
                size="sm"
                disabled={!unlockedKey || downloadMutation.isPending}
                onClick={() => downloadMutation.mutate()}
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                {downloadMutation.isPending ? "Decrypting..." : "Download"}
              </Button>
            )}
            {isOwner && (
              <>
                <Button type="button" variant="outline" size="sm" onClick={() => setEditOpen(true)}>
                  <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                  Edit Metadata
                </Button>
                <Link
                  to={`/families/${familyId}/documents/${documentId}/share`}
                  className={buttonVariants({ variant: "outline", size: "sm" })}
                >
                  <Share2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Share
                </Link>
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  onClick={() => setConfirmTrashOpen(true)}
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Move to Trash
                </Button>
              </>
            )}
          </div>
        }
      />

      {!unlockedKey && (
        <Alert variant="warning" title="Vault Locked">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Unlock your Vault Keys to decrypt and view or download this document.</span>
            <Link to="/keys" className={buttonVariants({ variant: "outline", size: "sm" })}>
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              Unlock Vault Keys
            </Link>
          </div>
        </Alert>
      )}

      {errorMsg && <Alert variant="error">{errorMsg}</Alert>}

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <FileLock2 className="h-5 w-5 text-primary" aria-hidden="true" />
              <CardTitle>Document Information</CardTitle>
            </div>
            <CardDescription>Stored searchable metadata and permissions.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <dl className="grid grid-cols-2 gap-y-2.5 text-xs">
              <dt className="text-muted-foreground">Category</dt>
              <dd>
                <Badge variant="secondary">{doc.category}</Badge>
              </dd>
              <dt className="text-muted-foreground">Permission Level</dt>
              <dd>
                <Badge variant={isOwner ? "default" : "secondary"}>{doc.my_permission}</Badge>
              </dd>
              <dt className="text-muted-foreground">Content Type</dt>
              <dd className="font-medium">{doc.mime_type}</dd>
              <dt className="text-muted-foreground">Original Size</dt>
              <dd className="font-medium">{formatBytes(doc.original_size_bytes)}</dd>
              <dt className="text-muted-foreground">Uploaded On</dt>
              <dd className="font-medium">{new Date(doc.created_at).toLocaleString()}</dd>
              <dt className="text-muted-foreground">Expiration Date</dt>
              <dd className="flex items-center gap-1 font-medium">
                <Calendar className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                {doc.expiration_date ?? "None set"}
              </dd>
              <dt className="text-muted-foreground">Tags</dt>
              <dd className="flex flex-wrap gap-1">
                {doc.tags.length > 0 ? (
                  doc.tags.map((tag) => (
                    <Badge key={tag} variant="secondary">
                      #{tag}
                    </Badge>
                  ))
                ) : (
                  <span className="text-muted-foreground">None</span>
                )}
              </dd>
            </dl>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-primary" aria-hidden="true" />
              <CardTitle>Cryptographic Integrity & Sharing</CardTitle>
            </div>
            <CardDescription>End-to-end encrypted binary envelope properties.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 text-xs">
            <dl className="space-y-2">
              <div className="flex justify-between gap-2">
                <dt className="text-muted-foreground">Cipher</dt>
                <dd className="font-medium">
                  {doc.cipher_algorithm} (Envelope v{doc.encryption_version})
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-muted-foreground">Encrypted Blob Size</dt>
                <dd className="font-medium">{formatBytes(doc.ciphertext_size_bytes)}</dd>
              </div>
              <div className="space-y-1">
                <dt className="text-muted-foreground">Ciphertext SHA-256 Digest</dt>
                <dd className="break-all rounded bg-muted px-2 py-1 font-mono text-[11px]">
                  {doc.ciphertext_sha256}
                </dd>
              </div>
            </dl>

            {isOwner && (
              <div className="border-t border-border pt-3 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-medium">Active Family Shares</span>
                  <Badge variant={activeShares.length > 0 ? "success" : "secondary"}>
                    {activeShares.length} active
                  </Badge>
                </div>
                {activeShares.length > 0 ? (
                  <ul className="space-y-1 text-muted-foreground">
                    {activeShares.map((s) => (
                      <li key={s.id} className="flex justify-between">
                        <span>{s.recipient_full_name}</span>
                        <span>{s.permission}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-muted-foreground">Private — only you hold the wrapped DEK.</p>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <Dialog
        open={editOpen}
        onClose={() => setEditOpen(false)}
        title="Edit Document Metadata"
        description="Updates searchable locker metadata without re-encrypting the document blob."
      >
        <form
          className="space-y-3"
          onSubmit={editForm.handleSubmit((values) => updateMutation.mutate(values))}
          noValidate
        >
          <div className="space-y-1">
            <label htmlFor="edit-doc-title" className="text-sm font-medium">
              Title
            </label>
            <Input id="edit-doc-title" {...editForm.register("title")} />
            {editForm.formState.errors.title && (
              <p className="text-xs text-rose-600 dark:text-rose-400">
                {editForm.formState.errors.title.message}
              </p>
            )}
          </div>
          <div className="space-y-1">
            <label htmlFor="edit-doc-category" className="text-sm font-medium">
              Category
            </label>
            <Select id="edit-doc-category" {...editForm.register("category")}>
              {(categoriesQuery.data ?? []).map((cat) => (
                <option key={cat.value} value={cat.value}>
                  {cat.label}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1">
            <label htmlFor="edit-doc-tags" className="text-sm font-medium">
              Tags (comma-separated)
            </label>
            <Input id="edit-doc-tags" {...editForm.register("tags")} />
          </div>
          <div className="space-y-1">
            <label htmlFor="edit-doc-expiry" className="text-sm font-medium">
              Expiration Date
            </label>
            <Input id="edit-doc-expiry" type="date" {...editForm.register("expirationDate")} />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setEditOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={updateMutation.isPending}>
              {updateMutation.isPending ? "Saving..." : "Save Metadata"}
            </Button>
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={confirmTrashOpen}
        onClose={() => setConfirmTrashOpen(false)}
        onConfirm={() => trashMutation.mutate()}
        title="Move document to Trash?"
        description={`"${doc.title}" will be moved to Trash. You can restore it later or permanently delete it from Trash.`}
        confirmLabel="Move to Trash"
        destructive
        isPending={trashMutation.isPending}
      />

      <DocumentPreviewPanel preview={preview} onClose={closePreview} />
    </div>
  );
}
