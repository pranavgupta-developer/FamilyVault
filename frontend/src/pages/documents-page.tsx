import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Download,
  Edit3,
  Eye,
  FileLock2,
  HardDrive,
  LayoutGrid,
  List,
  Lock,
  RotateCcw,
  Share2,
  Sparkles,
  Trash2,
  UploadCloud,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { Link, useSearchParams } from "react-router-dom";
import { z } from "zod";

import {
  DocumentPreviewPanel,
  type DocumentPreviewState,
} from "@/components/documents/document-preview-panel";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { ConfirmDialog, Dialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { EmptyState, LoadingState, PageHeader } from "@/components/ui/page-header";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";
import {
  type NaturalLanguageSearchPlan,
  parseNaturalLanguageQuery,
  summarizeDocumentText,
} from "@/lib/ai/intelligence";
import { extractLocalDocumentText } from "@/lib/ai/ocr";
import { useLocalAiPreference } from "@/lib/ai/preferences";
import {
  ApiError,
  type DocumentSummary,
  downloadEncryptedDocumentBytes,
  fetchDocumentCategories,
  fetchDocumentDetail,
  fetchDocuments,
  fetchFamilies,
  fetchStorageQuota,
  permanentlyDeleteDocument,
  restoreDocument,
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

export function DocumentsPage() {
  const { unlockedKey } = useAuth();
  const { aiEnabled } = useLocalAiPreference();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();

  const [selectedFamilyId, setSelectedFamilyId] = useState("");
  const [viewMode, setViewMode] = useState<"list" | "grid">("list");
  const [showTrash, setShowTrash] = useState(false);
  const [categoryFilter, setCategoryFilter] = useState(searchParams.get("category") ?? "");
  const [tagFilter, setTagFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [nlQueryInput, setNlQueryInput] = useState("");
  const [nlPlan, setNlPlan] = useState<NaturalLanguageSearchPlan | null>(null);
  const [sortBy, setSortBy] = useState<
    "created_at" | "title" | "expiration_date" | "last_accessed_at"
  >("created_at");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [preview, setPreview] = useState<DocumentPreviewState | null>(null);
  const [editingDoc, setEditingDoc] = useState<DocumentSummary | null>(null);
  const [purgeTarget, setPurgeTarget] = useState<DocumentSummary | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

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

  useEffect(() => {
    if (!unlockedKey && preview?.sourceLabel.includes("Decrypted")) {
      closePreview();
    }
  }, [unlockedKey, preview, closePreview]);

  const familiesQuery = useQuery({
    queryKey: ["families"],
    queryFn: fetchFamilies,
  });

  const activeFamily =
    familiesQuery.data?.find((f) => f.id === selectedFamilyId) ?? familiesQuery.data?.[0];
  const familyId = activeFamily?.id ?? "";

  const categoriesQuery = useQuery({
    queryKey: ["documents", "categories"],
    queryFn: fetchDocumentCategories,
  });

  const quotaQuery = useQuery({
    queryKey: ["documents", familyId, "quota"],
    queryFn: () => fetchStorageQuota(familyId),
    enabled: Boolean(familyId),
  });

  const docsQuery = useQuery({
    queryKey: ["documents", familyId, { showTrash, categoryFilter, tagFilter, searchQuery }],
    queryFn: () =>
      fetchDocuments(familyId, {
        includeDeleted: showTrash,
        category: categoryFilter || undefined,
        tag: tagFilter || undefined,
        q: searchQuery || undefined,
      }),
    enabled: Boolean(familyId),
  });

  const editForm = useForm<z.infer<typeof editMetadataSchema>>({
    resolver: zodResolver(editMetadataSchema),
    values: {
      title: editingDoc?.title ?? "",
      category: editingDoc?.category ?? "other",
      tags: (editingDoc?.tags ?? []).join(", "),
      expirationDate: editingDoc?.expiration_date ?? "",
    },
  });

  const downloadAndDecryptMutation = useMutation({
    mutationFn: async (doc: DocumentSummary) => {
      if (!unlockedKey) {
        throw new CryptoValidationError("Unlock your Vault Keys first to decrypt this document.");
      }
      const [detail, encryptedBytes] = await Promise.all([
        fetchDocumentDetail(familyId, doc.id),
        downloadEncryptedDocumentBytes(familyId, doc.id),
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
      notify({
        title: "Decrypted locally",
        description: `Verified SHA-256 and downloaded "${title}".`,
        variant: "success",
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
      notify({ title: "Download failed", description: msg, variant: "error" });
    },
  });

  const previewUploadedMutation = useMutation({
    mutationFn: async (doc: DocumentSummary) => {
      if (!unlockedKey) {
        throw new CryptoValidationError("Unlock your Vault Keys first to view this document.");
      }
      const [detail, encryptedBytes] = await Promise.all([
        fetchDocumentDetail(familyId, doc.id),
        viewEncryptedDocumentBytes(familyId, doc.id),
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
          sourceLabel: "Decrypted In-Browser (Not Saved to Disk)",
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
          : "Unable to decrypt document for preview.";
      setErrorMsg(msg);
      notify({ title: "Preview failed", description: msg, variant: "error" });
    },
  });

  const updateMetadataMutation = useMutation({
    mutationFn: ({ docId, values }: { docId: string; values: z.infer<typeof editMetadataSchema> }) =>
      updateDocumentMetadata(familyId, docId, {
        title: values.title,
        category: values.category,
        tags: (values.tags ?? "")
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
        expiration_date: values.expirationDate || null,
      }),
    onSuccess: async () => {
      setEditingDoc(null);
      setErrorMsg(null);
      await queryClient.invalidateQueries({ queryKey: ["documents"] });
      notify({ title: "Document metadata saved", variant: "success" });
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : "Could not update metadata.";
      setErrorMsg(msg);
      notify({ title: "Save failed", description: msg, variant: "error" });
    },
  });

  const softDeleteMutation = useMutation({
    mutationFn: (docId: string) => softDeleteDocument(familyId, docId),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["documents"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      notify({ title: "Document moved to Trash", variant: "info" });
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : "Failed to move document to Trash.";
      setErrorMsg(msg);
      notify({ title: "Action failed", description: msg, variant: "error" });
    },
  });

  const restoreMutation = useMutation({
    mutationFn: (docId: string) => restoreDocument(familyId, docId),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["documents"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      notify({ title: "Document restored from Trash", variant: "success" });
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : "Failed to restore document.";
      setErrorMsg(msg);
      notify({ title: "Restore failed", description: msg, variant: "error" });
    },
  });

  const purgeMutation = useMutation({
    mutationFn: (docId: string) => permanentlyDeleteDocument(familyId, docId),
    onSuccess: async () => {
      setPurgeTarget(null);
      await queryClient.invalidateQueries({ queryKey: ["documents"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      notify({ title: "Document permanently deleted", variant: "info" });
    },
    onError: (err) => {
      setPurgeTarget(null);
      const msg = err instanceof ApiError ? err.message : "Failed to delete document permanently.";
      setErrorMsg(msg);
      notify({ title: "Permanent deletion failed", description: msg, variant: "error" });
    },
  });

  const handleApplyNaturalLanguageSearch = () => {
    if (!nlQueryInput.trim()) {
      setNlPlan(null);
      return;
    }
    const plan = parseNaturalLanguageQuery(nlQueryInput);
    setNlPlan(plan);
    setSearchQuery(plan.q);
    setCategoryFilter(plan.category);
    setSortBy(plan.sortBy);
    setSortDir(plan.sortDir);
  };

  const resetFilters = () => {
    setNlQueryInput("");
    setNlPlan(null);
    setSearchQuery("");
    setTagFilter("");
    setCategoryFilter("");
    setSortBy("created_at");
    setSortDir("desc");
  };

  if (familiesQuery.isLoading) {
    return <LoadingState message="Loading encrypted documents..." />;
  }

  if (!activeFamily) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="My Encrypted Documents"
          description="Organize, decrypt, edit metadata, and share your personal family locker files."
        />
        <EmptyState
          icon={FileLock2}
          title="No Family Workspace Yet"
          description="Create or join a family workspace on your Dashboard before storing encrypted documents."
          action={
            <Link to="/dashboard" className={buttonVariants({ size: "sm" })}>
              Go to Dashboard
            </Link>
          }
        />
      </div>
    );
  }

  const displayedDocs = (docsQuery.data ?? [])
    .filter((doc) => (showTrash ? doc.deleted_at !== null : doc.deleted_at === null))
    .slice()
    .sort((a, b) => {
      const factor = sortDir === "asc" ? 1 : -1;
      if (sortBy === "title") return a.title.localeCompare(b.title) * factor;
      if (sortBy === "expiration_date") {
        return (a.expiration_date ?? "9999-12-31").localeCompare(b.expiration_date ?? "9999-12-31") * factor;
      }
      if (sortBy === "last_accessed_at") {
        return (a.last_accessed_at ?? "").localeCompare(b.last_accessed_at ?? "") * factor;
      }
      return a.created_at.localeCompare(b.created_at) * factor;
    });

  const quota = quotaQuery.data;
  const usagePct = quota
    ? Math.min(100, Math.round((quota.used_bytes / Math.max(1, quota.quota_bytes)) * 100))
    : 0;
  const hasFilters = Boolean(searchQuery || tagFilter || categoryFilter || nlPlan);
  const canUpload = activeFamily.my_role === "admin" || activeFamily.my_role === "member";

  return (
    <div className="space-y-6">
      <PageHeader
        title="My Encrypted Documents"
        description="Files stay AES-256-GCM encrypted in storage. Only your unlocked browser key can decrypt them."
        breadcrumbs={[{ label: "Dashboard", to: "/dashboard" }, { label: "My Documents" }]}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {familiesQuery.data && familiesQuery.data.length > 1 && (
              <Select
                aria-label="Select family workspace"
                value={familyId}
                onChange={(e) => setSelectedFamilyId(e.target.value)}
                className="w-44"
              >
                {familiesQuery.data.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </Select>
            )}
            {canUpload && (
              <Link to="/upload" className={buttonVariants({ size: "sm" })}>
                <UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />
                Add Document
              </Link>
            )}
          </div>
        }
      />

      {!unlockedKey && (
        <Alert variant="warning" title="Vault Keys Locked">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Unlock your Vault Keys in memory to decrypt previews, downloads, or shares.</span>
            <Link to="/keys" className={buttonVariants({ variant: "outline", size: "sm" })}>
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              Open Vault Keys
            </Link>
          </div>
        </Alert>
      )}

      {errorMsg && <Alert variant="error">{errorMsg}</Alert>}

      {quota && (
        <Card>
          <CardContent className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-3">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary/10 text-primary">
                <HardDrive className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <p className="text-sm font-medium">
                  Storage Quota: {formatBytes(quota.used_bytes)} of {formatBytes(quota.quota_bytes)}
                </p>
                <p className="text-xs text-muted-foreground">
                  {quota.active_count} active document(s) • {quota.deleted_count} in Trash
                </p>
              </div>
            </div>
            <div className="flex items-center gap-3 sm:w-56">
              <div className="h-2 flex-1 overflow-hidden rounded-full bg-muted">
                <div className="h-full bg-primary transition-all" style={{ width: `${usagePct}%` }} />
              </div>
              <Badge variant="secondary">{usagePct}%</Badge>
            </div>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant={!showTrash ? "default" : "outline"}
                size="sm"
                onClick={() => setShowTrash(false)}
              >
                Active Documents
              </Button>
              <Button
                type="button"
                variant={showTrash ? "default" : "outline"}
                size="sm"
                onClick={() => setShowTrash(true)}
              >
                Trash {quota ? `(${quota.deleted_count})` : ""}
              </Button>
            </div>

            <div className="flex items-center gap-2">
              {hasFilters && (
                <Button type="button" variant="ghost" size="sm" onClick={resetFilters}>
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Reset Filters
                </Button>
              )}
              <div className="flex rounded-md border border-border p-0.5" role="group" aria-label="View layout">
                <Button
                  type="button"
                  size="icon"
                  variant={viewMode === "list" ? "secondary" : "ghost"}
                  className="h-7 w-7"
                  aria-label="List view"
                  onClick={() => setViewMode("list")}
                >
                  <List className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
                <Button
                  type="button"
                  size="icon"
                  variant={viewMode === "grid" ? "secondary" : "ghost"}
                  className="h-7 w-7"
                  aria-label="Grid view"
                  onClick={() => setViewMode("grid")}
                >
                  <LayoutGrid className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            </div>
          </div>

          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            <Input
              aria-label="Search document titles"
              placeholder="Search title..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <Input
              aria-label="Filter by tag"
              placeholder="Filter tag..."
              value={tagFilter}
              onChange={(e) => setTagFilter(e.target.value)}
            />
            <Select
              aria-label="Filter by category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
            >
              <option value="">All Categories</option>
              {(categoriesQuery.data ?? []).map((cat) => (
                <option key={cat.value} value={cat.value}>
                  {cat.label}
                </option>
              ))}
            </Select>
            <Select
              aria-label="Sort documents by"
              value={sortBy}
              onChange={(e) =>
                setSortBy(
                  e.target.value as
                    | "created_at"
                    | "title"
                    | "expiration_date"
                    | "last_accessed_at",
                )
              }
            >
              <option value="created_at">Sort: Upload Date</option>
              <option value="title">Sort: Title</option>
              <option value="expiration_date">Sort: Expiration</option>
              <option value="last_accessed_at">Sort: Last Accessed</option>
            </Select>
            <Button
              type="button"
              variant="outline"
              onClick={() => setSortDir((prev) => (prev === "asc" ? "desc" : "asc"))}
            >
              Order: {sortDir === "asc" ? "Ascending" : "Descending"}
            </Button>
          </div>

          {aiEnabled && (
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <Input
                aria-label="Natural-language search"
                placeholder="Ask locally: e.g., my passports expiring in 30 days..."
                value={nlQueryInput}
                onChange={(e) => setNlQueryInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    handleApplyNaturalLanguageSearch();
                  }
                }}
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleApplyNaturalLanguageSearch}
              >
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                NL Search
              </Button>
            </div>
          )}

          {aiEnabled && nlPlan && nlPlan.explanation.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
              <span>Parsed intent locally:</span>
              {nlPlan.explanation.map((item) => (
                <Badge key={item} variant="secondary">
                  {item}
                </Badge>
              ))}
            </div>
          )}
        </CardHeader>

        <CardContent>
          {docsQuery.isLoading ? (
            <LoadingState message="Loading documents..." />
          ) : displayedDocs.length === 0 ? (
            <EmptyState
              icon={FileLock2}
              title={showTrash ? "Trash is empty" : "No documents found"}
              description={
                showTrash
                  ? "Documents you move to Trash can be restored or permanently purged here."
                  : hasFilters
                    ? "Try clearing or relaxing your active search filters."
                    : "Upload your first PDF, JPEG, or PNG to protect it with client-side encryption."
              }
              action={
                hasFilters ? (
                  <Button type="button" variant="outline" size="sm" onClick={resetFilters}>
                    Reset Filters
                  </Button>
                ) : (
                  !showTrash &&
                  canUpload && (
                    <Link to="/upload" className={buttonVariants({ size: "sm" })}>
                      Upload Document
                    </Link>
                  )
                )
              }
            />
          ) : (
            <div
              className={
                viewMode === "grid" ? "grid gap-3 sm:grid-cols-2" : "space-y-2.5"
              }
            >
              {displayedDocs.map((doc) => (
                <div
                  key={doc.id}
                  className="flex flex-col justify-between gap-3 rounded-lg border border-border p-3.5 transition-colors hover:bg-muted/20"
                >
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Link
                        to={`/families/${familyId}/documents/${doc.id}`}
                        className="truncate text-sm font-semibold text-foreground hover:text-primary hover:underline"
                      >
                        {doc.title}
                      </Link>
                      {doc.expiration_date && (
                        <Badge variant="warning">Expires {doc.expiration_date}</Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                      <Badge variant="secondary">{doc.category}</Badge>
                      <span>{doc.mime_type}</span>
                      <span>• {formatBytes(doc.ciphertext_size_bytes)} encrypted</span>
                      {doc.tags.map((t) => (
                        <Badge key={t} variant="secondary">
                          #{t}
                        </Badge>
                      ))}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 pt-1">
                    {!showTrash ? (
                      <>
                        <Link
                          to={`/families/${familyId}/documents/${doc.id}`}
                          className={buttonVariants({ variant: "outline", size: "sm" })}
                        >
                          Details
                        </Link>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={!unlockedKey || previewUploadedMutation.isPending}
                          onClick={() => previewUploadedMutation.mutate(doc)}
                        >
                          <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                          View
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={!unlockedKey || downloadAndDecryptMutation.isPending}
                          onClick={() => downloadAndDecryptMutation.mutate(doc)}
                        >
                          <Download className="h-3.5 w-3.5" aria-hidden="true" />
                          Download
                        </Button>
                        <Link
                          to={`/families/${familyId}/documents/${doc.id}/share`}
                          className={buttonVariants({ variant: "outline", size: "sm" })}
                        >
                          <Share2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Share
                        </Link>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => setEditingDoc(doc)}
                        >
                          <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                          Edit
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          aria-label={`Move ${doc.title} to trash`}
                          disabled={softDeleteMutation.isPending}
                          onClick={() => softDeleteMutation.mutate(doc.id)}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </Button>
                      </>
                    ) : (
                      <>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={restoreMutation.isPending}
                          onClick={() => restoreMutation.mutate(doc.id)}
                        >
                          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                          Restore
                        </Button>
                        <Button
                          type="button"
                          variant="destructive"
                          size="sm"
                          disabled={purgeMutation.isPending}
                          onClick={() => setPurgeTarget(doc)}
                        >
                          Delete Forever
                        </Button>
                      </>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog
        open={Boolean(editingDoc)}
        onClose={() => setEditingDoc(null)}
        title="Edit Document Metadata"
        description="Update title, category, tags, or expiration date cleanly."
      >
        <form
          className="space-y-3"
          onSubmit={editForm.handleSubmit((values) => {
            if (!editingDoc) return;
            updateMetadataMutation.mutate({ docId: editingDoc.id, values });
          })}
          noValidate
        >
          <div className="space-y-1">
            <label htmlFor="doc-edit-title" className="text-sm font-medium">
              Title
            </label>
            <Input id="doc-edit-title" {...editForm.register("title")} />
            {editForm.formState.errors.title && (
              <p className="text-xs text-rose-600 dark:text-rose-400">
                {editForm.formState.errors.title.message}
              </p>
            )}
          </div>
          <div className="space-y-1">
            <label htmlFor="doc-edit-category" className="text-sm font-medium">
              Category
            </label>
            <Select id="doc-edit-category" {...editForm.register("category")}>
              {(categoriesQuery.data ?? []).map((cat) => (
                <option key={cat.value} value={cat.value}>
                  {cat.label}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1">
            <label htmlFor="doc-edit-tags" className="text-sm font-medium">
              Tags (comma-separated)
            </label>
            <Input id="doc-edit-tags" {...editForm.register("tags")} />
          </div>
          <div className="space-y-1">
            <label htmlFor="doc-edit-expiry" className="text-sm font-medium">
              Expiration Date
            </label>
            <Input id="doc-edit-expiry" type="date" {...editForm.register("expirationDate")} />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setEditingDoc(null)}>
              Cancel
            </Button>
            <Button type="submit" disabled={updateMetadataMutation.isPending}>
              {updateMetadataMutation.isPending ? "Saving..." : "Save Changes"}
            </Button>
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={Boolean(purgeTarget)}
        onClose={() => setPurgeTarget(null)}
        onConfirm={() => purgeTarget && purgeMutation.mutate(purgeTarget.id)}
        title="Permanently delete encrypted document?"
        description={
          purgeTarget
            ? `This permanently deletes "${purgeTarget.title}" and its encrypted binary file from storage. This cannot be undone unless restored from an off-site FVBKP01 backup.`
            : ""
        }
        confirmLabel="Delete Forever"
        destructive
        isPending={purgeMutation.isPending}
      />

      <DocumentPreviewPanel preview={preview} onClose={closePreview} />
    </div>
  );
}
