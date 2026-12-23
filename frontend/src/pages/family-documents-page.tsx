import { useMutation, useQuery } from "@tanstack/react-query";
import {
  Download,
  Eye,
  FolderSearch,
  Lock,
  RotateCcw,
  Share2,
  Sparkles,
  UploadCloud,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";

import {
  DocumentPreviewPanel,
  type DocumentPreviewState,
} from "@/components/documents/document-preview-panel";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { EmptyState, LoadingState, PageHeader } from "@/components/ui/page-header";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";
import { summarizeDocumentText } from "@/lib/ai/intelligence";
import { extractLocalDocumentText } from "@/lib/ai/ocr";
import { useLocalAiPreference } from "@/lib/ai/preferences";
import {
  type AccessibleDocument,
  ApiError,
  downloadEncryptedDocumentBytes,
  fetchDocumentCategories,
  fetchDocumentDetail,
  fetchFamilies,
  searchAccessibleDocuments,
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

export function FamilyDocumentsPage() {
  const { unlockedKey } = useAuth();
  const { aiEnabled } = useLocalAiPreference();
  const { notify } = useToast();

  const [selectedFamilyId, setSelectedFamilyId] = useState("");
  const [ownerScope, setOwnerScope] = useState<"all" | "mine" | "shared">("all");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [tagFilter, setTagFilter] = useState("");
  const [sortBy, setSortBy] = useState<
    "created_at" | "title" | "expiration_date" | "last_accessed_at"
  >("created_at");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [preview, setPreview] = useState<DocumentPreviewState | null>(null);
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

  const searchResultQuery = useQuery({
    queryKey: [
      "family-documents",
      familyId,
      { ownerScope, categoryFilter, searchQuery, tagFilter, sortBy, sortDir },
    ],
    queryFn: () =>
      searchAccessibleDocuments(familyId, {
        owner_scope: ownerScope,
        category: categoryFilter || undefined,
        q: searchQuery || undefined,
        tag: tagFilter || undefined,
        sort_by: sortBy,
        sort_dir: sortDir,
      }),
    enabled: Boolean(familyId),
  });

  const viewMutation = useMutation({
    mutationFn: async (doc: AccessibleDocument) => {
      if (!unlockedKey) {
        throw new CryptoValidationError("Unlock your Vault Keys before viewing documents.");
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
          sourceLabel:
            doc.access_type === "owner"
              ? "Decrypted In-Browser (Owned)"
              : `Shared by ${doc.owner_name} (${doc.access_type})`,
          summary: localSummary,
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
      notify({ title: "Decryption failed", description: msg, variant: "error" });
    },
  });

  const downloadMutation = useMutation({
    mutationFn: async (doc: AccessibleDocument) => {
      if (!unlockedKey) {
        throw new CryptoValidationError("Unlock your Vault Keys before downloading documents.");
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
      notify({ title: `Decrypted "${title}" locally`, variant: "success" });
    },
    onError: (err) => {
      const msg =
        err instanceof CryptoValidationError ||
        err instanceof CryptoIntegrityError ||
        err instanceof ApiError
          ? err.message
          : "Download failed.";
      setErrorMsg(msg);
      notify({ title: "Download failed", description: msg, variant: "error" });
    },
  });

  const resetFilters = () => {
    setOwnerScope("all");
    setCategoryFilter("");
    setSearchQuery("");
    setTagFilter("");
    setSortBy("created_at");
    setSortDir("desc");
  };

  if (familiesQuery.isLoading) {
    return <LoadingState message="Loading family documents..." />;
  }

  if (!activeFamily) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Family Documents"
          description="Browse all encrypted documents you own or have permission to access within a family."
        />
        <EmptyState
          icon={FolderSearch}
          title="No Family Workspace Yet"
          description="Create or join a family workspace on your Dashboard first."
          action={
            <Link to="/dashboard" className={buttonVariants({ size: "sm" })}>
              Go to Dashboard
            </Link>
          }
        />
      </div>
    );
  }

  const items = searchResultQuery.data ?? [];
  const hasFilters = Boolean(
    ownerScope !== "all" || categoryFilter || searchQuery || tagFilter,
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Family Documents"
        description={`Authorized documents inside ${activeFamily.name}. Private documents belonging to other members remain hidden unless explicitly shared.`}
        breadcrumbs={[
          { label: "Dashboard", to: "/dashboard" },
          { label: "Family Documents" },
        ]}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {familiesQuery.data && familiesQuery.data.length > 1 && (
              <Select
                aria-label="Select family workspace"
                value={familyId}
                onChange={(e) => setSelectedFamilyId(e.target.value)}
                className="w-48"
              >
                {familiesQuery.data.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </Select>
            )}
            <Link to="/upload" className={buttonVariants({ size: "sm" })}>
              <UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />
              Upload Document
            </Link>
          </div>
        }
      />

      {!unlockedKey && (
        <Alert variant="warning" title="Vault Locked">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Unlock your Vault Keys to preview or download encrypted documents.</span>
            <Link to="/keys" className={buttonVariants({ variant: "outline", size: "sm" })}>
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              Open Vault Keys
            </Link>
          </div>
        </Alert>
      )}

      {errorMsg && <Alert variant="error">{errorMsg}</Alert>}

      <Card>
        <CardHeader className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Ownership scope">
              {(["all", "mine", "shared"] as const).map((scope) => (
                <Button
                  key={scope}
                  type="button"
                  size="sm"
                  variant={ownerScope === scope ? "default" : "outline"}
                  onClick={() => setOwnerScope(scope)}
                >
                  {scope === "all" ? "All Accessible" : scope === "mine" ? "Owned by Me" : "Shared With Me"}
                </Button>
              ))}
            </div>
            {hasFilters && (
              <Button type="button" size="sm" variant="ghost" onClick={resetFilters}>
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Reset Filters
              </Button>
            )}
          </div>

          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            <Input
              aria-label="Search title"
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
              aria-label="Sort family documents"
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
        </CardHeader>

        <CardContent className="space-y-3">
          {searchResultQuery.isLoading ? (
            <LoadingState message="Searching encrypted locker index..." />
          ) : items.length === 0 ? (
            <EmptyState
              icon={Sparkles}
              title="No matching documents found"
              description="Adjust your filters or upload a new encrypted document."
              action={
                hasFilters ? (
                  <Button type="button" variant="outline" size="sm" onClick={resetFilters}>
                    Clear Filters
                  </Button>
                ) : (
                  <Link to="/upload" className={buttonVariants({ size: "sm" })}>
                    Upload Document
                  </Link>
                )
              }
            />
          ) : (
            items.map((doc) => (
              <div
                key={doc.id}
                className="flex flex-col justify-between gap-3 rounded-lg border border-border p-3.5 transition-colors hover:bg-muted/20 sm:flex-row sm:items-center"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      to={`/families/${familyId}/documents/${doc.id}`}
                      className="truncate text-sm font-semibold text-foreground hover:text-primary hover:underline"
                    >
                      {doc.title}
                    </Link>
                    <Badge variant={doc.access_type === "owner" ? "default" : "secondary"}>
                      {doc.access_type === "owner" ? "Owner" : `Shared (${doc.access_type})`}
                    </Badge>
                    {doc.expiration_date && (
                      <Badge variant="warning">Expires {doc.expiration_date}</Badge>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                    <Badge variant="secondary">{doc.category}</Badge>
                    <span>Owner: {doc.owner_name}</span>
                    {doc.tags.map((t) => (
                      <span key={t}>#{t}</span>
                    ))}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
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
                    disabled={!unlockedKey || viewMutation.isPending}
                    onClick={() => viewMutation.mutate(doc)}
                  >
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                    View
                  </Button>
                  {doc.access_type !== "view" && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={!unlockedKey || downloadMutation.isPending}
                      onClick={() => downloadMutation.mutate(doc)}
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      Download
                    </Button>
                  )}
                  {doc.access_type === "owner" && (
                    <Link
                      to={`/families/${familyId}/documents/${doc.id}/share`}
                      className={buttonVariants({ variant: "outline", size: "sm" })}
                    >
                      <Share2 className="h-3.5 w-3.5" aria-hidden="true" />
                      Share
                    </Link>
                  )}
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <DocumentPreviewPanel preview={preview} onClose={closePreview} />
    </div>
  );
}
