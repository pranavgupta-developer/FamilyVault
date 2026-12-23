import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Eye,
  FileLock2,
  FileUp,
  Lock,
  Sparkles,
  UploadCloud,
} from "lucide-react";
import { type DragEvent, useCallback, useEffect, useRef, useState } from "react";
import { useForm } from "react-hook-form";
import { Link, useNavigate } from "react-router-dom";
import { z } from "zod";

import {
  DocumentPreviewPanel,
  type DocumentPreviewState,
} from "@/components/documents/document-preview-panel";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { EmptyState, LoadingState, PageHeader } from "@/components/ui/page-header";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";
import {
  type DuplicateCandidateMatch,
  type MetadataSuggestions,
  computeVaultPlaintextFingerprint,
  extractMetadataSuggestions,
  findPotentialDuplicates,
} from "@/lib/ai/intelligence";
import { extractLocalDocumentText } from "@/lib/ai/ocr";
import { useLocalAiPreference } from "@/lib/ai/preferences";
import {
  ApiError,
  fetchDocumentCategories,
  fetchDocuments,
  fetchFamilies,
  uploadEncryptedDocument,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { encryptFileForUpload, isAllowedDocumentMimeType } from "@/lib/crypto/documents";
import { wipeBytes } from "@/lib/crypto/encoding";
import { CryptoValidationError } from "@/lib/crypto/kdf";
import { cn } from "@/lib/utils";

const MAX_CLIENT_FILE_BYTES = 24 * 1024 * 1024; // Leave room for FVENC01 overhead below 25 MiB limit

const uploadSchema = z.object({
  title: z.string().trim().min(1, "Document title is required.").max(200, "Max 200 characters."),
  category: z.string().min(1, "Select a document category."),
  tags: z.string().max(400, "Tags input is too long.").optional(),
  expirationDate: z.string().optional(),
});

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function UploadPage() {
  const { unlockedKey } = useAuth();
  const { aiEnabled } = useLocalAiPreference();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedFamilyId, setSelectedFamilyId] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [preview, setPreview] = useState<DocumentPreviewState | null>(null);
  const [aiSuggestions, setAiSuggestions] = useState<MetadataSuggestions | null>(null);
  const [selectedFingerprint, setSelectedFingerprint] = useState<string | null>(null);
  const [duplicateMatches, setDuplicateMatches] = useState<DuplicateCandidateMatch[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [uploadedDocId, setUploadedDocId] = useState<string | null>(null);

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

  const familiesQuery = useQuery({
    queryKey: ["families"],
    queryFn: fetchFamilies,
  });

  const activeFamily =
    familiesQuery.data?.find((f) => f.id === selectedFamilyId) ?? familiesQuery.data?.[0];
  const familyId = activeFamily?.id ?? "";
  const canUpload = activeFamily?.my_role === "admin" || activeFamily?.my_role === "member";

  const categoriesQuery = useQuery({
    queryKey: ["documents", "categories"],
    queryFn: fetchDocumentCategories,
  });

  const existingDocsQuery = useQuery({
    queryKey: ["documents", familyId, { showTrash: false, categoryFilter: "", tagFilter: "", searchQuery: "" }],
    queryFn: () => fetchDocuments(familyId, { includeDeleted: false }),
    enabled: Boolean(familyId),
  });

  const uploadForm = useForm<z.infer<typeof uploadSchema>>({
    resolver: zodResolver(uploadSchema),
    defaultValues: { title: "", category: "other", tags: "", expirationDate: "" },
  });

  const processSelectedFile = async (nextFile: File | null) => {
    setErrorMsg(null);
    setUploadedDocId(null);
    setAiSuggestions(null);
    setSelectedFingerprint(null);
    setDuplicateMatches([]);
    closePreview();

    if (!nextFile) {
      setSelectedFile(null);
      return;
    }

    if (!isAllowedDocumentMimeType(nextFile.type)) {
      setSelectedFile(null);
      setErrorMsg("Unsupported file type. Please choose a PDF, JPEG, or PNG document.");
      return;
    }

    if (nextFile.size <= 0 || nextFile.size > MAX_CLIENT_FILE_BYTES) {
      setSelectedFile(null);
      setErrorMsg(
        `File must be between 1 byte and ${formatBytes(MAX_CLIENT_FILE_BYTES)} so the encrypted payload fits server limits.`,
      );
      return;
    }

    setSelectedFile(nextFile);
    if (!uploadForm.getValues("title").trim()) {
      const cleanedTitle = nextFile.name.replace(/\.[a-zA-Z0-9]{1,8}$/, "").replace(/[_-]+/g, " ");
      uploadForm.setValue("title", cleanedTitle.slice(0, 200));
    }

    if (!aiEnabled) return;

    const arrayBuffer =
      typeof nextFile.arrayBuffer === "function"
        ? await nextFile.arrayBuffer()
        : await new Response(nextFile).arrayBuffer();
    const buffer = new Uint8Array(arrayBuffer);
    try {
      const ocr = await extractLocalDocumentText({
        fileName: nextFile.name,
        mimeType: nextFile.type,
        bytes: buffer,
      });
      const suggestions = extractMetadataSuggestions({
        fileName: nextFile.name,
        extractedText: ocr.text,
      });
      const fingerprint = unlockedKey
        ? await computeVaultPlaintextFingerprint(buffer, unlockedKey)
        : null;
      const duplicates = findPotentialDuplicates({
        fileSizeBytes: nextFile.size,
        title: suggestions.suggestedTitle,
        plaintextFingerprint: fingerprint,
        existingDocs: existingDocsQuery.data ?? [],
      });
      setAiSuggestions(suggestions);
      setSelectedFingerprint(fingerprint);
      setDuplicateMatches(duplicates);
    } finally {
      wipeBytes(buffer);
    }
  };

  const applyAiSuggestions = () => {
    if (!aiSuggestions) return;
    uploadForm.setValue("title", aiSuggestions.suggestedTitle, { shouldValidate: true });
    uploadForm.setValue("category", aiSuggestions.suggestedCategory, { shouldValidate: true });
    if (aiSuggestions.suggestedTags.length > 0) {
      uploadForm.setValue("tags", aiSuggestions.suggestedTags.join(", "));
    }
    if (aiSuggestions.suggestedExpirationDate) {
      uploadForm.setValue("expirationDate", aiSuggestions.suggestedExpirationDate);
    }
    notify({ title: "Applied on-device suggestions", variant: "info" });
  };

  const uploadMutation = useMutation({
    mutationFn: async (values: z.infer<typeof uploadSchema>) => {
      if (!unlockedKey) {
        throw new CryptoValidationError("Unlock your Vault Keys before uploading encrypted files.");
      }
      if (!selectedFile) {
        throw new CryptoValidationError("Select a PDF, JPEG, or PNG file to encrypt.");
      }

      const encrypted = await encryptFileForUpload({
        file: selectedFile,
        unlockedKey,
      });

      const tags = (values.tags ?? "")
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);

      return uploadEncryptedDocument(familyId, {
        envelopeBytes: encrypted.envelopeBytes,
        metadata: {
          document_id: encrypted.documentId,
          title: values.title,
          category: values.category,
          tags,
          mime_type: encrypted.mimeType,
          original_size_bytes: encrypted.originalSizeBytes,
          ciphertext_sha256: encrypted.ciphertextSha256,
          plaintext_fingerprint: aiEnabled ? selectedFingerprint : null,
          expiration_date: values.expirationDate || null,
          wrapped_dek: encrypted.wrappedDek,
        },
      });
    },
    onSuccess: async (created) => {
      setErrorMsg(null);
      setUploadedDocId(created.id);
      setSelectedFile(null);
      setAiSuggestions(null);
      setSelectedFingerprint(null);
      setDuplicateMatches([]);
      if (fileInputRef.current) fileInputRef.current.value = "";
      closePreview();
      uploadForm.reset({ title: "", category: "other", tags: "", expirationDate: "" });
      await queryClient.invalidateQueries({ queryKey: ["documents"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      notify({
        title: "Document encrypted & uploaded",
        description: `"${created.title}" stored securely as FVENC01 ciphertext.`,
        variant: "success",
      });
    },
    onError: (err) => {
      const msg =
        err instanceof CryptoValidationError || err instanceof ApiError
          ? err.message
          : "Encrypted upload failed.";
      setErrorMsg(msg);
      notify({ title: "Upload failed", description: msg, variant: "error" });
    },
  });

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
    const droppedFile = event.dataTransfer.files?.[0] ?? null;
    void processSelectedFile(droppedFile);
  };

  const handlePreviewSelectedFile = () => {
    if (!selectedFile) return;
    setPreview({
      title: selectedFile.name,
      mimeType: selectedFile.type,
      objectUrl: URL.createObjectURL(selectedFile),
      sourceLabel: "Local File Preview (Before Upload)",
    });
  };

  if (familiesQuery.isLoading) {
    return <LoadingState message="Loading family workspaces..." />;
  }

  if (!activeFamily) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Upload Encrypted Document"
          description="Encrypt PDF, JPEG, or PNG files locally in your browser before storing them."
        />
        <EmptyState
          icon={UploadCloud}
          title="No Family Workspace Yet"
          description="Create or join a family workspace on your Dashboard before uploading documents."
          action={
            <Link to="/dashboard" className={buttonVariants({ size: "sm" })}>
              Go to Dashboard
            </Link>
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Upload Encrypted Document"
        description="Files are encrypted client-side with AES-256-GCM before leaving your device."
        breadcrumbs={[
          { label: "Dashboard", to: "/dashboard" },
          { label: "My Documents", to: "/documents" },
          { label: "Upload" },
        ]}
        actions={
          <div className="flex items-center gap-2">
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
            <Link to="/documents" className={buttonVariants({ variant: "outline", size: "sm" })}>
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              Back to Documents
            </Link>
          </div>
        }
      />

      {!unlockedKey && (
        <Alert variant="warning" title="Vault Keys Locked">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Unlock your Vault Keys in memory so your browser can wrap the document key.</span>
            <Link to="/keys" className={buttonVariants({ variant: "outline", size: "sm" })}>
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              Unlock Vault Keys
            </Link>
          </div>
        </Alert>
      )}

      {errorMsg && <Alert variant="error">{errorMsg}</Alert>}

      {uploadedDocId && (
        <Alert variant="success" title="Encrypted Upload Complete">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Your document was encrypted locally and verified with SHA-256 on the server.</span>
            <div className="flex gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => navigate(`/families/${familyId}/documents/${uploadedDocId}`)}
              >
                View Document Details
              </Button>
              <Link to="/documents" className={buttonVariants({ size: "sm" })}>
                Go to My Documents
              </Link>
            </div>
          </div>
        </Alert>
      )}

      {!canUpload ? (
        <Alert variant="info" title="Read-Only Viewer Role">
          Your role in <strong>{activeFamily.name}</strong> is <strong>viewer</strong>. Only family
          members and administrators can upload new documents.
        </Alert>
      ) : (
        <form
          className="grid gap-6 lg:grid-cols-5"
          onSubmit={uploadForm.handleSubmit((values) => uploadMutation.mutate(values))}
          noValidate
        >
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-base">1. Select File</CardTitle>
              <CardDescription>PDF, JPEG, or PNG up to 24 MB plaintext.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleDrop}
                className={cn(
                  "flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-6 text-center transition-colors",
                  isDragging
                    ? "border-primary bg-primary/10"
                    : "border-border bg-muted/20 hover:border-primary/50",
                )}
              >
                <FileUp className="mb-2 h-8 w-8 text-primary" aria-hidden="true" />
                <p className="text-sm font-medium">Drag and drop your document here</p>
                <p className="mt-1 text-xs text-muted-foreground">or browse from your device</p>
                <div className="mt-4 w-full">
                  <Input
                    ref={fileInputRef}
                    aria-label="Choose document file"
                    type="file"
                    accept="application/pdf,image/jpeg,image/png"
                    onChange={(e) => void processSelectedFile(e.target.files?.[0] ?? null)}
                  />
                </div>
              </div>

              {selectedFile && (
                <div className="rounded-lg border border-border bg-muted/30 p-3 text-xs space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-semibold text-foreground">
                      {selectedFile.name}
                    </span>
                    <Badge variant="secondary">{formatBytes(selectedFile.size)}</Badge>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">{selectedFile.type}</span>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={handlePreviewSelectedFile}
                    >
                      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                      Preview File
                    </Button>
                  </div>
                </div>
              )}

              {aiEnabled && aiSuggestions && (
                <div className="rounded-lg border border-primary/25 bg-primary/5 p-3 text-xs space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-semibold">
                      <Sparkles className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                      Local Suggestion ({Math.round(aiSuggestions.categoryConfidence * 100)}%)
                    </span>
                    <Button type="button" size="sm" variant="outline" onClick={applyAiSuggestions}>
                      Apply
                    </Button>
                  </div>
                  <p className="text-muted-foreground">
                    Suggested: <strong>{aiSuggestions.suggestedCategory}</strong>
                    {aiSuggestions.suggestedExpirationDate
                      ? ` • Expiry: ${aiSuggestions.suggestedExpirationDate}`
                      : ""}
                  </p>
                </div>
              )}

              {aiEnabled && duplicateMatches.length > 0 && (
                <Alert variant="warning" title="Possible Duplicate Detected">
                  <div className="text-xs">
                    Matches existing file:{" "}
                    {duplicateMatches.map((m) => `"${m.title}" (${m.reason})`).join(", ")}
                  </div>
                </Alert>
              )}
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle className="text-base">2. Searchable Locker Metadata</CardTitle>
              <CardDescription>
                Metadata helps you organize and track expiry dates; the document file itself stays
                end-to-end encrypted.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5 sm:col-span-2">
                  <label htmlFor="upload-title" className="text-sm font-medium">
                    Document Title <span className="text-destructive">*</span>
                  </label>
                  <Input
                    id="upload-title"
                    placeholder="e.g., Passport - Pranav Gupta"
                    aria-invalid={Boolean(uploadForm.formState.errors.title)}
                    {...uploadForm.register("title")}
                  />
                  {uploadForm.formState.errors.title && (
                    <p className="text-xs text-rose-600 dark:text-rose-400">
                      {uploadForm.formState.errors.title.message}
                    </p>
                  )}
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="upload-category" className="text-sm font-medium">
                    Category <span className="text-destructive">*</span>
                  </label>
                  <Select id="upload-category" {...uploadForm.register("category")}>
                    {(categoriesQuery.data ?? []).map((cat) => (
                      <option key={cat.value} value={cat.value}>
                        {cat.label}
                      </option>
                    ))}
                  </Select>
                  {uploadForm.formState.errors.category && (
                    <p className="text-xs text-rose-600 dark:text-rose-400">
                      {uploadForm.formState.errors.category.message}
                    </p>
                  )}
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="upload-expiry" className="text-sm font-medium">
                    Expiration / Renewal Date
                  </label>
                  <Input id="upload-expiry" type="date" {...uploadForm.register("expirationDate")} />
                  {uploadForm.formState.errors.expirationDate && (
                    <p className="text-xs text-rose-600 dark:text-rose-400">
                      {uploadForm.formState.errors.expirationDate.message}
                    </p>
                  )}
                </div>

                <div className="space-y-1.5 sm:col-span-2">
                  <label htmlFor="upload-tags" className="text-sm font-medium">
                    Tags (comma-separated)
                  </label>
                  <Input
                    id="upload-tags"
                    placeholder="e.g., identity, travel, 2026"
                    {...uploadForm.register("tags")}
                  />
                  {uploadForm.formState.errors.tags && (
                    <p className="text-xs text-rose-600 dark:text-rose-400">
                      {uploadForm.formState.errors.tags.message}
                    </p>
                  )}
                </div>
              </div>

              <div className="rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground space-y-1">
                <p className="flex items-center gap-1.5 font-medium text-foreground">
                  {unlockedKey ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <AlertTriangle className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
                  )}
                  End-to-End Encryption Pipeline
                </p>
                <p>
                  Generates a unique 256-bit DEK → encrypts file via AES-256-GCM (FVENC01) → wraps
                  DEK with your ECDH P-256 public key → uploads ciphertext only.
                </p>
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
                <Link to="/documents" className={buttonVariants({ variant: "outline" })}>
                  Cancel
                </Link>
                <Button
                  type="submit"
                  disabled={uploadMutation.isPending || !unlockedKey || !selectedFile}
                >
                  <FileLock2 className="h-4 w-4" aria-hidden="true" />
                  {uploadMutation.isPending
                    ? "Encrypting & Uploading..."
                    : "Encrypt & Upload Document"}
                </Button>
              </div>
            </CardContent>
          </Card>
        </form>
      )}

      <DocumentPreviewPanel preview={preview} onClose={closePreview} />
    </div>
  );
}
