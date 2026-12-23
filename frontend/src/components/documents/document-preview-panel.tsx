import { Eye, Sparkles, X } from "lucide-react";
import { useEffect } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { LocalDocumentSummary } from "@/lib/ai/intelligence";

export interface DocumentPreviewState {
  title: string;
  mimeType: string;
  objectUrl: string;
  sourceLabel: string;
  summary?: LocalDocumentSummary | null;
}

interface DocumentPreviewPanelProps {
  preview: DocumentPreviewState | null;
  onClose: () => void;
}

export function DocumentPreviewPanel({ preview, onClose }: DocumentPreviewPanelProps) {
  useEffect(() => {
    if (!preview) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [preview, onClose]);

  if (!preview) {
    return null;
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Preview: ${preview.title}`}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
    >
      <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-lg border border-border bg-card shadow-xl">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
          <div className="flex min-w-0 items-center gap-2">
            <Eye className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <h2 className="truncate text-sm font-semibold">{preview.title}</h2>
            <Badge variant="secondary">{preview.sourceLabel}</Badge>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onClose}
            aria-label="Close preview"
          >
            <X className="h-4 w-4" aria-hidden="true" />
            Close
          </Button>
        </div>

        <div className="flex-1 overflow-auto bg-muted/30 p-4 space-y-3">
          {preview.summary && (
            <div className="rounded-md border border-primary/25 bg-primary/5 p-3 text-xs space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-foreground">
                  <Sparkles className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                  On-Device Summary
                </span>
                <span className="text-muted-foreground">{preview.summary.privacyNote}</span>
              </div>
              <ul className="list-disc pl-4 space-y-0.5 text-foreground/90">
                {preview.summary.bullets.map((bullet, idx) => (
                  <li key={idx}>{bullet}</li>
                ))}
              </ul>
              {preview.summary.detectedDates.length > 0 && (
                <p className="text-muted-foreground">
                  Detected dates: {preview.summary.detectedDates.join(", ")}
                </p>
              )}
            </div>
          )}
          {preview.mimeType === "application/pdf" ? (
            <iframe
              src={preview.objectUrl}
              title={preview.title}
              className="h-[72vh] w-full rounded-md border border-border bg-white"
            />
          ) : (
            <img
              src={preview.objectUrl}
              alt={preview.title}
              className="mx-auto max-h-[72vh] rounded-md border border-border object-contain"
            />
          )}
        </div>
      </div>
    </div>
  );
}
