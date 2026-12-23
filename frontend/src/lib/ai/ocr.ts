/**
 * Strictly on-device browser text & OCR extraction utilities.
 * Never sends document bytes to the backend or any external AI/OCR service.
 */

export interface LocalOcrResult {
  text: string;
  method: "pdf-local-stream" | "browser-text-detector" | "filename-only";
  wordCount: number;
}

const latinDecoder = new TextDecoder("latin1");

function decodePdfLiteralStrings(content: string): string[] {
  const chunks: string[] = [];
  // Extract PDF literal text operators `(text) Tj` and TJ string segments
  const literalRegex = /\(([^()\\]*(?:\\.[^()\\]*)*)\)/g;
  let match: RegExpExecArray | null = literalRegex.exec(content);
  while (match !== null) {
    const raw = match[1]
      .replace(/\\n/g, " ")
      .replace(/\\r/g, " ")
      .replace(/\\t/g, " ")
      .replace(/\\\(/g, "(")
      .replace(/\\\)/g, ")")
      .replace(/\\\\/g, "\\");
    const printable = raw.replace(/[^\x20-\x7E\u00A0-\u024F]/g, " ").trim();
    if (printable.length >= 2) {
      chunks.push(printable);
    }
    match = literalRegex.exec(content);
  }
  return chunks;
}

async function tryInflateStream(bytes: Uint8Array): Promise<string> {
  if (typeof DecompressionStream === "undefined") {
    return "";
  }
  try {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const stream = new Blob([copy.buffer]).stream().pipeThrough(new DecompressionStream("deflate"));
    const inflated = await new Response(stream).arrayBuffer();
    return latinDecoder.decode(new Uint8Array(inflated));
  } catch {
    return "";
  }
}

/**
 * Extract readable text strings directly from a PDF file in browser memory.
 * Handles both plain text operators and FlateDecode streams via Web DecompressionStream.
 */
export async function extractTextFromPdfBytes(pdfBytes: Uint8Array): Promise<string> {
  const rawLatin = latinDecoder.decode(pdfBytes);
  const collected: string[] = [];

  // 1. Scan uncompressed BT..ET text blocks & document info strings
  collected.push(...decodePdfLiteralStrings(rawLatin));

  // 2. Attempt native browser zlib inflation on PDF streams
  let searchOffset = 0;
  let streamLimit = 0;
  while (streamLimit < 16) {
    const startMarker = rawLatin.indexOf("stream", searchOffset);
    if (startMarker === -1) break;
    let bodyStart = startMarker + 6;
    if (rawLatin[bodyStart] === "\r" && rawLatin[bodyStart + 1] === "\n") {
      bodyStart += 2;
    } else if (rawLatin[bodyStart] === "\n") {
      bodyStart += 1;
    }
    const endMarker = rawLatin.indexOf("endstream", bodyStart);
    if (endMarker === -1) break;

    if (endMarker > bodyStart && endMarker - bodyStart <= 1_000_000) {
      const slice = pdfBytes.slice(bodyStart, endMarker);
      const inflatedText = await tryInflateStream(slice);
      if (inflatedText) {
        collected.push(...decodePdfLiteralStrings(inflatedText));
      }
    }
    searchOffset = endMarker + 9;
    streamLimit += 1;
  }

  return collected.join(" ").replace(/\s+/g, " ").trim();
}

interface NativeTextDetector {
  detect(source: ImageBitmap): Promise<Array<{ rawValue?: string }>>;
}

/**
 * Run local OCR on an image only when the browser natively supports Shape Detection
 * (`window.TextDetector`), without transferring image bytes off-device.
 */
export async function extractTextFromImageLocally(
  blob: Blob,
): Promise<{ text: string; usedDetector: boolean }> {
  const detectorCtor = (globalThis as unknown as { TextDetector?: new () => NativeTextDetector })
    .TextDetector;
  if (!detectorCtor || typeof createImageBitmap !== "function") {
    return { text: "", usedDetector: false };
  }

  let bitmap: ImageBitmap | null = null;
  try {
    bitmap = await createImageBitmap(blob);
    const detector = new detectorCtor();
    const detections = await detector.detect(bitmap);
    const text = detections
      .map((item) => (item.rawValue ?? "").trim())
      .filter(Boolean)
      .join(" ")
      .trim();
    return { text, usedDetector: true };
  } catch {
    return { text: "", usedDetector: false };
  } finally {
    bitmap?.close();
  }
}

export async function extractLocalDocumentText(params: {
  fileName: string;
  mimeType: string;
  bytes: Uint8Array;
}): Promise<LocalOcrResult> {
  let extracted = "";
  let method: LocalOcrResult["method"] = "filename-only";

  if (params.mimeType === "application/pdf") {
    extracted = await extractTextFromPdfBytes(params.bytes);
    if (extracted.length > 0) {
      method = "pdf-local-stream";
    }
  } else if (params.mimeType === "image/jpeg" || params.mimeType === "image/png") {
    const copy = new Uint8Array(params.bytes.byteLength);
    copy.set(params.bytes);
    const imgResult = await extractTextFromImageLocally(
      new Blob([copy.buffer], { type: params.mimeType }),
    );
    if (imgResult.usedDetector && imgResult.text.length > 0) {
      extracted = imgResult.text;
      method = "browser-text-detector";
    }
  }

  const combined = extracted || params.fileName.replace(/[_.-]+/g, " ");
  const wordCount = combined ? combined.split(/\s+/).filter(Boolean).length : 0;
  return {
    text: extracted,
    method,
    wordCount,
  };
}
