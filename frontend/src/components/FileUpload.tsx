import { useCallback, useEffect, useState } from "react";
import { analyzeEmail, getSamples, SAMPLE_EMAILS, type AnalysisResponse } from "../api/client";

interface FileUploadProps {
  onUploadSuccess: (result: AnalysisResponse) => void;
  onUploadError: (error: Error) => void;
}

export function FileUpload({ onUploadSuccess, onUploadError }: FileUploadProps) {
  const [isUploading, setIsUploading] = useState(false);
  const [uploadedFile, setUploadedFile] = useState<File | null>(null);
  const [selectedSample, setSelectedSample] = useState<string>("");
  const [samples, setSamples] = useState(SAMPLE_EMAILS);
  const [rawText, setRawText] = useState("");
  const [showRawInput, setShowRawInput] = useState(false);
  const [dragOver, setDragOver] = useState(false);

  useEffect(() => {
    getSamples()
      .then((list) => {
        if (list.length > 0) setSamples(list);
      })
      .catch(() => {
        // Keep static fallback list if /api/samples is unavailable
      });
  }, []);

  const handleFile = useCallback(
    async (file: File) => {
      setIsUploading(true);
      try {
        const result = await analyzeEmail({ file });
        onUploadSuccess(result);
      } catch (e) {
        onUploadError(e instanceof Error ? e : new Error("Upload failed"));
      } finally {
        setIsUploading(false);
      }
    },
    [onUploadSuccess, onUploadError]
  );

  const handleDrop = useCallback(
    (e: React.DragEvent<HTMLDivElement>) => {
      e.preventDefault();
      setDragOver(false);
      const file = e.dataTransfer.files[0];
      if (!file) return;
      if (!file.name.toLowerCase().endsWith(".eml")) {
        onUploadError(new Error("Please drop a valid .eml file."));
        return;
      }
      setUploadedFile(file);
      handleFile(file);
    },
    [handleFile, onUploadError]
  );

  const handleSampleUpload = useCallback(async () => {
    if (!selectedSample) return;
    setIsUploading(true);
    try {
      const response = await fetch(`/api/samples/${encodeURIComponent(selectedSample)}`);
      if (!response.ok) {
        throw new Error(`Failed to fetch sample (${response.status})`);
      }
      const blob = await response.blob();
      const file = new File([blob], selectedSample, { type: "message/rfc822" });
      setUploadedFile(file);
      const result = await analyzeEmail({ file });
      onUploadSuccess(result);
    } catch (e) {
      onUploadError(e instanceof Error ? e : new Error("Sample upload failed"));
    } finally {
      setIsUploading(false);
    }
  }, [selectedSample, onUploadSuccess, onUploadError]);

  const handleRawAnalyze = useCallback(async () => {
    if (!rawText.trim()) return;
    setIsUploading(true);
    try {
      const result = await analyzeEmail({ raw_content: rawText, filename: "pasted.eml" });
      onUploadSuccess(result);
    } catch (e) {
      onUploadError(e instanceof Error ? e : new Error("Raw email analysis failed"));
    } finally {
      setIsUploading(false);
    }
  }, [rawText, onUploadSuccess, onUploadError]);

  const handleFileInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".eml")) {
      onUploadError(new Error("Please choose a valid .eml file."));
      return;
    }
    setUploadedFile(file);
    handleFile(file);
  };

  return (
    <div className="file-upload">
      <div
        className={`drop-zone ${dragOver ? "drag-over" : ""} ${isUploading ? "uploading" : ""}`}
        onDrop={handleDrop}
        onDragOver={(e) => {
          e.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
      >
        {isUploading ? (
          <div className="upload-status">
            <span className="spinner" />
            <span>Analyzing email{uploadedFile ? `: ${uploadedFile.name}` : "..."}</span>
          </div>
        ) : (
          <div className="drop-content">
            <h4>Drag and drop an .eml file here</h4>
            <p className="muted-text">Raw RFC-5322 email files are hashed (SHA-256) and stored read-only.</p>
            <label className="file-input-label">
              Choose .eml File
              <input
                type="file"
                accept=".eml"
                onChange={handleFileInput}
                style={{ display: "none" }}
              />
            </label>
          </div>
        )}
      </div>

      <div className="sample-selector">
        <label htmlFor="sample-select">Try a sample:</label>
        <select
          id="sample-select"
          value={selectedSample}
          onChange={(e) => setSelectedSample(e.target.value)}
          disabled={isUploading}
        >
          <option value="">-- Select a sample email --</option>
          {samples.map((sample) => (
            <option key={sample.value} value={sample.value}>
              {sample.label}
            </option>
          ))}
        </select>
        <button onClick={handleSampleUpload} disabled={!selectedSample || isUploading}>
          Load &amp; Analyze Sample
        </button>
        <button
          type="button"
          className="btn-secondary"
          onClick={() => setShowRawInput((v) => !v)}
          disabled={isUploading}
        >
          {showRawInput ? "Hide Raw Input" : "Paste Raw Headers/Body"}
        </button>
      </div>

      {showRawInput && (
        <div className="details-section">
          <h3>Paste Raw Email (.eml)</h3>
          <textarea
            className="raw-email-textarea"
            rows={10}
            placeholder={"From: sender@example.com\nTo: recipient@example.com\nSubject: Test\n\nBody..."}
            value={rawText}
            onChange={(e) => setRawText(e.target.value)}
            disabled={isUploading}
          />
          <div style={{ marginTop: "12px" }}>
            <button
              className="btn"
              onClick={handleRawAnalyze}
              disabled={!rawText.trim() || isUploading}
            >
              Analyze Pasted Email
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
