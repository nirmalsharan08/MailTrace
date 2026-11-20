import { useState, useCallback } from "react";
import { analyzeEmail, type AnalysisResponse, SAMPLE_EMAILS } from "../api/client";

interface FileUploadProps {
  onUploadSuccess: (result: AnalysisResponse) => void;
  onUploadError: (error: Error) => void;
}

export function FileUpload({ onUploadSuccess, onUploadError }: FileUploadProps) {
  const [isUploading, setIsUploading] = useState(false);
  const [uploadedFile, setUploadedFile] = useState<File | null>(null);
  const [selectedSample, setSelectedSample] = useState<string>("");
  const [dragOver, setDragOver] = useState(false);

  const handleFile = useCallback(async (file: File) => {
    setIsUploading(true);
    try {
      const result = await analyzeEmail({ file });
      onUploadSuccess(result);
    } catch (e) {
      onUploadError(e instanceof Error ? e : new Error("Upload failed"));
    } finally {
      setIsUploading(false);
    }
  }, [onUploadSuccess, onUploadError]);

  const handleDrop = useCallback(
    (e: React.DragEvent<HTMLDivElement>) => {
      e.preventDefault();
      setDragOver(false);
      const file = e.dataTransfer.files[0];
      if (file && file.name.endsWith(".eml")) {
        setUploadedFile(file);
        handleFile(file);
      }
    },
    [handleFile]
  );

  const handleSampleUpload = useCallback(async () => {
    if (!selectedSample) return;
    setIsUploading(true);
    try {
      const response = await fetch(`/api/samples/${selectedSample}`);
      const blob = await response.blob();
      const file = new File([blob], selectedSample, { type: "message/rfc822" });
      const result = await analyzeEmail({ file });
      onUploadSuccess(result);
    } catch (e) {
      onUploadError(e instanceof Error ? e : new Error("Sample upload failed"));
    } finally {
      setIsUploading(false);
    }
  }, [selectedSample, onUploadSuccess, onUploadError]);

  const handleFileInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file && file.name.endsWith(".eml")) {
      setUploadedFile(file);
      handleFile(file);
    }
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
            <span>Analyzing email... {uploadedFile?.name}</span>
          </div>
        ) : (
          <div className="drop-content">
            <div className="drop-icon">📧</div>
            <h4>Drag & drop an .eml file here</h4>
            <p>or</p>
            <label className="file-input-label">
              Choose file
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
        <label>Or try a sample:</label>
        <select
          value={selectedSample}
          onChange={(e) => setSelectedSample(e.target.value)}
          disabled={isUploading}
        >
          <option value="">-- Select a sample email --</option>
          {SAMPLE_EMAILS.map((sample) => (
            <option key={sample.value} value={sample.value}>
              {sample.label}
            </option>
          ))}
        </select>
        <button onClick={handleSampleUpload} disabled={!selectedSample || isUploading}>
          Load Sample
        </button>
      </div>
    </div>
  );
}