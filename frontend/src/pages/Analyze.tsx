import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { FileUpload } from "../components/FileUpload";
import { type AnalysisResponse } from "../api/client";

export function AnalyzePage() {
  const [isProcessing, setIsProcessing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  const handleUploadSuccess = (result: AnalysisResponse) => {
    navigate(`/email/${result.sha256}`, { state: { result } });
  };

  const handleUploadError = (error: Error) => {
    setError(error.message);
    setIsProcessing(false);
  };

  return (
    <div className="page analyze-page">
      <h2>Analyze Email</h2>
      <p className="page-description">
        Upload an email file (.eml) to analyze for phishing, spoofing, and other threats.
      </p>

      {error && <div className="error-alert">{error}</div>}

      <FileUpload
        onUploadSuccess={handleUploadSuccess}
        onUploadError={handleUploadError}
      />
    </div>
  );
}