import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { type AnalysisResponse } from "../api/client";
import { FileUpload } from "../components/FileUpload";

export function AnalyzePage() {
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  const handleUploadSuccess = (result: AnalysisResponse) => {
    setError(null);
    navigate(`/email/${result.sha256}`, { state: { result } });
  };

  const handleUploadError = (err: Error) => {
    setError(err.message);
  };

  return (
    <div className="page analyze-page">
      <h2>Analyze Email</h2>
      <p className="page-description">
        Upload an email file (.eml) or paste raw email source to inspect headers, authentication,
        origin trace, domain intelligence, URLs, attachments, and content risk.
      </p>

      {error && <div className="error-alert">{error}</div>}

      <FileUpload
        onUploadSuccess={handleUploadSuccess}
        onUploadError={handleUploadError}
      />
    </div>
  );
}
