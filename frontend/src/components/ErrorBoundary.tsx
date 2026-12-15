import React, { Component, ErrorInfo, ReactNode } from "react";

interface ErrorBoundaryProps {
  children: ReactNode;
  fallback?: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error?: Error;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error("Error caught by boundary:", error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      if (this.props.fallback) {
        return this.props.fallback;
      }
      return (
        <div className="page error-page">
          <h2>Something went wrong</h2>
          <p>An error occurred while rendering this page.</p>
          {this.state.error && (
            <details style={{ marginTop: "16px" }}>
              <summary>Error details</summary>
              <pre style={{ fontFamily: "monospace", fontSize: "12px", overflow: "auto" }}>
                {this.state.error.message}
              </pre>
            </details>
          )}
          <div style={{ display: "flex", gap: "8px", marginTop: "16px" }}>
            <button
              className="btn"
              onClick={() => window.location.reload()}
            >
              Reload Page
            </button>
            <button
              className="btn btn-secondary"
              onClick={() => {
                this.setState({ hasError: false, error: undefined });
                window.location.hash = "#/dashboard";
              }}
            >
              Go Home
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
