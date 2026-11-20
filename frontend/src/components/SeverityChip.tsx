import type { Severity } from "../types";

interface SeverityChipProps {
  severity: Severity;
  label: string;
}

const SEVERITY_COLORS: Record<Severity, string> = {
  info: "#3b82f6",
  low: "#10b981",
  med: "#f59e0b",
  high: "#ef4444",
};

export function SeverityChip({ severity, label }: SeverityChipProps) {
  const color = SEVERITY_COLORS[severity] || "#64748b";
  return (
    <span className="severity-chip" style={{ backgroundColor: color }}>
      {label}
    </span>
  );
}