import type { Signal } from "../types";
import { SeverityChip } from "./SeverityChip";

interface SignalsListProps {
  signals: Signal[];
  maxDisplayed?: number;
}

export function SignalsList({ signals, maxDisplayed = 5 }: SignalsListProps) {
  const displayed = signals.slice(0, maxDisplayed);
  const hasMore = signals.length > maxDisplayed;

  return (
    <div className="signals-list">
      <h4>Why Flagged</h4>
      <ul className="signals">
        {displayed.map((sig, i) => (
          <li key={i} className="signal-item">
            <SeverityChip severity={sig.severity} label={sig.severity.toUpperCase()} />
            <span className="signal-evidence">{sig.evidence}</span>
          </li>
        ))}
      </ul>
      {hasMore && (
        <p className="signals-more">
          +{signals.length - maxDisplayed} more signals
        </p>
      )}
    </div>
  );
}