import { useEffect, useState, useRef } from "react";
import { getGraph } from "../api/client";
import { type GraphResponse, type GraphNode, type GraphEdge } from "../types";

export function GraphPage() {
  const [data, setData] = useState<GraphResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const cyRef = useRef<any>(null);

  useEffect(() => {
    getGraph().then((result) => {
      setData(result);
      setLoading(false);
    }).catch((e) => {
      console.error("Failed to load graph:", e);
      setLoading(false);
    });
  }, []);

  // Node color by type
  const getNodeColor = (type: string) => {
    const colors: Record<string, string> = {
      email: "#3b82f6",
      ip: "#10b981",
      domain: "#f59e0b",
      url: "#8b5cf6",
    };
    return colors[type] || "#64748b";
  };

  // Size by degree
  const getNodeSize = (id: string) => {
    if (!data) return 10;
    const degree = data.elements.edges.filter((e: GraphEdge) =>
      e.source === id || e.target === id
    ).length;
    return Math.max(10, Math.min(30, degree * 3 + 8));
  };

  return (
    <div className="page graph-page">
      <h2>IOC Graph</h2>
      {loading ? (
        <div className="loading">Loading graph...</div>
      ) : data ? (
        <div className="graph-container" ref={cyRef}>
          <div className="graph-controls">
            <button onClick={() => console.log('Reset layout')}>Reset Layout</button>
            <button onClick={() => console.log('Fit to view')}>Fit to View</button>
          </div>
          <div className="graph-legend">
            <h4>Node Types</h4>
            {Object.entries({
              email: "📧 Email",
              ip: "🌐 IP",
              domain: "🌐 Domain",
              url: "🔗 URL",
            }).map(([type, label]) => (
              <div key={type} className="legend-item" style={{ color: getNodeColor(type) }}>
                <span style={{ backgroundColor: getNodeColor(type) }} className="legend-dot" />
                {label}
              </div>
            ))}
          </div>
          {/* Graph would render here with cytoscape.js */}
          <div className="graph-placeholder">
            <p>Graph visualization placeholder</p>
            <p>Nodes: {data.elements.nodes.length} | Edges: {data.elements.edges.length}</p>
          </div>
        </div>
      ) : (
        <p>No data to display.</p>
      )}
    </div>
  );
}