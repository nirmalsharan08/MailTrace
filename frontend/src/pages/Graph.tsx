import cytoscape, { type Core, type ElementDefinition, type StylesheetJson } from "cytoscape";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import { getCampaigns, getGraph, getStats, type Campaign, type GraphNodeData, type GraphResponse, type Stats } from "../api/client";

const NODE_COLORS: Record<string, string> = {
  email: "#3b82f6",
  ip: "#10b981",
  domain: "#f59e0b",
  url: "#8b5cf6",
  asn: "#6366f1",
  hash: "#ec4899",
  campaign: "#14b8a6",
  unknown: "#64748b",
};

function getVerdictColor(verdict?: string): string | null {
  if (!verdict) return null;
  const lower = verdict.toLowerCase();
  if (lower.startsWith("legitimate")) return "#22c55e";
  if (lower.startsWith("suspicious")) return "#f59e0b";
  if (lower.startsWith("likely phishing")) return "#f97316";
  if (lower.startsWith("high-risk")) return "#ef4444";
  return null;
}

export function GraphPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();

  const [data, setData] = useState<GraphResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [campaignFilter, setCampaignFilter] = useState<string>(searchParams.get("campaign") || "");
  const [verdictFilter, setVerdictFilter] = useState<string>(searchParams.get("verdict") || "");
  const [selectedNode, setSelectedNode] = useState<GraphNodeData | null>(null);
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyInstanceRef = useRef<Core | null>(null);

  useEffect(() => {
    setLoading(true);
    setError(null);
    const params = campaignFilter ? { campaign: campaignFilter } : undefined;

    Promise.all([getGraph(params), getCampaigns(), getStats()])
      .then(([graphData, campaignsData, statsData]) => {
        setData(graphData);
        setCampaigns(campaignsData);
        setStats(statsData);
      })
      .catch((e) => {
        console.error("Failed to load graph:", e);
        setError("Failed to load graph data.");
      })
      .finally(() => setLoading(false));
  }, [campaignFilter]);

  const normalizedData = useMemo(() => {
    if (!data) return { nodes: [] as GraphNodeData[], edges: [] as any[] };
    const rawNodes = data.elements?.nodes || data.nodes || [];
    const rawEdges = data.elements?.edges || data.edges || [];
    const nodes = rawNodes.map((n: any) => (n.data ? n.data : n)) as GraphNodeData[];
    const edges = rawEdges.map((e: any) => (e.data ? e.data : e));
    return { nodes, edges };
  }, [data]);

  const { filteredNodes, filteredEdges } = useMemo(() => {
    if (!verdictFilter) {
      return { filteredNodes: normalizedData.nodes, filteredEdges: normalizedData.edges };
    }

    const matchingEmailIds = new Set(
      normalizedData.nodes
        .filter(
          (n) =>
            n.type === "email" &&
            n.verdict &&
            n.verdict.toLowerCase().includes(verdictFilter.toLowerCase())
        )
        .map((n) => n.id)
    );

    const edges = normalizedData.edges.filter(
      (e) => matchingEmailIds.has(e.source) || matchingEmailIds.has(e.target)
    );
    const connectedIds = new Set(matchingEmailIds);
    edges.forEach((e) => {
      connectedIds.add(e.source);
      connectedIds.add(e.target);
    });

    const nodes = normalizedData.nodes.filter((n) => connectedIds.has(n.id));
    return { filteredNodes: nodes, filteredEdges: edges };
  }, [normalizedData, verdictFilter]);

  const degreeMap = useMemo(() => {
    const counts = new Map<string, number>();
    for (const e of filteredEdges) {
      counts.set(e.source, (counts.get(e.source) || 0) + 1);
      counts.set(e.target, (counts.get(e.target) || 0) + 1);
    }
    return counts;
  }, [filteredEdges]);

  const cytoscapeElements: ElementDefinition[] = useMemo(() => {
    return [
      ...filteredNodes.map((node) => {
        const deg = degreeMap.get(node.id) ?? node.degree ?? 0;
        const size = node.size ?? Math.max(18, Math.min(48, 16 + deg * 4));
        return {
          data: {
            ...node,
            label: node.label || node.id,
            degree: deg,
            size,
          },
        };
      }),
      ...filteredEdges.map((edge, idx) => ({
        data: {
          id: `edge-${idx}-${edge.source}-${edge.target}`,
          ...edge,
        },
      })),
    ];
  }, [filteredNodes, filteredEdges, degreeMap]);

  const getNodeColor = useCallback((node: GraphNodeData): string => {
    if (node.type === "email") {
      return getVerdictColor(node.verdict) || NODE_COLORS.email;
    }
    return NODE_COLORS[node.type] || NODE_COLORS.unknown;
  }, []);

  useEffect(() => {
    if (!containerRef.current) return;

    const isLargeGraph = filteredNodes.length > 150 || filteredEdges.length > 250;

    const style: StylesheetJson = [
      {
        selector: "node",
        style: {
          width: "data(size)",
          height: "data(size)",
          "background-color": (ele: any) => getNodeColor(ele.data() as GraphNodeData),
          ...(isLargeGraph
            ? {}
            : {
                label: "data(label)",
                "font-size": "10px",
                "text-valign": "bottom",
                "text-margin-y": 4,
                color: "#e2e8f0",
                "text-outline-width": 2,
                "text-outline-color": "#0f172a",
              }),
        },
      },
      {
        selector: "node[type = 'domain']",
        style: { shape: "round-rectangle" },
      },
      {
        selector: "node[type = 'url']",
        style: { shape: "diamond" },
      },
      {
        selector: "edge",
        style: {
          width: 1.5,
          "line-color": "#475569",
          "target-arrow-color": "#475569",
          "target-arrow-shape": isLargeGraph ? "none" : "triangle",
          "curve-style": isLargeGraph ? "haystack" : "bezier",
          opacity: isLargeGraph ? 0.45 : 0.75,
        },
      },
      {
        selector: "node:selected",
        style: {
          "border-width": 3,
          "border-color": "#ffffff",
          label: "data(label)",
          "font-size": "11px",
          "text-valign": "bottom",
          "text-margin-y": 4,
          color: "#ffffff",
          "text-outline-width": 2,
          "text-outline-color": "#0f172a",
        },
      },
    ];

    const cy = cytoscape({
      container: containerRef.current,
      elements: cytoscapeElements,
      style,
      hideEdgesOnViewport: isLargeGraph,
      textureOnViewport: isLargeGraph,
      layout: isLargeGraph
        ? {
            name: "concentric",
            animate: false,
            padding: 30,
            fit: true,
            minNodeSpacing: 18,
          }
        : {
            name: "cose",
            animate: false,
            padding: 30,
            fit: true,
          },
    });

    cy.on("tap", "node", (event) => {
      const nodeData = event.target.data() as GraphNodeData;
      setSelectedNode(nodeData);
    });

    cy.on("tap", (event) => {
      if (event.target === cy) {
        setSelectedNode(null);
      }
    });

    cy.on("dbltap", "node", (event) => {
      const nodeData = event.target.data() as GraphNodeData;
      if (nodeData.type === "email") {
        const target = nodeData.sha256 || String(nodeData.email_id || "");
        if (target) navigate(`/email/${target}`);
      }
    });

    cyInstanceRef.current = cy;
    return () => {
      cy.destroy();
      cyInstanceRef.current = null;
    };
  }, [cytoscapeElements, getNodeColor, navigate]);

  const updateFilters = (nextCampaign: string, nextVerdict: string) => {
    setCampaignFilter(nextCampaign);
    setVerdictFilter(nextVerdict);
    const params: Record<string, string> = {};
    if (nextCampaign) params.campaign = nextCampaign;
    if (nextVerdict) params.verdict = nextVerdict;
    setSearchParams(params);
  };

  const resetLayout = () => {
    cyInstanceRef.current?.layout({ name: "cose", animate: true, animationDuration: 500, fit: true }).run();
  };

  const fitToView = () => {
    cyInstanceRef.current?.fit(undefined, 30);
  };

  if (loading) {
    return (
      <div className="page graph-page">
        <h2>IOC Graph Explorer</h2>
        <div className="loading">Loading graph...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="page graph-page">
        <h2>IOC Graph Explorer</h2>
        <div className="error-alert">{error}</div>
      </div>
    );
  }

  return (
    <div className="page graph-page">
      <h2>IOC Graph Explorer</h2>

      <div className="graph-filters">
        <div className="filter-group">
          <label htmlFor="campaign-filter">Campaign:</label>
          <select
            id="campaign-filter"
            value={campaignFilter}
            onChange={(e) => updateFilters(e.target.value, verdictFilter)}
          >
            <option value="">All Campaigns</option>
            {campaigns.map((c) => (
              <option key={c.id} value={String(c.id)}>
                {c.name}
              </option>
            ))}
          </select>
        </div>

        <div className="filter-group">
          <label htmlFor="verdict-filter">Verdict:</label>
          <select
            id="verdict-filter"
            value={verdictFilter}
            onChange={(e) => updateFilters(campaignFilter, e.target.value)}
          >
            <option value="">All Verdicts</option>
            <option value="legitimate">Legitimate</option>
            <option value="suspicious">Suspicious</option>
            <option value="likely phishing">Likely Phishing</option>
            <option value="high-risk">High-Risk</option>
          </select>
        </div>

        {(campaignFilter || verdictFilter) && (
          <button onClick={() => updateFilters("", "")} className="clear-btn">
            Clear Filters
          </button>
        )}
      </div>

      <div className="graph-stats">
        {stats && <span>Total Emails: {stats.total_emails}</span>}
        <span>Visible Nodes: {filteredNodes.length}</span>
        <span>Visible Edges: {filteredEdges.length}</span>
        <span className="muted-text">Click a node for IOC details; double-click an email to open it.</span>
      </div>

      <div className="graph-controls">
        <button onClick={resetLayout}>Reset Layout</button>
        <button onClick={fitToView}>Fit to View</button>
      </div>

      <div className="graph-wrapper">
        <div ref={containerRef} className="graph-container" />

        <div className="graph-legend">
          <h4>Node Types</h4>
          {Object.entries(NODE_COLORS).map(([type, color]) => (
            <div key={type} className="legend-item">
              <span style={{ backgroundColor: color }} className="legend-dot" />
              <span>{type.charAt(0).toUpperCase() + type.slice(1)}</span>
            </div>
          ))}
        </div>
      </div>

      {selectedNode && (
        <div className="graph-sidebar open">
          <h3>Node Details</h3>
          <button className="close-btn" onClick={() => setSelectedNode(null)}>
            &times;
          </button>

          <div className="node-detail">
            <div className="node-header">
              <span
                className="node-type-badge"
                style={{ backgroundColor: getNodeColor(selectedNode) }}
              >
                {selectedNode.type}
              </span>
            </div>

            <div className="node-field">
              <strong>ID:</strong>
              <code className="node-value">{selectedNode.id}</code>
            </div>

            <div className="node-field">
              <strong>Value / Label:</strong>
              <span className="break-all">{selectedNode.full_value || selectedNode.label}</span>
            </div>

            {selectedNode.risk !== undefined && selectedNode.risk !== "indicator" && (
              <div className="node-field">
                <strong>Risk Score:</strong>
                <span>{selectedNode.risk}</span>
              </div>
            )}

            {selectedNode.verdict && (
              <div className="node-field">
                <strong>Verdict:</strong>
                <span>{selectedNode.verdict}</span>
              </div>
            )}

            <div className="node-field">
              <strong>Degree:</strong>
              <span>{degreeMap.get(selectedNode.id) ?? selectedNode.degree ?? 0}</span>
            </div>

            {selectedNode.type === "email" && (selectedNode.sha256 || selectedNode.email_id) && (
              <button
                className="btn"
                style={{ width: "100%", marginTop: "12px" }}
                onClick={() => navigate(`/email/${selectedNode.sha256 || selectedNode.email_id}`)}
              >
                Open Email Detail
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
