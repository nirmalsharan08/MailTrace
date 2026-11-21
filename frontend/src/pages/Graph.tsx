import { useEffect, useState, useRef, useCallback, useMemo } from "react";
import { useNavigate } from "react-router-dom";
import cytoscape from "cytoscape";
import type { ElementDefinition, NodeDefinition, EdgeDefinition, StylesheetJson } from "cytoscape";

import { getGraph, getCampaigns, getStats, type GraphResponse } from "../api/client";

interface GraphNode {
  id: string;
  type: string;
  risk: number;
  label: string;
  verdict?: string;
  [key: string]: unknown;
}

interface GraphEdge {
  source: string;
  target: string;
  relation?: string;
  type?: string;
  [key: string]: unknown;
}

interface SelectedNode {
  node: GraphNode | null;
  position: { x: number; y: number } | null;
}

// Node type colors per requirements
const NODE_COLORS: Record<string, string> = {
  email: "#3b82f6",        // Blue
  ip: "#10b981",           // Green
  domain: "#f59e0b",       // Yellow/Amber
  url: "#8b5cf6",          // Purple
  asn: "#6366f1",          // Indigo
  hash: "#ec4899",         // Pink
  campaign: "#14b8a6",     // Teal
  unknown: "#64748b",      // Gray
};

// Verdict color mapping
const VERDICT_COLORS: Record<string, string> = {
  "legitimate": "#22c55e",
  "suspicious": "#f59e0b",
  "likely phishing": "#f97316",
  "high-risk": "#ef4444",
  "phishing": "#ef4444",
  "bec": "#f97316",
  "spoofed": "#f59e0b",
  "impersonation": "#f97316",
  "malware-delivery": "#ef4444",
  "compromised-account": "#f97316",
};

export function GraphPage() {
  const [data, setData] = useState<GraphResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [campaignFilter, setCampaignFilter] = useState<string | null>(null);
  const [verdictFilter, setVerdictFilter] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<SelectedNode>({ node: null, position: null });
  const [campaigns, setCampaigns] = useState<Array<{id: number | string; name: string; email_count?: number}>>([]);
  const [stats, setStats] = useState<any>(null);

  const cyRef = useRef<any>(null);
  const navigate = useNavigate();

  // Get filters from URL params
  useEffect(() => {
    const hash = window.location.hash;
    if (hash.includes('?')) {
      const params = new URLSearchParams(hash.split('?')[1]);
      const campaign = params.get('campaign');
      const verdict = params.get('verdict');
      if (campaign) setCampaignFilter(campaign);
      if (verdict) setVerdictFilter(verdict);
    }
  }, []);

  // Fetch data
  useEffect(() => {
    const fetchData = async () => {
      setLoading(true);
      setError(null);

      try {
        // Build params for filtering
        const params: { campaign?: string } = {};
        if (campaignFilter) params.campaign = campaignFilter;

        const [graphData, campaignsData, statsData] = await Promise.all([
          getGraph(params),
          getCampaigns(),
          getStats()
        ]);

        setData(graphData);
        setCampaigns(campaignsData);
        setStats(statsData);
      } catch (e) {
        console.error("Failed to load graph:", e);
        setError("Failed to load graph data");
      } finally {
        setLoading(false);
      }
    };

    fetchData();
  }, [campaignFilter]);

  // Normalize data format - handle both {elements: {nodes, edges}} and {nodes, edges}
  const normalizedData = useMemo(() => {
    if (!data) return null;

    const nodes = data.elements?.nodes || data.nodes || [];
    const edges = data.elements?.edges || data.edges || [];

    return { nodes, edges };
  }, [data]);

  // Get node color based on type and verdict
  const getNodeColor = useCallback((node: GraphNode): string => {
    if (node.type === "campaign") return NODE_COLORS.campaign || "#14b8a6";
    if (node.verdict && VERDICT_COLORS[node.verdict as keyof typeof VERDICT_COLORS]) {
      return VERDICT_COLORS[node.verdict as keyof typeof VERDICT_COLORS];
    }
    return NODE_COLORS[node.type] || NODE_COLORS.unknown;
  }, []);

  // Calculate degree for node sizing
  const getNodeDegree = useCallback((nodeId: string, edges: GraphEdge[]): number => {
    if (!edges) return 0;
    return edges.filter(e => e.source === nodeId || e.target === nodeId).length;
  }, []);

  // Convert to cytoscape elements format
  const cytoscapeElements = useMemo((): ElementDefinition[] => {
    const nodesForStyle = normalizedData?.nodes || [];
    const edgesForStyle = normalizedData?.edges || [];

    const elements: ElementDefinition[] = [];

    // Add nodes with proper data structure
    nodesForStyle.forEach((node: GraphNode) => {
      const { id, type, risk, label, verdict, ...rest } = node;
      elements.push({
        data: {
          id,
          label: label || id,
          type,
          risk,
          verdict,
          ...rest
        }
      } as NodeDefinition);
    });

    // Add edges
    edgesForStyle.forEach((edge: GraphEdge) => {
      const { source, target, type, ...rest } = edge;
      elements.push({
        data: {
          source,
          target,
          type,
          ...rest
        }
      } as EdgeDefinition);
    });

    return elements;
  }, [normalizedData]);

  // Cytoscape style function
  const getGraphStyle = (): StylesheetJson => {
    const edgesForStyle = normalizedData?.edges || [];

    return [
      {
        selector: "node",
        style: {
          "width": () => Math.max(15, Math.min(35, 10 + getNodeDegree('', edgesForStyle) * 3)),
          "height": () => Math.max(15, Math.min(35, 10 + getNodeDegree('', edgesForStyle) * 3)),
          "background-color": (node: any) => getNodeColor(node.data() as GraphNode),
          "label": "data(label)",
          "font-size": "10px",
          "text-valign": "center",
          "color": "#ffffff",
          "text-outline-width": 2,
          "text-outline-color": "#000000",
          "shape": "ellipse",
        }
      },
      {
        selector: "edge",
        style: {
          "width": 1,
          "line-color": "#64748b",
          "target-arrow-color": "#64748b",
          "target-arrow-shape": "triangle",
          "curve-style": "bezier",
          "opacity": 0.6,
        }
      },
      {
        selector: ".selected",
        style: {
          "border-width": 3,
          "border-color": "#ffffff",
          "shadow-color": (node: any) => getNodeColor(node.data() as GraphNode),
          "shadow-opacity": 0.8,
          "shadow-width": 8,
          "shadow-x": 0,
          "shadow-y": 0,
        }
      },
      {
        selector: "node[type = 'email']",
        style: {
          "shape": "ellipse",
        }
      },
      {
        selector: "node[type = 'domain']",
        style: {
          "shape": "round-rectangle",
        }
      },
      {
        selector: "node[type = 'ip']",
        style: {
          "shape": "ellipse",
        }
      },
      {
        selector: "node[type = 'url']",
        style: {
          "shape": "rectangle",
        }
      },
      {
        selector: "node[type = 'campaign']",
        style: {
          "shape": "polygon",
          "polygon-points": "1,1 0.5,0 0,1 1,1",
        }
      },
    ] as StylesheetJson;
  };

  // Initialize Cytoscape
  useEffect(() => {
    if (!normalizedData) return;

    const nodes = normalizedData.nodes || [];
    const edges = normalizedData.edges || [];

    if (!cyRef.current) return;

    const cy = cytoscape({
      container: cyRef.current,
      elements: cytoscapeElements,
      style: getGraphStyle(),
      layout: {
        name: "cose",
        animate: true,
        animationDuration: 1000,
        padding: 20,
        fit: true,
      },
      zoom: 1,
      pan: { x: 0, y: 0 },
    });

    // Select initially
    cy.nodes().unselect();

    // Node double-click handler for navigation
    cy.on("dbltap", "node", (event: any) => {
      const node = event.target;
      const nodeData = node.data() as GraphNode;
      if (nodeData.type === 'email') {
        // Extract from node id (format: email:{sha256_first_8}) or email-{id}
        const id = nodeData.id.replace('email:', '').replace('email-', '');
        navigate(`#/email/${id}`);
      }
    });

    // Cleanup on unmount or data change
    return () => {
      if (cyRef.current) {
        cy.destroy();
      }
    };
  }, [normalizedData, cytoscapeElements, navigate]);

  // Calculate degree based on current data
  const getDegreeForSelectedNode = useCallback((nodeId: string): number => {
    const edges = normalizedData?.edges || [];
    return getNodeDegree(nodeId, edges);
  }, [normalizedData, getNodeDegree]);

  // Get trace hops from combined data
  // Filter data based on current filters
  const filteredNodes = useMemo(() => {
    const nodes = normalizedData?.nodes || [];
    if (!verdictFilter) return nodes;

    return nodes.filter((node: GraphNode) => {
      if (node.verdict && !node.verdict.toString().includes(verdictFilter)) {
        return false;
      }
      return true;
    });
  }, [normalizedData, verdictFilter]);

  const filteredEdges = useMemo(() => {
    const edges = normalizedData?.edges || [];
    const nodes = normalizedData?.nodes || [];

    if (!verdictFilter) return edges;

    // Include edge only if both source and target nodes pass the filter
    return edges.filter((edge: GraphEdge) => {
      const sourceNode = nodes.find((n: GraphNode) => n.id === edge.source);
      const targetNode = nodes.find((n: GraphNode) => n.id === edge.target);

      const sourcePasses = !sourceNode?.verdict ||
        sourceNode.verdict.toString().includes(verdictFilter);
      const targetPasses = !targetNode?.verdict ||
        targetNode.verdict.toString().includes(verdictFilter);

      return sourcePasses && targetPasses;
    });
  }, [normalizedData, verdictFilter]);

  // Update filters via URL
  const updateUrlFilters = (campaign: string | null, verdict: string | null) => {
    const params = new URLSearchParams();
    if (campaign) params.set('campaign', campaign);
    if (verdict) params.set('verdict', verdict);

    const hash = params.toString();
    window.location.hash = hash ? `#/graph?${hash}` : '#/graph';
  };

  // Clear filters
  const clearFilters = () => {
    setCampaignFilter(null);
    setVerdictFilter(null);
    window.location.hash = '#/graph';
  };

  // Layout controls
  const resetLayout = () => {
    if (cyRef.current) {
      cyRef.current.layout({ name: "cose", animate: true, fit: true });
    }
  };

  const fitToView = () => {
    if (cyRef.current) {
      cyRef.current.fit();
    }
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

  if (!normalizedData) {
    return (
      <div className="page graph-page">
        <h2>IOC Graph Explorer</h2>
        <p>No data to display.</p>
      </div>
    );
  }

  const totalNodes = normalizedData.nodes?.length || 0;
  const totalEdges = normalizedData.edges?.length || 0;

  return (
    <div className="page graph-page">
      <h2>IOC Graph Explorer</h2>

      {/* Filters */}
      <div className="graph-filters">
        <div className="filter-group">
          <label htmlFor="campaign-filter">Campaign:</label>
          <select
            id="campaign-filter"
            value={campaignFilter || ""}
            onChange={(e) => {
              const val = e.target.value || null;
              setCampaignFilter(val);
              updateUrlFilters(val, verdictFilter);
            }}
          >
            <option value="">All Campaigns</option>
            {campaigns.map(c => (
              <option key={c.id} value={c.id}>{c.name}</option>
            ))}
          </select>
        </div>

        <div className="filter-group">
          <label htmlFor="verdict-filter">Verdict:</label>
          <select
            id="verdict-filter"
            value={verdictFilter || ""}
            onChange={(e) => {
              const val = e.target.value || null;
              setVerdictFilter(val);
              updateUrlFilters(campaignFilter, val);
            }}
          >
            <option value="">All Verdicts</option>
            <option value="legitimate">Legitimate</option>
            <option value="suspicious">Suspicious</option>
            <option value="phishing">Phishing</option>
            <option value="high-risk">High-Risk</option>
          </select>
        </div>

        {(campaignFilter || verdictFilter) && (
          <button onClick={clearFilters} className="clear-btn">Clear Filters</button>
        )}
      </div>

      {/* Stats Summary */}
      {stats && (
        <div className="graph-stats">
          <span>Total Emails: {stats.total_emails}</span>
          <span>Nodes: {totalNodes}</span>
          <span>Edges: {totalEdges}</span>
        </div>
      )}

      {/* Graph Controls */}
      <div className="graph-controls">
        <button onClick={resetLayout}>Reset Layout</button>
        <button onClick={fitToView}>Fit to View</button>
      </div>

      {/* Graph Container */}
      <div ref={cyRef} className="graph-container" />

      {/* Side Panel - Node Details */}
      {selectedNode.node && (
        <div className="graph-sidebar open">
          <h3>Node Details</h3>
          <button className="close-btn" onClick={() => setSelectedNode({ node: null, position: null })}>×</button>

          <div className="node-detail">
            <div className="node-header">
              <span
                className="node-type-badge"
                style={{ backgroundColor: getNodeColor(selectedNode.node) }}
              >
                {selectedNode.node.type}
              </span>
            </div>

            <div className="node-field">
              <strong>ID:</strong>
              <code className="node-value">{selectedNode.node.id}</code>
            </div>

            <div className="node-field">
              <strong>Label:</strong>
              <span>{selectedNode.node.label}</span>
            </div>

            {selectedNode.node.risk && (
              <div className="node-field">
                <strong>Risk Score:</strong>
                <span>{selectedNode.node.risk}</span>
              </div>
            )}

            {selectedNode.node.verdict && (
              <div className="node-field">
                <strong>Verdict:</strong>
                <span className={`verdict-badge small ${selectedNode.node.verdict}`}>
                  {selectedNode.node.verdict}
                </span>
              </div>
            )}

            {/* Size by degree */}
            {totalEdges > 0 && (
              <div className="node-field">
                <strong>Degree:</strong>
                <span>{getDegreeForSelectedNode(selectedNode.node.id)}</span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Legend */}
      <div className="graph-legend">
        <h4>Node Types</h4>
        {Object.entries(NODE_COLORS).map(([type, color]) => (
          <div key={type} className="legend-item" style={{ color: color }}>
            <span style={{ backgroundColor: color }} className="legend-dot" />
            <span>{type.charAt(0).toUpperCase() + type.slice(1)}</span>
          </div>
        ))}
      </div>
    </div>
  );
}