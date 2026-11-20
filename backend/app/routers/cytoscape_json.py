"""Cytoscape JSON builder for API responses."""
from __future__ import annotations

from typing import Any

import networkx as nx

from ..pipeline import PipelineResult
from ..graph.builder import build_ioc_graph


def build_cytoscape_json(result: PipelineResult) -> dict[str, list]:
    """Build Cytoscape JSON from pipeline result."""
    g = nx.DiGraph()

    email_sha = result.sha256[:8]
    email_node = f"email:{email_sha}"

    # Add email node
    if result.verdict_result:
        g.add_node(email_node, type="email", label=f"Email {email_sha}",
                   risk=result.verdict_result.score, verdict=result.verdict_result.verdict)
    else:
        g.add_node(email_node, type="email", label=f"Email {email_sha}",
                   risk=0, verdict="unknown")

    # Sender from address
    if result.parsed and result.parsed.from_addr:
        sender_domain = result.parsed.from_addr.split("@")[-1] if "@" in result.parsed.from_addr else ""
        if sender_domain:
            g.add_node(f"domain:{sender_domain}", type="domain", label=sender_domain)
            g.add_edge(f"domain:{sender_domain}", email_node, relation="sender_domain")

        # Add sender email node
        g.add_node(f"email_address:{result.parsed.from_addr}", type="email_address", label=result.parsed.from_addr)
        g.add_edge(f"email_address:{result.parsed.from_addr}", email_node, relation="sent_from")

    # Return path domain
    if result.parsed and result.parsed.return_path:
        rp_domain = result.parsed.return_path.split("@")[-1] if "@" in result.parsed.return_path else ""
        if rp_domain:
            sender_domain = result.parsed.from_addr.split("@")[-1] if result.parsed.from_addr and "@" in result.parsed.from_addr else ""
            if rp_domain and rp_domain != sender_domain:
                g.add_node(f"domain:{rp_domain}", type="domain", label=rp_domain)
                g.add_edge(f"domain:{rp_domain}", email_node, relation="return_path_domain")

    # Reply-To
    if result.parsed and result.parsed.reply_to:
        reply_domain = result.parsed.reply_to.split("@")[-1] if "@" in result.parsed.reply_to else ""
        g.add_node(f"email_address:{result.parsed.reply_to}", type="email_address", label=result.parsed.reply_to)
        g.add_edge(f"email_address:{result.parsed.reply_to}", email_node, relation="reply_to")

    # Origin hops / IPs
    for hop in result.origin_hops if result.origin_hops else []:
        ip = hop.get("from_ip")
        if ip and not _is_private_ip(ip):
            g.add_node(f"ip:{ip}", type="ip", label=ip)
            g.add_edge(f"ip:{ip}", email_node, relation="originates_from_ip")

            # Add ASN if available
            ip_info = _find_ip_info(ip, result.ip_intel if result.ip_intel else [])
            if ip_info:
                asn = ip_info.get("asn")
                asn_org = ip_info.get("asn_org")
                if asn:
                    g.add_node(f"asn:{asn}", type="asn", label=f"{asn} ({asn_org})")
                    g.add_edge(f"asn:{asn}", f"ip:{ip}", relation="in_asn")

    # URLs
    for link in result.parsed.links if result.parsed else []:
        url = link.get("url", "")
        if url:
            import hashlib as hl
            url_hash = hl.md5(url.encode()).hexdigest()[:8]
            g.add_node(f"url:{url_hash}", type="url", label=url[:50] + "..." if len(url) > 50 else url)
            g.add_edge(email_node, f"url:{url_hash}", relation="links_to")

            # Extract domain from URL
            domain = _extract_domain_from_url(url)
            if domain:
                g.add_node(f"domain:{domain}", type="domain", label=domain)
                g.add_edge(f"domain:{domain}", f"url:{url_hash}", relation="resolves_to")

    # Attachments
    for att in result.parsed.attachments if result.parsed else []:
        sha256 = att.get("sha256", "")
        if sha256:
            hash_label = att.get('filename', 'attachment')[:20]
            g.add_node(f"hash:{sha256[:16]}", type="hash", label=hash_label)
            g.add_edge(email_node, f"hash:{sha256[:16]}", relation="has_attachment")

    return to_cytoscape_json(g)


def build_global_graph(db_session, campaign_filter: int | None = None) -> dict[str, list]:
    """Build Cytoscape JSON for all emails in the database."""
    from ..models import Email, Hop, IOC, EmailIOC

    nodes = []
    edges = []

    # Get all emails (optionally filtered by campaign)
    query = db_session.query(Email)
    if campaign_filter:
        query = query.filter(Email.campaign_id == campaign_filter)

    emails = query.order_by(Email.received_at).all()

    for email in emails:
        email_sha = email.sha256[:8]
        node_id = f"email:{email_sha}"

        nodes.append({
            "data": {
                "id": node_id,
                "label": email.subject[:30] + "..." if email.subject and len(email.subject) > 30 else (email.subject or "No Subject"),
                "type": "email",
                "risk": email.risk_score or 0,
                "verdict": email.verdict or "unknown",
            }
        })

    # Get all IOCs and their relationships
    iocs = db_session.query(IOC).all()

    for ioc in iocs:
        ioc_id = f"{ioc.type}:{ioc.value}"

        nodes.append({
            "data": {
                "id": ioc_id,
                "label": ioc.value[:40] + "..." if len(str(ioc.value)) > 40 else str(ioc.value),
                "type": ioc.type,
                "risk": "indicator",
            }
        })

    # Get email-IOC relationships
    email_iocs = db_session.query(EmailIOC).all()

    for ei in email_iocs:
        email = db_session.query(Email).filter(Email.id == ei.email_id).first()
        if email:
            ioc = db_session.query(IOC).filter(IOC.id == ei.ioc_id).first()
            if ioc:
                edges.append({
                    "data": {
                        "source": f"email:{email.sha256[:8]}",
                        "target": f"{ioc.type}:{ioc.value}",
                        "relation": ei.role,
                    }
                })

    return {"nodes": nodes, "edges": edges}


def to_cytoscape_json(g: nx.DiGraph) -> dict[str, list]:
    """Convert networkx graph to Cytoscape.js JSON format."""
    elements = {"nodes": [], "edges": []}

    for node, data in g.nodes(data=True):
        node_data = {
            "data": {
                "id": node,
                "label": data.get("label", node),
                "type": data.get("type", "unknown"),
                "risk": data.get("risk", 0),
            }
        }
        if data.get("verdict"):
            node_data["data"]["verdict"] = data.get("verdict", "")
        elements["nodes"].append(node_data)

    for source, target, data in g.edges(data=True):
        edge_data = {
            "data": {
                "source": source,
                "target": target,
                "relation": data.get("relation", "unknown"),
            }
        }
        elements["edges"].append(edge_data)

    return elements


def _is_private_ip(ip: str) -> bool:
    """Check if IP is private."""
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except Exception:
        return False


def _find_ip_info(ip: str, ip_intel: list) -> dict | None:
    """Find IP info from ip_intel list."""
    for info in ip_intel:
        if info.get("ip") == ip:
            return info
    return None


def _extract_domain_from_url(url: str) -> str:
    """Extract domain from URL."""
    from urllib.parse import urlparse

    try:
        parsed = urlparse(url)
        return parsed.netloc
    except Exception:
        return ""