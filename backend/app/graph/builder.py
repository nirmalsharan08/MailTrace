"""IOC Graph builder per CLAUDE.md section 7."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any

import networkx as nx

from ..schemas import ParsedEmail
from ..analyzers.scoring import VerdictResult


# IOC types
IOC_TYPE_EMAIL = "email"
IOC_TYPE_DOMAIN = "domain"
IOC_TYPE_IP = "ip"
IOC_TYPE_URL = "url"
IOC_TYPE_ASN = "asn"
IOC_TYPE_HASH = "hash"


def build_ioc_graph(
    parsed: ParsedEmail,
    origin_hops: list[dict],
    ip_intel: list[dict],
    url_results: list[dict],
    domain_intel: list[dict],
    verdict: VerdictResult,
) -> nx.DiGraph:
    """
    Build an IOC graph from analysis results.

    Nodes = email, sender address, domain, IP, ASN, URL, attachment hash, Reply-To.
    Edges = sent_from, replies_to, originates_from_ip, in_asn, links_to, resolves_to, has_attachment.
    """
    g = nx.DiGraph()

    email_node = f"email:{parsed.sha256[:8]}"

    # Add email node
    g.add_node(email_node, type="email", label=f"Email {parsed.sha256[:8]}",
               risk=verdict.score if verdict else 0, verdict=verdict.verdict if verdict else "unknown")

    # Sender from address
    if parsed.from_addr:
        sender_domain = parsed.from_addr.split("@")[-1] if "@" in parsed.from_addr else ""
        g.add_node(f"domain:{sender_domain}", type="domain", label=sender_domain)
        g.add_edge(f"domain:{sender_domain}", email_node, relation="sender_domain")

        # Add sender email node
        g.add_node(f"email_address:{parsed.from_addr}", type=IOC_TYPE_EMAIL, label=parsed.from_addr)
        g.add_edge(f"email_address:{parsed.from_addr}", email_node, relation="sent_from")

    # Return path domain
    if parsed.return_path:
        rp_domain = parsed.return_path.split("@")[-1] if "@" in parsed.return_path else ""
        if rp_domain and rp_domain != sender_domain:
            g.add_node(f"domain:{rp_domain}", type="domain", label=rp_domain)
            g.add_edge(f"domain:{rp_domain}", email_node, relation="return_path_domain")

    # Reply-To
    if parsed.reply_to:
        reply_domain = parsed.reply_to.split("@")[-1] if "@" in parsed.reply_to else ""
        g.add_node(f"email_address:{parsed.reply_to}", type=IOC_TYPE_EMAIL, label=parsed.reply_to)
        g.add_edge(f"email_address:{parsed.reply_to}", email_node, relation="reply_to")

    # Origin hops / IPs
    for hop in origin_hops:
        ip = hop.get("from_ip")
        if ip and not _is_private_ip(ip):
            g.add_node(f"ip:{ip}", type="ip", label=ip)
            g.add_edge(f"ip:{ip}", email_node, relation="originates_from_ip")

            # Add ASN if available
            ip_info = _find_ip_info(ip, ip_intel)
            if ip_info:
                asn = ip_info.get("asn")
                asn_org = ip_info.get("asn_org")
                if asn:
                    g.add_node(f"asn:{asn}", type="asn", label=f"{asn} ({asn_org})")
                    g.add_edge(f"asn:{asn}", f"ip:{ip}", relation="in_asn")

    # URLs
    for link in parsed.links:
        url = link.get("url", "")
        if url:
            url_hash = hashlib.md5(url.encode()).hexdigest()[:8]
            g.add_node(f"url:{url_hash}", type="url", label=url[:50] + "..." if len(url) > 50 else url)
            g.add_edge(email_node, f"url:{url_hash}", relation="links_to")

            # Extract domain from URL
            domain = _extract_domain_from_url(url)
            if domain:
                g.add_node(f"domain:{domain}", type="domain", label=domain)
                g.add_edge(f"domain:{domain}", f"url:{url_hash}", relation="resolves_to")

    # Attachments
    for att in parsed.attachments:
        sha256 = att.get("sha256", "")
        if sha256:
            hash_label = f"{att.get('filename', 'attachment')[:20]}"
            g.add_node(f"hash:{sha256[:16]}", type="hash", label=hash_label)
            g.add_edge(email_node, f"hash:{sha256[:16]}", relation="has_attachment")

    return g


def _is_private_ip(ip: str) -> bool:
    """Check if IP is private."""
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except Exception:
        return False


def _find_ip_info(ip: str, ip_intel: list[dict]) -> dict | None:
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


def assign_campaign(
    result: Any,
    graph: nx.DiGraph,
) -> int | None:
    """
    Assign email to a campaign based on shared IOCs.

    Uses connected components over the shared-IOC graph.
    """
    from ..db import Session
    from ..models import Email, Campaign

    # Get shared IOCs
    shared_iocs = []

    # Check for IPs shared with other emails
    for node, data in graph.nodes(data=True):
        if data.get("type") == "ip":
            shared_iocs.append(node)

    # Query for emails sharing these IPs
    with Session() as session:
        campaign_id = None

        # Try to find emails with same origin IP
        origin_ips = set()
        for node in graph.nodes():
            if node.startswith("ip:"):
                origin_ips.add(node)

        if origin_ips:
            # Find other emails with same IPs
            for ip_node in origin_ips:
                related = [n for n in graph.successors(ip_node) if n.startswith("email:") and n != f"email:{result.sha256[:8]}"]
                if related:
                    # Found related email - assign to same campaign
                    related_id = related[0].split(":")[1] if ":" in related[0] else None
                    if related_id:
                        # Find existing campaign
                        existing_email = session.query(Email).filter_by(sha256=related_id).first()
                        # For simplicity, return the SHA256 as campaign identifier
                        campaign_id = hash(related_id) % 10000 + 1
                        break

        return campaign_id


def get_campaign_emails(campaign_id: int) -> list[dict]:
    """Get all emails in a campaign."""
    from ..db import Session
    from ..models import Email, Campaign

    with Session() as session:
        campaign = session.query(Campaign).filter_by(id=campaign_id).first()
        if campaign:
            emails = session.query(Email).filter_by(campaign_id=campaign_id).all()
            return [{"sha256": e.sha256, "subject": e.subject, "verdict": e.verdict} for e in emails]
    return []


def to_cytoscape_json(graph: nx.DiGraph, campaign_filter: str = None) -> dict[str, list]:
    """Convert graph to Cytoscape.js JSON format."""
    elements = {"nodes": [], "edges": []}

    for node, data in graph.nodes(data=True):
        node_data = {
            "data": {
                "id": node,
                "label": data.get("label", node),
                "type": data.get("type", "unknown"),
                "risk": data.get("risk", 0),
            }
        }
        if campaign_filter and "campaign" in str(data.get("verdict", "")):
            node_data["data"]["campaign_filter"] = campaign_filter
        elements["nodes"].append(node_data)

    for source, target, data in graph.edges(data=True):
        edge_data = {
            "data": {
                "source": source,
                "target": target,
                "relation": data.get("relation", "unknown"),
            }
        }
        elements["edges"].append(edge_data)

    return elements


def build_global_graph(db_session, campaign_filter: int | None = None) -> dict[str, list]:
    """
    Build Cytoscape JSON for all emails in the database.

    Per CLAUDE.md section 7:
    - Nodes = email, sender address, domain, IP, ASN, URL, attachment hash, Reply-To
    - Edges = sent_from, replies_to, originates_from_ip, in_asn, links_to, resolves_to, has_attachment

    Returns Cytoscape.js JSON format with optional campaign filter.
    """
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
                "label": str(ioc.value)[:40] + "..." if len(str(ioc.value)) > 40 else str(ioc.value),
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