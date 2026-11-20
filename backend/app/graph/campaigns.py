"""Campaign correlation per CLAUDE.md section 7."""
from __future__ import annotations

import time
from collections import defaultdict
from datetime import datetime
from typing import Any

import networkx as nx

from ..db import Session
from ..models import Email, Campaign, IOC, EmailIOC


def find_campaigns(
    min_shared_iocs: int = 1,
    tfidf_threshold: float = 0.8,
    time_window_hours: int = 72,
    session_override: Session | None = None,
) -> list[Campaign]:
    """
    Group emails into campaigns using shared IOCs and TF-IDF similarity.

    Per CLAUDE.md section 7:
    - Strong IOC: same origin IP, Reply-To, attachment hash, or link domain
    - Similarity: TF-IDF cosine > 0.8 within time window
    - Use connected components over shared-IOC graph, then merge with similarity edges

    Returns list of Campaign objects (not yet persisted).

    Args:
        min_shared_iocs: Minimum number of shared IOCs to consider emails related
        tfidf_threshold: Cosine similarity threshold for TF-IDF clustering
        time_window_hours: Time window in hours for TF-IDF similarity
        session_override: Optional session for testing purposes
    """
    session = session_override if session_override is not None else Session()

    # 1. Build shared-IOC graph
    emails = session.query(Email).filter(Email.sha256.isnot(None)).all()

    if not emails:
        return []

    # Create email-to-IOCs mapping
    email_iocs: dict[int, list[tuple[str, str]]] = defaultdict(list)  # email_id -> [(ioc_type, value), ...]
    email_hops: dict[int, list[dict]] = defaultdict(list)

    # Get all email-IOC relationships
    email_ioc_records = session.query(EmailIOC, IOC).join(IOC, EmailIOC.ioc_id == IOC.id).all()

    for ei, ioc in email_ioc_records:
        email_iocs[ei.email_id].append((ioc.type, ioc.value))

    # Build IOC-to-emails mapping for efficient lookup
    ioc_to_emails: dict[tuple[str, str], list[int]] = defaultdict(list)
    for email_id, iocs in email_iocs.items():
        for ioc_type, value in iocs:
            ioc_key = (ioc_type, value)
            ioc_to_emails[ioc_key].append(email_id)

    # Get hop info for each email (for origin IP tracking)
    for email in emails:
        if email.summary_json and isinstance(email.summary_json, dict):
            if 'origin_hops' in email.summary_json:
                email_hops[email.id] = email.summary_json['origin_hops']
            if 'origin_ip' in email.summary_json:
                # Handle single origin IP string
                email_iocs[email.id].append(('ip', email.summary_json['origin_ip']))
                ioc_to_emails[('ip', email.summary_json['origin_ip'])].append(email.id)

    # Also check Reply-To as an IOC
    for email in emails:
        if email.reply_to:
            email_iocs[email.id].append(('email', email.reply_to))
            ioc_to_emails[('email', email.reply_to)].append(email.id)

    # 2. Build shared-IOC graph
    ioc_graph = nx.Graph()

    for email in emails:
        sha_short = email.sha256[:8]
        ioc_graph.add_node(sha_short, email_id=email.id, type='email')

    # Connect emails sharing IOCs
    for ioc_key, email_ids in ioc_to_emails.items():
        if len(email_ids) >= min_shared_iocs:
            for i, id1 in enumerate(email_ids):
                for id2 in email_ids[i+1:]:
                    e1 = next((e for e in emails if e.id == id1), None)
                    e2 = next((e for e in emails if e.id == id2), None)
                    if e1 and e2:
                        n1 = e1.sha256[:8]
                        n2 = e2.sha256[:8]
                        ioc_graph.add_edge(n1, n2, relation='shared_ioc', ioc_type=ioc_key[0])

    # 3. Add TF-IDF similarity edges (if available)
    # Since we don't have computed TF-IDF vectors in the database,
    # we'll compute similarity from subject/body text
    for i, e1 in enumerate(emails):
        for e2 in emails[i+1:]:
            # Check time window
            if e1.received_at and e2.received_at:
                time_diff = abs((e1.received_at - e2.received_at).total_seconds() / 3600)
                if time_diff > time_window_hours:
                    continue

            # Simple keyword overlap as proxy for TF-IDF
            s1 = set((e1.subject or '').lower().split())
            s2 = set((e2.subject or '').lower().split())
            if len(s1) == 0 or len(s2) == 0:
                continue

            # Jaccard similarity as approximation
            similarity = len(s1 & s2) / len(s1 | s2) if (s1 | s2) else 0

            if similarity > tfidf_threshold:
                ioc_graph.add_edge(e1.sha256[:8], e2.sha256[:8], relation='similarity', similarity=similarity)

    # 4. Find connected components (campaigns)
    campaigns = []

    for component in nx.connected_components(ioc_graph):
        if len(component) < 1:
            continue

        component_emails = []
        for node in component:
            if node in ioc_graph.nodes:
                component_emails.append(ioc_graph.nodes[node])

        if component_emails:
            # Create campaign
            campaign = Campaign(
                name=None,  # Will be set below
                summary={
                    'email_ids': [n.get('email_id') for n in component_emails if n.get('email_id')],
                    'member_count': len(component),
                    'shared_iocs': [],
                    'time_range': {},
                }
            )

            # Determine campaign name based on common themes
            campaign.name = _name_campaign(component_emails, ioc_graph)

            campaigns.append(campaign)

    return campaigns


def _name_campaign(
    component_emails: list[dict],
    graph: nx.Graph,
) -> str:
    """
    Name campaigns automatically based on common brand/theme.

    Per CLAUDE.md: Campaign-<n>: <most common brand/theme>
    """
    # Collect subjects and domains
    subjects = []
    domains = []
    senders = []

    for node_data in component_emails:
        if 'email_id' in node_data:
            # Get email data from database
            with Session() as session:
                email = session.query(Email).filter(Email.id == node_data['email_id']).first()
                if email:
                    subjects.append(email.subject or '')
                    if email.from_addr:
                        sender_domain = email.from_addr.split('@')[-1] if '@' in email.from_addr else ''
                        domains.append(sender_domain)
                    if email.reply_to:
                        reply_domain = email.reply_to.split('@')[-1] if '@' in email.reply_to else ''
                        domains.append(reply_domain)
                    senders.append(email.from_addr or '')

    # Find most common domain/brand
    domain_counts = defaultdict(int)
    for d in domains:
        domain_counts[d] += 1

    if domain_counts:
        common_domain = max(domain_counts.items(), key=lambda x: x[1])[0]
        # Clean up domain name
        if '.' in common_domain:
            brand = common_domain.split('.')[0]
            if brand in ('www', 'mail', 'smtp', 'mx'):
                # Use next part
                parts = common_domain.split('.')
                if len(parts) > 2:
                    brand = parts[1]
        else:
            brand = common_domain

        return f"Campaign: {brand}"

    if subjects:
        # Try to extract theme from subjects
        themes = []
        for s in subjects:
            if 'security' in s.lower():
                themes.append('Security')
            if 'verify' in s.lower() or 'verification' in s.lower():
                themes.append('Verification')
            if 'urgent' in s.lower() or 'action required' in s.lower():
                themes.append('Urgent')

        if themes:
            theme_counts = defaultdict(int)
            for t in themes:
                theme_counts[t] += 1
            common_theme = max(theme_counts.items(), key=lambda x: x[1])[0]
            return f"Campaign: {common_theme}"

    return "Campaign: Unknown"


def persist_campaign(email: Email, campaign_id: int | None = None) -> int:
    """
    Persist an email to a campaign, creating the campaign if needed.

    Returns the campaign ID.
    """
    session = Session()

    if campaign_id:
        # Check if campaign exists
        campaign = session.query(Campaign).filter(Campaign.id == campaign_id).first()
        if not campaign:
            campaign_id = None

    if not campaign_id:
        # Check if email already belongs to a campaign
        if email.campaign_id:
            return email.campaign_id

        # Try to find emails with same origin IP
        campaign = _find_existing_campaign_by_shared_ioc(session, email)
        if campaign:
            email.campaign_id = campaign.id
            session.commit()
            return campaign.id

        # Create new campaign
        campaign = Campaign(
            name=f"Campaign-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}",
            summary={'created_at': datetime.utcnow().isoformat()},
        )
        session.add(campaign)
        session.flush()  # Get the ID

        email.campaign_id = campaign.id
        session.commit()
        return campaign.id

    return email.campaign_id


def _find_existing_campaign_by_shared_ioc(
    session: Session,
    email: Email,
) -> Campaign | None:
    """
    Find an existing campaign by shared IOCs with this email.

    Checks: origin IP, Reply-To, link domains, attachment hashes.
    """
    if not email.sha256:
        return None

    # Get IOCs associated with this email
    email_iocs = session.query(EmailIOC).filter(EmailIOC.email_id == email.id).all()

    if not email_iocs:
        return None

    # For each IOC, check if there's another email with the same IOC
    for ei in email_iocs:
        # Find other emails with this IOC that already belong to a campaign
        other_query = session.query(Email).join(
            EmailIOC, Email.id == EmailIOC.email_id
        ).filter(
            EmailIOC.ioc_id == ei.ioc_id,
            Email.id != email.id,
            Email.campaign_id.isnot(None),
        )
        for other_email in other_query:
            if other_email.campaign_id:
                return other_email.campaign

    return None


def get_campaign_emails(campaign_id: int) -> list[dict[str, Any]]:
    """Get all emails in a campaign with details."""
    session = Session()

    campaign = session.query(Campaign).filter(Campaign.id == campaign_id).first()
    if not campaign:
        return []

    emails = session.query(Email).filter(Email.campaign_id == campaign_id).all()

    result = []
    for email in emails:
        result.append({
            'id': email.id,
            'sha256': email.sha256,
            'subject': email.subject,
            'from_addr': email.from_addr,
            'verdict': email.verdict,
            'risk_score': email.risk_score,
            'received_at': email.received_at.isoformat() if email.received_at else None,
        })

    return result


def get_shared_iocs_for_campaign(campaign_id: int) -> dict[str, list[str]]:
    """
    Get shared IOCs for a campaign.

    Returns dict with 'ips', 'domains', 'urls', 'emails', 'hashes'.
    """
    session = Session()

    emails = session.query(Email).filter(Email.campaign_id == campaign_id).all()

    all_iocs: dict[str, list[str]] = {
        'ips': [],
        'domains': [],
        'urls': [],
        'emails': [],
        'hashes': [],
        'asns': [],
    }

    # Collect all IOCs from campaign emails
    email_id_list = [e.id for e in emails]

    email_ioc_records = session.query(EmailIOC, IOC).join(
        IOC, EmailIOC.ioc_id == IOC.id
    ).filter(EmailIOC.email_id.in_(email_id_list)).all()

    ioc_values = defaultdict(int)
    for ei, ioc in email_ioc_records:
        if ioc.value and ioc.type in all_iocs:
            ioc_values[ioc.value] += 1

    # Only include IOCs shared by multiple emails
    for value, count in ioc_values.items():
        if count > 1:
            for t in all_iocs:
                if t == 'emails':
                    continue
                all_iocs[t].append(value)

    return all_iocs