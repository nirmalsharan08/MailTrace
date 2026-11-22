#!/usr/bin/env python3
"""
Reset demo script: wipes the database and evidence folder, regenerates samples,
analyzes all samples through the pipeline, and prints a verdict table.

Usage:
    python scripts/reset_demo.py

This script:
1. Deletes all existing data from the database (emails, hops, auth_results, IOCs, campaigns, audit_log)
2. Deletes all evidence files in data/evidence/
3. Regenerates sample .eml files in samples/
4. Analyzes all samples through the pipeline
5. Prints a verdict table summary
"""

import os
import sys
from pathlib import Path

# Add backend to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from app.db import engine, SessionLocal, init_db
from app.models import Email, Hop, AuthResult, IOC, EmailIOC, Campaign, AuditLog, Base
from app.pipeline import run_pipeline


def clear_database():
    """Clear all tables in the database."""
    with SessionLocal() as session:
        # Delete in order to respect foreign keys
        session.query(EmailIOC).delete()
        session.query(Hop).delete()
        session.query(AuthResult).delete()
        session.query(Email).delete()
        session.query(Campaign).delete()
        session.query(IOC).delete()
        session.query(AuditLog).delete()
        session.commit()
    print("Database cleared.")


def clear_evidence():
    """Clear all evidence files."""
    evidence_dir = Path("data/evidence")
    if evidence_dir.exists():
        for f in evidence_dir.glob("*.eml"):
            f.unlink()
        print(f"Cleared evidence files in {evidence_dir}")
    else:
        print("No evidence directory to clear")


def regenerate_samples():
    """Regenerate sample .eml files using make_samples.py."""
    import subprocess
    result = subprocess.run(
        [sys.executable, "scripts/make_samples.py"],
        capture_output=True,
        text=True
    )
    if result.returncode == 0:
        print("Samples regenerated successfully.")
        return True
    else:
        print(f"Warning: Sample generation returned non-zero exit code")
        if result.stderr:
            print(f"  Error: {result.stderr}")
        return True  # Continue anyway, samples may already exist


def analyze_samples():
    """Analyze all .eml files in samples/ directory."""
    samples_dir = Path(__file__).resolve().parent.parent / "samples"
    eml_files = sorted(samples_dir.glob("*.eml"))

    # Filter only the main sample files, not fixture files
    eml_files = [f for f in eml_files if f.name != "fixtures.json"]

    if not eml_files:
        print("No .eml files found in samples/")
        return []

    results = []
    for eml_file in eml_files:
        print(f"Analyzing: {eml_file.name}")
        try:
            raw_bytes = eml_file.read_bytes()
            result = run_pipeline(raw_bytes)
            results.append((eml_file.name, result))
            verdict = result.verdict_result.verdict if result.verdict_result else "unknown"
            score = result.verdict_result.score if result.verdict_result else 0
            print(f"  -> {verdict} (score: {score:.1f})")
        except Exception as e:
            print(f"  ERROR: {e}")
            results.append((eml_file.name, None))

    return results


def print_summary(results):
    """Print a summary of the analysis results."""
    print("\n" + "=" * 60)
    print("DEMO RESET COMPLETE - SUMMARY")
    print("=" * 60)

    with SessionLocal() as session:
        emails = session.query(Email).all()
        print(f"\nTotal emails in database: {len(emails)}")

        # Verdict counts
        verdict_counts = {}
        for email in emails:
            verdict = email.verdict
            verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1

        print("\nVerdict distribution:")
        for verdict, count in sorted(verdict_counts.items()):
            print(f"  {verdict}: {count}")

        # Score bands
        bands = {"legitimate": 0, "suspicious": 0, "likely phishing": 0, "high-risk": 0}
        for email in emails:
            score = email.risk_score
            if score <= 24:
                bands["legitimate"] += 1
            elif score <= 49:
                bands["suspicious"] += 1
            elif score <= 74:
                bands["likely phishing"] += 1
            else:
                bands["high-risk"] += 1

        print("\nScore bands:")
        for band, count in bands.items():
            print(f"  {band} (0-24/25-49/50-74/75-100): {count}")

        print(f"\nTotal emails in buckets: {sum(bands.values())}")

        # Campaigns
        campaigns = session.query(Campaign).all()
        print(f"\nCampaigns found: {len(campaigns)}")
        for campaign in campaigns:
            campaign_emails = session.query(Email).filter(Email.campaign_id == campaign.id).all()
            print(f"  {campaign.name}: {len(campaign_emails)} emails")

    print("\n" + "=" * 60)
    print("Dashboard available at: http://localhost:5173")
    print("API stats at: http://localhost:8000/api/stats")
    print("=" * 60)


def main():
    print("=" * 60)
    print("MailTrace Demo Reset")
    print("=" * 60)

    # Ensure tables exist
    Base.metadata.create_all(bind=engine)

    # Clear database
    clear_database()

    # Clear evidence files
    clear_evidence()

    # Regenerate samples
    regenerate_samples()

    # Analyze samples
    results = analyze_samples()

    # Print summary
    print_summary(results)


if __name__ == "__main__":
    main()