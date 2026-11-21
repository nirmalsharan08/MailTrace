#!/usr/bin/env python3
"""Generate sample .eml files for MailTrace demo.

Per CLAUDE.md section 12, generates 10 sample emails:
1. legit_newsletter.eml - clean, SPF/DKIM pass
2. legit_internal.eml - normal internal mail
3. phish_bank_lookalike.eml - lookalike domain, urgency, fake login
4. bec_ceo_wire.eml - free-mail sender with CEO display name
5. spoof_domain.eml - forged From, SPF fail, no DKIM
6. invoice_malware.eml - fake invoice with dangerous attachment
7. tor_origin.eml - Received chain with Tor exit IP
8. campaign_a1.eml, campaign_a2.eml, campaign_a3.eml - campaign cluster

Uses documentation IP ranges:
- 192.0.2.0/24 (TEST-NET-1)
- 198.51.100.0/24 (TEST-NET-2)
- 203.0.113.0/24 (TEST-NET-3)
"""

from __future__ import annotations

import hashlib
from pathlib import Path


def write_eml(path: Path, content: str) -> str:
    """Write .eml file and return its SHA-256."""
    raw = content.encode("utf-8")
    sha256 = hashlib.sha256(raw).hexdigest()
    path.write_text(content)
    return sha256


def main():
    """Generate all sample emails."""
    samples_dir = Path(__file__).parent.parent / "samples"
    samples_dir.mkdir(exist_ok=True)

    # 1. legit_newsletter.eml - Clean, SPF/DKIM pass
    legit_newsletter = """From: newsletter@techdaily.com
To: subscriber@example.com
Subject: Daily Tech Brief - November 19, 2024
Message-ID: <techdaily-20241119@example.com>
Date: Mon, 19 Nov 2024 08:00:00 +0000
Received: from mail.techdaily.com (mail.techdaily.com [192.0.2.10])
    by mx.example.com (Postfix) with ESMTPS id ABCD1234
    for <subscriber@example.com>; Mon, 19 Nov 2024 08:00:01 +0000
Received: from localhost (localhost [127.0.0.1])
    by mail.techdaily.com (Postfix) with ESMTPSA id ABCD1233
    for <subscriber@example.com>; Mon, 19 Nov 2024 07:59:55 +0000
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=techdaily.com; \
    dkim=pass (signature was verified)

Dear Subscriber,

Here's today's tech brief:

1. AI Developments: New breakthroughs in machine learning models
2. Cybersecurity: Latest threats and protection tips
3. Productivity: New tools for remote work

Best regards,
Tech Daily Team

--
Visit our website: https://techdaily.com/newsletter
"""
    sha256 = write_eml(samples_dir / "legit_newsletter.eml", legit_newsletter)
    print(f"legit_newsletter.eml: {sha256[:16]}...")

    # 2. legit_internal.eml - Normal internal mail
    legit_internal = """From: alice@ourcompany.com
To: bob@ourcompany.com
Subject: Quarterly Planning Meeting
Message-ID: <Meeting-20241119-001@ourcompany.com>
Date: Mon, 19 Nov 2024 09:30:00 +0000
Received: from mail.ourcompany.com (mail.ourcompany.com [192.0.2.20])
    by mx.example.com (Postfix) with ESMTPS id EFGH5678
    for <bob@ourcompany.com>; Mon, 19 Nov 2024 09:30:02 +0000
Received: from localhost (localhost [127.0.0.1])
    by mail.ourcompany.com (Postfix) with ESMTPSA id EFGH5677
    for <bob@ourcompany.com>; Mon, 19 Nov 2024 09:30:00 +0000
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=ourcompany.com; \
    dkim=pass (signature was verified)

Hi Bob,

Just a reminder that our quarterly planning meeting is scheduled for tomorrow at 10 AM in Conference Room B.

Agenda:
- Review Q3 performance
- Set Q4 objectives
- Budget allocation discussion

Please come prepared with your team's metrics.

Best,
Alice
CTO, OurCompany Inc.
"""
    sha256 = write_eml(samples_dir / "legit_internal.eml", legit_internal)
    print(f"legit_internal.eml: {sha256[:16]}...")

    # 3. phish_bank_lookalike.eml - Lookalike domain, urgency, fake login
    phish_bank = """From: "HDFC Secure Banking" <security@hdfc-secure-login.com>
To: victim@customer.com
Subject: URGENT: Verify Your HDFC Account Immediately!
Message-ID: <phish-hdfc-2024@fake.com>
Date: Mon, 19 Nov 2024 10:15:00 +0000
Received: from mail.hdfc-secure-login.com (mail.hdfc-secure-login.com [198.51.100.50])
    by mx.example.com (Postfix) with ESMTP id IJKL9012
    for <victim@customer.com>; Mon, 19 Nov 2024 10:15:05 +0000
X-Mailer: PHPMailer/5.2.27

Dear Valued Customer,

We have detected unusual activity on your HDFC Bank account.

Your account will be suspended within 24 hours if we don't receive verification.

Please verify your account details immediately by clicking the link below:

https://hdfc-secure-login.com/account-verify/login

This is a limited time offer and you must act within 24 hours.

Thank you for choosing HDFC Bank.

Note: This email may contain confidential information. If you
received this email by mistake, please notify us immediately.

Sincerely,
HDFC Bank Security Team

P.S. Keep this email confidential and do not share with anyone.

---
DISCLAIMER: This email may contain privileged information. Unauthorized use is prohibited.
"""
    sha256 = write_eml(samples_dir / "phish_bank_lookalike.eml", phish_bank)
    print(f"phish_bank_lookalike.eml: {sha256[:16]}...")

    # 4. bec_ceo_wire.eml - CEO impersonation, wire request
    bec_ceo_wire = """From: "John Smith" <john.smith@gmail.com>
To: finance@ourcompany.com
Subject: Urgent: Wire Transfer Details Updated
Message-ID: <wire-urgent-001@external.net>
Date: Mon, 19 Nov 2024 11:00:00 +0000
Reply-To: response@service-update.net
Received: from mail.external.net (mail.external.net [198.51.100.1])
    by mx.example.com (Postfix) with ESMTP id MNOP3456
    for <finance@ourcompany.com>; Mon, 19 Nov 2024 11:00:05 +0000
X-Mailer: Microsoft Outlook 16.0

Hi Team,

I'm in a meeting and can't call right now. Please process the wire
transfer of $250,000 to the updated account below.

The banking details have changed - use the new IBAN for this payment.

Account Name: Global Tech Solutions
IBAN: GB82WEST12345678901234
Bank: WELLS FARGO BANK NA
SWIFT: WFBIUS6S

Keep this confidential.

John Smith
CEO
OurCompany Inc.

---
CONFIDENTIAL: This email contains sensitive information.
"""
    sha256 = write_eml(samples_dir / "bec_ceo_wire.eml", bec_ceo_wire)
    print(f"bec_ceo_wire.eml: {sha256[:16]}...")

    # 5. spoof_domain.eml - Forged From, SPF fail, no DKIM
    spoof_domain = """From: "Amazon Security" <no-reply@email Amazon.com>
To: user@customer.com
Subject: Unusual Sign-In Detected - Action Required
Message-ID: <amazon-spoof-2024@amazon-security.com>
Date: Mon, 19 Nov 2024 12:30:00 +0000
Received: from unknown.host (unknown.host [203.0.113.50])
    by mx.example.com (Postfix) with ESMTP id QRST7890
    for <user@customer.com>; Mon, 19 Nov 2024 12:30:10 +0000

We detected an unusual sign-in to your Amazon account from a different location.

If this was you, please confirm by clicking below:

https://amazon-verify-account.com/confirm-signin

If you did not recognize this activity, your password may have been compromised.

Amazon Security Team

---
This email was sent to user@customer.com
"""
    sha256 = write_eml(samples_dir / "spoof_domain.eml", spoof_domain)
    print(f"spoof_domain.eml: {sha256[:16]}...")

    # 6. invoice_malware.eml - Fake invoice with dangerous attachment
    invoice_malware = """From: billing@billing-global.com
To: accounts@ourcompany.com
Subject: Invoice #INV-2024-11-18 - Urgent Payment Required
Message-ID: <invoice-20241118@billing-global.com>
Date: Sun, 18 Nov 2024 14:00:00 +0000
Received: from mail.billing-global.com (mail.billing-global.com [198.51.100.75])
    by mx.example.com (Postfix) with ESMTP id UVWX1234
    for <accounts@ourcompany.com>; Sun, 18 Nov 2024 14:00:15 +0000
Content-Type: multipart/mixed; boundary="----=_Part_0_12345678.20241118"

------=_Part_0_12345678.20241118
Content-Type: text/plain; charset=UTF-8

Dear Accounts Team,

Please find attached invoice #INV-2024-11-18 for the Q3 software license renewal.

Payment is due within 7 business days.

Thank you,
Billing Department
billing-global.com

------=_Part_0_12345678.20241118
Content-Type: application/pdf; name="invoice.pdf.exe"
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="invoice.pdf.exe"

JVBERi0xLjQKMSAwIG9iago8PC9UeXBlL0NhdGFsb2cvUGFnZXMgMiAwIFI+PgplbmRvYmoK
MiAwIG9iago8PC9UeXBlL1BhZ2VzL0tpZHMgWzMgMCBSXS9Db3VudCAxPj4KZW5kb2JqCjMg
MCBvYmoKPDwvVHlwZS9QYWdlL1BhcmVudCAyIDAgUi9SZXNvdXJjZXMgPDwvRm9udCA8PAov
VHlwZS9Gb250Ci9TdWJ0eXBlL1R5cGUxCi9CYXNlRm9udC9IZWx2ZXRpY2ENCj4+Pj4+Ci9D
b250ZW50cyA0IDAgUi9NZWRpYUJveFswIDAgNjEyIDc5Ml0KPj4KZW5kb2JqCjQgMCBvYmoK
PDwvTGVuZ3RoIDU1Pj4Kc3RyZWFtCnic7VHBb9owEH3f2rL2uZ5FJZpEiJqJXkqIcW1hS2
tE7WJxSqgVhW2FhX1uB9w8c3g55m9mRk2q0q5m8jK6vN9fH2vT1yO5pL3xK4sZ8wE7qR6t
Y2uP1vG0cFJhM8dKbN7xQjL3tS5wP9vA2eF4yK6zH8mC1nB5qJ7dR3tS6uV2wE9pL4xK8z
Y1nG7sQ3fC0rT5vB8wE2pS6yH9mJ4zK1nB7qF3xV5tR8wP0sL2cJ6yE1nG7qB4zK8mP1v
F5tR2sH9cW6yJ3nE8qK7tB1xV4zL0sF2gP6mH9nJ3cB7wR1yV5tS8xK2zL4nB6qF0pW7J
3cM8vR2tE5yH1nJ7bK4sQ9xW6lP0zF3tG8mC5vJ2nR7yB1xS4zH0kW8lQ6tF9nB3pE7cJ
2vR5yH8mJ4zK1nB7qF3xV5tR8wP0sL2cJ6yE1nG7qB4zK8mP1vF5tR2sH9cW6yJ3nE8qK7
tB1xV4zL0sF2gP6mH9nJ3cB7wR1yV5tS8xK2zL4nB6qF0pW7J3cM8vR2tE5yH1nJ7bK4sQ
9xW6lP0zF3tG8mC5vJ2nR7yB1xS4zH0kW8lQ6tF9nB3pE7cJ2vR5yH8mJ4zK1nB7qF3xVt
R8wP0sL2cJ6yE1nG7qB4zK8mP1vF5tR2sH9cW6yJ3nE8qK7tB1xV4zL0sF2gP6mH9nJ3cB
7wR1yV5tS8xK2zL4nB6qF0pW7J3cM8vR2tE5yH1nJ7bK4sQ9xW6lP0zF3tG8mC5vJ2nR7y
B1xS4zH0kW8lQ6tF9nB3pE7cJ2vR5yH8mJ4zK1nB7qF3xVtR8wP0sL2cJ6yE1nG7qB4zK8
mP1vF5tR2sH9cW6yJ3nE8qK7tB1xV4zL0sF2gP6mH9nJ3cB7wR1yV5tS8xK2zL4nB6qF0p
W7J3cM8vR2tE5yH1nJ7bK4sQ9xW6lP0zF3tG8mC5vJ2nR7yB1xS4zH0kW8lQ6tF9nB3pE7
cJ2vR5yH8mJ4zK1nB7qF3xVtR8wP0sL2cJ6yE1nG7qB4zK8mP1vF5tR2sH9cW6yJ3nE8qK7
tB1xV4zL0sF2gP6mH9nJ3cB7wR1yV5tS8xK2zL4nB6qF0pW7J3cM8vR2tE5yH1nJ7bK4sQ
9xW6lP0zF3tG8mC5vJ2nR7yB1xS4zH0kW8lQ6tF9nB3pE7cJ2vR5yH8mJ4zK1nB7qF3xVt
R8wP0sL2cJ6yE1nG7qB4zK8mP1vF5tR2sH9cW6yJ3nE8qK7tB1xV4zL0sF2gP6mH9nJ3cB
7wR1yV5tS8xK2zL4nB6qF0pW7J3cM8vR2tE5yH1nJ7bK4sQ9xW6lP0zF3tG8mC5vJ2nR7y
B1xS4zH0kW8lQ6tF9nB3pE7cJ2vR5yH8mJ4zK1nB7qF3xVtR8wP0sL2cJ6yE1nG7qB4zK8
mP1vF5tR2sH9cW6yJ3nE8qK7tB1xV4zL0sF2gP6mH9nJ3cB7wR1yV5tS8xK2zL4nB6qF0p
W7J3cM8vR2tE5yH1nJ7bK4sQ9xW6lP0zF3tG8mC5vJ2nR7yB1xS4zH0kW8lQ6tF9nB3pE7
cJ2vR5yH8mJ4zK1nB7qF3xVtR8wP0sL2cJ6yE1nG7qB4zK8mP1vF5tR2sH9cW6yJ3nE8qK7
tB1xV4zL0sF2gP6mH9nJ3cB7wR1yV5tS8xK2zL4nB6qF0pW7J3cM8vR2tE5yH1nJ7bK4sQ
9xW6lP0zF3tG8mC5vJ2nR7yB1xS4zH0kW8lQ6tF9nB3pE7cJ2vR5yH8mJ4zK1nB7qF3xVt
R8wP0sL2cJ6yE1nG7qB4zK8mP1vF5tR2sH9cW6yJ3nE8qK7tB1xV4zL0sF2gP6mH9nJ3cA
=="

------=_Part_0_12345678.20241118--
"""
    sha256 = write_eml(samples_dir / "invoice_malware.eml", invoice_malware)
    print(f"invoice_malware.eml: {sha256[:16]}...")

    # 7. tor_origin.eml - Tor exit IP in Received chain
    tor_origin = """From: "Dark Web Market" <deals@tornode.onion>
To: buyer@marketplace.com
Subject: Exclusive Offer - Bitcoin Only
Message-ID: <tor-dark-deal@anonym.onion>
Date: Mon, 19 Nov 2024 06:00:00 +0000
Received: from tornode.onion (tor-exit-203-0-113-100.example [203.0.113.100])
    by mx.example.com (Postfix) with ESMTP id YZAB9012
    for <buyer@marketplace.com>; Mon, 19 Nov 2024 06:00:30 +0000
Received: from unknown (unknown [203.0.113.100])
    by tornode.onion (Postfix) with ESMTP
    for <buyer@marketplace.com>; Mon, 19 Nov 2024 06:00:00 +0000

Premium product available:
- Brand X Item (Batch 4567)
- Price: 0.5 BTC

Contact: @darkbuyer on Torchat

Limited stock available.

---
DISCLAIMER: This is an automated message.
"""
    sha256 = write_eml(samples_dir / "tor_origin.eml", tor_origin)
    print(f"tor_origin.eml: {sha256[:16]}...")

    # 8-10. Campaign emails - sharing IP and Reply-To
    campaign_email_1 = """From: "Service Update" <updates@service-update.net>
To: user1@example.com
Subject: Important: Service Update Required
Message-ID: <camp1-2024@example.com>
Date: Mon, 19 Nov 2024 08:00:00 +0000
Reply-To: support@service-update.net
Received: from mail.service-update.net (mail.service-update.net [198.51.100.1])
    by mx.example.com (Postfix) with ESMTP id CAMP001
    for <user1@example.com>; Mon, 19 Nov 2024 08:00:02 +0000

Dear User,

A critical service update is required for your account.

Please visit: https://service-update.net/verify-login

Failure to update will result in service interruption.

Best regards,
Service Update Team
"""
    write_eml(samples_dir / "campaign_a1.eml", campaign_email_1)
    print(f"campaign_a1.eml: {hashlib.sha256(campaign_email_1.encode()).hexdigest()[:16]}...")

    campaign_email_2 = """From: "Account Alert" <alerts@service-update.net>
To: user2@example.com
Subject: Action Required: Account Verification
Message-ID: <camp2-2024@example.com>
Date: Mon, 19 Nov 2024 10:30:00 +0000
Reply-To: support@service-update.net
Received: from mail.service-update.net (mail.service-update.net [198.51.100.1])
    by mx.example.com (Postfix) with ESMTP id CAMP002
    for <user2@example.com>; Mon, 19 Nov 2024 10:30:05 +0000

Your account requires immediate verification.

Click here to verify: https://service-update.net/verify-login

Do not ignore this message.

Security Team
"""
    write_eml(samples_dir / "campaign_a2.eml", campaign_email_2)
    print(f"campaign_a2.eml: {hashlib.sha256(campaign_email_2.encode()).hexdigest()[:16]}...")

    campaign_email_3 = """From: "System Notification" <notice@service-update.net>
To: user3@example.com
Subject: Urgent: Security Protocol Update
Message-ID: <camp3-2024@example.com>
Date: Mon, 19 Nov 2024 14:00:00 +0000
Reply-To: support@service-update.net
Received: from mail.service-update.net (mail.service-update.net [198.51.100.1])
    by mx.example.com (Postfix) with ESMTP id CAMP003
    for <user3@example.com>; Mon, 19 Nov 2024 14:00:10 +0000

A security protocol update has been deployed.

Please verify your credentials: https://service-update.net/verify-login

This is mandatory for all accounts.

System Administrator
"""
    write_eml(samples_dir / "campaign_a3.eml", campaign_email_3)
    print(f"campaign_a3.eml: {hashlib.sha256(campaign_email_3.encode()).hexdigest()[:16]}...")

    # Write Tor exit list (minimal)
    tor_list_path = Path(__file__).parent.parent / "data" / "tor_exit_list.txt"
    tor_list_path.parent.mkdir(exist_ok=True)
    tor_list_path.write_text("198.51.100.1\n")
    print("tor_exit_list.txt: cached")

    print("\nAll samples generated successfully!")


if __name__ == "__main__":
    main()
