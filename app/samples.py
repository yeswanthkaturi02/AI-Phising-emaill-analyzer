"""Curated sample emails for testing, demonstration, and evaluation."""

from __future__ import annotations

SAMPLES = {
    "paypal_phishing": {
        "id": "paypal_phishing",
        "name": "PayPal Account Suspension (Phishing)",
        "badge": "High Threat",
        "badge_color": "danger",
        "description": "Urgent account lock threat with SPF/DMARC failure, brand spoofing, and credentials lure pointing to an IP address with userinfo @ trick.",
        "eml": """From: "PayPal Support" <security@paypa1-verify.xyz>
To: victim@example.com
Subject: URGENT: Your account will be suspended - verify now
Reply-To: collect@example.net
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypa1-verify.xyz; dmarc=fail
Content-Type: text/plain; charset=utf-8

Dear customer,

Your account has been locked due to suspicious login attempts.
You must verify your password and credentials within 24 hours to prevent permanent suspension:

https://paypal.com@203.0.113.9/login

Failure to verify immediately will result in penalties and account closure.

Regards,
PayPal Fraud Team
"""
    },
    "ceo_fraud_bec": {
        "id": "ceo_fraud_bec",
        "name": "CEO Emergency Wire Transfer (BEC)",
        "badge": "Suspicious",
        "badge_color": "warn",
        "description": "Business Email Compromise (BEC) scenario impersonating executive management requesting urgent confidential wire transfer and payment change.",
        "eml": """From: "Robert Vance, Chief Executive Officer" <ceo.office.vance@gmail.com>
To: finance@example.com
Subject: Confidential Task: Urgent wire transfer required today
Reply-To: private-desk@secure-exec-mail.net
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=none
Content-Type: text/plain; charset=utf-8

Hello Finance Team,

Are you at your desk right now? I am currently in an offsite executive board meeting and unable to take phone calls.

We have an urgent payment change for an international vendor that must be settled today. Please execute an immediate wire transfer of $14,250 using the updated bank details.

Please keep this strictly confidential between us until the contract announcement tomorrow. Do not discuss this with the rest of the team yet.

Confirm once sent and email the transfer receipt to this thread.

Best regards,
Robert Vance
Chief Executive Officer
"""
    },
    "dhl_malware_invoice": {
        "id": "dhl_malware_invoice",
        "name": "DHL Parcel Delivery Hold (Malicious Attachment)",
        "badge": "Critical Threat",
        "badge_color": "danger",
        "description": "Fake logistics delivery alert carrying an Office macro-enabled document and urgent threats of parcel return.",
        "eml": """From: "DHL Global Mail" <tracking-service@dhl-express-notice.xyz>
To: victim@example.com
Subject: ACTION REQUIRED: Parcel on hold - download clearance invoice
Reply-To: support@customs-clearance-desk.org
Authentication-Results: mx.example.com; spf=fail; dmarc=fail
Content-Type: multipart/mixed; boundary="====BOUNDARY===="

--====BOUNDARY====
Content-Type: text/plain; charset=utf-8

Dear customer,

Your package #DHL-883921 is held at customs. Action required immediately within 24 hours.
Please download and review the attached invoice to prevent customs penalties and shipment forfeiture.

Click here to track: http://bit.ly/dhl-customs-track

--====BOUNDARY====
Content-Type: application/vnd.ms-excel.sheet.macroEnabled.12
Content-Disposition: attachment; filename="Customs_Clearance_Invoice.xlsm"

0M8R4KGxGuEAAAAAAAAAAAAAAAAAAAAAPgADAP7/CQAGAAAAAAAAAAAAAAABAAAAAQAAAAAAAAAA
--====BOUNDARY====--
"""
    },
    "benign_corporate_meeting": {
        "id": "benign_corporate_meeting",
        "name": "Legitimate Project Catch-up (Benign)",
        "badge": "Safe",
        "badge_color": "ok",
        "description": "Routine internal collaboration message with valid SPF, DKIM, DMARC authentication and clean links.",
        "eml": """From: "Alice Smith" <alice@example.com>
To: bob@example.com
Subject: Quick sync & lunch tomorrow?
Reply-To: alice@example.com
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain; charset=utf-8

Hi Bob,

Are we still on for our project catch-up tomorrow at noon?
Here is the document we reviewed yesterday:
https://github.com/example/project

Let me know if this time still works for you.

Best,
Alice
"""
    }
}
