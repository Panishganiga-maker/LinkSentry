
import re
from urllib.parse import urlparse


# Supported brands and their official domains
BRAND_DOMAINS = {
    "Google": "google.com",
    "Microsoft": "microsoft.com",
    "Amazon": "amazon.com",
    "PayPal": "paypal.com",
    "Facebook": "facebook.com",
    "Instagram": "instagram.com",
    "Apple": "apple.com",
    "Netflix": "netflix.com"
}


def extract_brands(message):
    """Find supported brand names mentioned in a message."""

    detected_brands = []

    for brand in BRAND_DOMAINS:

        pattern = r"\b" + re.escape(brand) + r"\b"

        if re.search(pattern, message, re.IGNORECASE):
            detected_brands.append(brand)

    return detected_brands


def check_message_url_consistency(message, url):
    """
    Compare brands mentioned in a message with the URL domain.
    """

    findings = []
    score = 0

    if not url or not url.strip():

        return {
            "score": 0,
            "detected_brands": [],
            "mismatch": False,
            "findings": ["No URL provided for consistency checking."],
            "valid": False
        }

    if not message or not message.strip():

        return {
            "score": 0,
            "detected_brands": [],
            "mismatch": False,
            "findings": ["No message provided for consistency checking."],
            "valid": True
        }

    url = url.strip()

    if "://" not in url:
        url = "https://" + url

    try:

        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            raise ValueError("Invalid hostname")

        hostname = hostname.lower().rstrip(".")

        detected_brands = extract_brands(message)

        # No supported brand mentioned in the message
        if not detected_brands:

            return {
                "score": 0,
                "detected_brands": [],
                "mismatch": False,
                "findings": [
                    "No supported brand name found in the message."
                ],
                "valid": True
            }

        # Check whether every mentioned brand matches the URL
        mismatched_brands = []

        for brand in detected_brands:

            official_domain = BRAND_DOMAINS[brand]

            if not (
                hostname == official_domain
                or hostname.endswith("." + official_domain)
            ):

                mismatched_brands.append(brand)

        if mismatched_brands:

            score = min(35 * len(mismatched_brands), 70)

            for brand in mismatched_brands:

                findings.append(
                    f"Message mentions {brand}, but the URL "
                    f"does not belong to its official domain "
                    f"({BRAND_DOMAINS[brand]})."
                )

            findings.append(
                "The message and website identity do not match. "
                "This may indicate brand impersonation."
            )

            mismatch = True

        else:

            findings.append(
                "The mentioned brand matches its official domain."
            )

            mismatch = False

        return {
            "score": score,
            "detected_brands": detected_brands,
            "mismatch": mismatch,
            "findings": findings,
            "valid": True
        }

    except (ValueError, UnicodeError):

        return {
            "score": 0,
            "detected_brands": [],
            "mismatch": False,
            "findings": ["Invalid URL format."],
            "valid": False
        }
