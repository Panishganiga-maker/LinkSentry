
from urllib.parse import urlparse
from difflib import SequenceMatcher
import ipaddress


# Supported brands and their legitimate domains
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


def normalize_domain(domain):
    """Normalize a domain for comparison."""

    domain = domain.lower().strip().rstrip(".")

    if domain.startswith("www."):
        domain = domain[4:]

    return domain


def similarity(first, second):
    """Calculate similarity between two domain labels."""

    return SequenceMatcher(
        None,
        first.lower(),
        second.lower()
    ).ratio()


def analyze_brand(url):
    """
    Advanced brand impersonation and domain analysis.
    """

    findings = []
    score = 0
    detected_brand = None

    if not url or not url.strip():
        return {
            "score": 0,
            "brand": None,
            "findings": ["No URL provided."],
            "valid": False
        }

    url = url.strip()

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            raise ValueError("Missing hostname")

        hostname = normalize_domain(hostname)

        # Check whether the hostname is an IP address
        try:
            ipaddress.ip_address(hostname)

            return {
                "score": 0,
                "brand": None,
                "findings": [
                    "URL uses an IP address instead of a domain name."
                ],
                "valid": True
            }

        except ValueError:
            pass

        # Convert international domain names to ASCII
        ascii_hostname = hostname.encode("idna").decode("ascii")

        labels = hostname.split(".")

        # Detect Unicode / Punycode domains
        if any(label.startswith("xn--")
               for label in ascii_hostname.split(".")):

            score += 20

            findings.append(
                "Internationalized or Punycode domain detected. "
                "Check for possible Unicode lookalike characters."
            )

        # Check every supported brand
        for brand, legitimate_domain in BRAND_DOMAINS.items():

            legitimate_domain = normalize_domain(legitimate_domain)

            # Exact legitimate domain or its subdomain
            if (
                hostname == legitimate_domain
                or hostname.endswith("." + legitimate_domain)
            ):
                return {
                    "score": score,
                    "brand": brand,
                    "findings": [
                        f"Hostname belongs to the listed domain "
                        f"for {brand}."
                    ] + findings,
                    "valid": True
                }

            brand_label = legitimate_domain.split(".")[0]

            # Compare each hostname label with the brand name
            for label in labels:

                normalized_label = "".join(
                    character for character in label
                    if character.isalnum()
                )

                if not normalized_label:
                    continue

                ratio = similarity(
                    normalized_label,
                    brand_label
                )

                # Exact brand name or suspicious extra characters
                if brand_label in normalized_label:

                    detected_brand = brand
                    score += 35

                    findings.append(
                        f"Brand name {brand} appears inside a "
                        f"non-official domain label: {label}."
                    )

                    break

                # Similar spelling, such as paypa1
                elif (
                    len(normalized_label) >= 4
                    and ratio >= 0.78
                ):

                    detected_brand = brand
                    score += 30

                    findings.append(
                        f"Possible lookalike domain detected. "
                        f"'{label}' resembles the {brand} brand name."
                    )

                    break

            if detected_brand:
                break

        if not findings:

            findings.append(
                "No supported brand impersonation pattern detected."
            )

        score = min(score, 100)

        return {
            "score": score,
            "brand": detected_brand,
            "findings": findings,
            "valid": True
        }

    except (ValueError, UnicodeError):

        return {
            "score": 0,
            "brand": None,
            "findings": ["Invalid or unsupported domain format."],
            "valid": False
        }
