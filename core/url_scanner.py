
import re
from urllib.parse import urlparse, unquote


def scan_url(url):
    """
    Analyze a URL for suspicious characteristics.
    Returns detected warnings and a risk score.
    """

    findings = []
    score = 0

    url = url.strip()

    if not url:
        return {
            "url": url,
            "score": 0,
            "findings": ["Please enter a URL."],
            "valid": False
        }

    # Add a scheme if the user does not provide one
    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname:
        return {
            "url": url,
            "score": 0,
            "findings": ["Invalid URL format."],
            "valid": False
        }

    # Check whether HTTPS is missing
    if parsed.scheme.lower() != "https":
        score += 10
        findings.append("URL does not use HTTPS.")

    # Check for IP address as hostname
    ipv4_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

    if re.match(ipv4_pattern, hostname):
        score += 25
        findings.append("URL uses an IP address instead of a domain name.")

    # Check URL length
    if len(url) > 100:
        score += 10
        findings.append("URL is unusually long.")

    # Check suspicious keywords
    suspicious_keywords = [
        "login",
        "verify",
        "secure",
        "update",
        "password",
        "account",
        "bank",
        "free",
        "prize"
    ]

    lower_url = unquote(url).lower()

    for keyword in suspicious_keywords:
        if keyword in lower_url:
            score += 10
            findings.append(
                f"Suspicious keyword detected: {keyword}"
            )

    # Check for @ symbol
    if "@" in parsed.netloc:
        score += 20
        findings.append(
            "URL contains an @ symbol that may hide the actual destination."
        )

    # Check for excessive subdomains
    if len(hostname.split(".")) > 4:
        score += 15
        findings.append("URL contains an unusually large number of subdomains.")

    score = min(score, 100)

    if not findings:
        findings.append("No suspicious patterns detected by basic URL checks.")

    return {
        "url": url,
        "score": score,
        "findings": findings,
        "valid": True
    }
