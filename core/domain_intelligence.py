
import socket
import ssl
from urllib.parse import urlparse
from datetime import datetime, timezone


def analyze_domain(url):
    """
    Analyse domain availability, DNS resolution,
    HTTPS support and SSL certificate information.
    """

    findings = []
    result = {
        "valid": False,
        "domain": None,
        "reachable": False,
        "dns_resolved": False,
        "https_supported": False,
        "certificate_valid": False,
        "findings": findings
    }

    if not url or not url.strip():
        findings.append("No URL provided.")
        return result

    url = url.strip()

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            raise ValueError("Missing hostname")

        hostname = hostname.encode("idna").decode("ascii")

        result["valid"] = True
        result["domain"] = hostname

    except (ValueError, UnicodeError):
        findings.append("Invalid URL or domain format.")
        return result

    # Check DNS resolution
    try:
        socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM
        )

        result["dns_resolved"] = True
        findings.append("Domain successfully resolved through DNS.")

    except (socket.gaierror, OSError):
        findings.append(
            "Domain could not be resolved through DNS."
        )

        return result

    # Check whether HTTPS is available
    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, 443),
            timeout=5
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as secure_connection:

                certificate = secure_connection.getpeercert()

                result["https_supported"] = True
                result["certificate_valid"] = True
                result["reachable"] = True

                findings.append(
                    "HTTPS connection and certificate verification succeeded."
                )

                # Certificate expiration information
                expiry = certificate.get("notAfter")

                if expiry:

                    expiry_date = datetime.strptime(
                        expiry,
                        "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=timezone.utc)

                    if expiry_date < datetime.now(timezone.utc):

                        result["certificate_valid"] = False

                        findings.append(
                            "SSL certificate has expired."
                        )

                    else:

                        findings.append(
                            "SSL certificate is currently valid."
                        )

    except (OSError, ssl.SSLError, ValueError):

        findings.append(
            "HTTPS connection or certificate verification failed."
        )

    return result
