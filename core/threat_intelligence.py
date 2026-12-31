
import time
import urllib.request
import urllib.error

from pathlib import Path
from urllib.parse import urlsplit, unquote


# Public threat intelligence feeds.
# No API keys or paid subscriptions are required for these endpoints.
SOURCES = {
    "OpenPhish": {
        "url": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
        "type": "url",
    },
    "Phishunt": {
        "url": "https://raw.githubusercontent.com/0xDanielLopez/phishunt-feed/main/feed.txt",
        "type": "url",
    },
    "DigitalSide URLs": {
        "url": "https://osint.digitalside.it/Threat-Intel/lists/latesturls.txt",
        "type": "url",
    },
    "DigitalSide Domains": {
        "url": "https://osint.digitalside.it/Threat-Intel/lists/latestdomains.txt",
        "type": "domain",
    },
}

CACHE_DURATION = 6 * 60 * 60
MAX_FEED_SIZE = 25 * 1024 * 1024
REQUEST_TIMEOUT = 12

CACHE_DIR = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "threat_feeds"
)


def normalize_input(url):
    """Validate and normalize the submitted URL."""

    if not url or not url.strip():
        return None

    url = url.strip()

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return None

        if not parsed.hostname:
            return None

        hostname = parsed.hostname.encode("idna").decode("ascii").lower()

        if not hostname or "." not in hostname:
            return None

        path = unquote(parsed.path or "/")

        return {
            "host": hostname.rstrip("."),
            "path": path,
        }

    except (ValueError, UnicodeError):
        return None


def parse_feed(content, feed_type):
    """Convert feed entries into domain and URL indicators."""

    domains = set()
    urls = set()

    for line in content.splitlines():

        line = line.strip()

        if not line or line.startswith("#"):
            continue

        if "," in line:
            continue

        if feed_type == "domain":
            indicator = normalize_input(line)

            if indicator:
                domains.add(indicator["host"])

            continue

        indicator = normalize_input(line)

        if not indicator:
            continue

        host = indicator["host"]
        path = indicator["path"]

        # Root URLs represent a domain-level indicator.
        if path == "/":
            domains.add(host)
        else:
            urls.add((host, path))

    return domains, urls


def download_feed(source):
    """Download one public feed."""

    request = urllib.request.Request(
        source["url"],
        headers={
            "User-Agent": "LinkSentry/2.0",
            "Accept": "text/plain",
        },
    )

    with urllib.request.urlopen(
        request,
        timeout=REQUEST_TIMEOUT
    ) as response:

        if response.status != 200:
            raise OSError("Feed download failed.")

        data = response.read(MAX_FEED_SIZE + 1)

    if len(data) > MAX_FEED_SIZE:
        raise ValueError("Feed exceeds the permitted size.")

    return data.decode("utf-8")


def load_source(name, source):
    """Load one feed using its own cache."""

    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    cache_file = CACHE_DIR / (
        name.lower().replace(" ", "_") + ".txt"
    )

    # Use a fresh cache when available.
    if cache_file.exists():

        age = time.time() - cache_file.stat().st_mtime

        if age < CACHE_DURATION:

            try:
                content = cache_file.read_text(
                    encoding="utf-8"
                )

                domains, urls = parse_feed(
                    content,
                    source["type"]
                )

                if domains or urls:
                    return domains, urls, "Cached", True

            except (OSError, UnicodeError):
                pass

    # Try to download an updated feed.
    try:

        content = download_feed(source)

        domains, urls = parse_feed(
            content,
            source["type"]
        )

        if not domains and not urls:
            raise ValueError("Feed contains no valid indicators.")

        temporary_file = cache_file.with_suffix(".tmp")

        temporary_file.write_text(
            content,
            encoding="utf-8"
        )

        temporary_file.replace(cache_file)

        return domains, urls, "Live", True

    except (
        OSError,
        urllib.error.URLError,
        UnicodeError,
        ValueError,
    ):

        # Use an older cache if the source is unavailable.
        if cache_file.exists():

            try:
                content = cache_file.read_text(
                    encoding="utf-8"
                )

                domains, urls = parse_feed(
                    content,
                    source["type"]
                )

                if domains or urls:
                    return domains, urls, "Stale cache", True

            except (OSError, UnicodeError):
                pass

        return set(), set(), "Unavailable", False


def match_indicator(host, path, domains, urls):
    """Match a URL against domain and URL indicators."""

    # Exact malicious domain or its subdomains.
    for domain in domains:

        if (
            host == domain
            or host.endswith("." + domain)
        ):
            return "Domain match"

    # Exact hostname and path match.
    if (host, path) in urls:
        return "URL match"

    return None


def check_threat_intelligence(url):
    """Check a submitted URL against all configured public feeds."""

    indicator = normalize_input(url)

    if not indicator:

        return {
            "valid": False,
            "checked": False,
            "is_phishing": False,
            "is_suspicious": False,
            "sources_checked": [],
            "sources_unavailable": [],
            "matches": [],
            "findings": ["Invalid URL format."],
            "feed_status": "Not checked",
        }

    host = indicator["host"]
    path = indicator["path"]

    matches = []
    sources_checked = []
    sources_unavailable = []
    source_status = {}

    for name, source in SOURCES.items():

        domains, urls, status, available = load_source(
            name,
            source
        )

        source_status[name] = status

        if not available:
            sources_unavailable.append(name)
            continue

        sources_checked.append(name)

        match_type = match_indicator(
            host,
            path,
            domains,
            urls
        )

        if match_type:

            matches.append({
                "source": name,
                "match_type": match_type,
            })

    # OpenPhish is treated as a phishing-feed match.
    confirmed_phishing = any(
        item["source"] == "OpenPhish"
        for item in matches
    )

    suspicious_match = bool(matches) and not confirmed_phishing

    findings = []

    for item in matches:

        findings.append(
            f"{item['source']} reported this indicator "
            f"({item['match_type']})."
        )

    if not matches and sources_checked:

        findings.append(
            "No match was found in the available threat feeds. "
            "This does not prove that the website is safe."
        )

    if sources_unavailable:

        findings.append(
            "Some intelligence sources could not be checked: "
            + ", ".join(sources_unavailable)
        )

    if not sources_checked:

        findings.append(
            "No threat intelligence source was available. "
            "The URL could not be verified."
        )

    return {
        "valid": True,
        "checked": bool(sources_checked),
        "is_phishing": confirmed_phishing,
        "is_suspicious": suspicious_match,
        "sources_checked": sources_checked,
        "sources_unavailable": sources_unavailable,
        "matches": matches,
        "findings": findings,
        "feed_status": source_status,
    }
