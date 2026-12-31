
from core.consistency_checker import check_message_url_consistency


def test_matching_brand_and_url():

    result = check_message_url_consistency(
        "Your Amazon account needs attention.",
        "https://amazon.com"
    )

    assert result["valid"] is True
    assert result["mismatch"] is False
    assert result["score"] == 0


def test_mismatched_brand_and_url():

    result = check_message_url_consistency(
        "Your Amazon account is suspended.",
        "https://fake-example.com"
    )

    assert result["valid"] is True
    assert result["mismatch"] is True
    assert result["score"] > 0


def test_suspicious_brand_domain():

    result = check_message_url_consistency(
        "Your PayPal account is blocked.",
        "https://paypal-security-example.com"
    )

    assert result["mismatch"] is True
    assert result["score"] > 0


def test_legitimate_brand_subdomain():

    result = check_message_url_consistency(
        "Your Google account needs verification.",
        "https://accounts.google.com"
    )

    assert result["mismatch"] is False
    assert result["score"] == 0


def test_message_without_supported_brand():

    result = check_message_url_consistency(
        "Click here to read the latest news.",
        "https://example.com"
    )

    assert result["valid"] is True
    assert result["mismatch"] is False
    assert result["score"] == 0


def test_empty_message():

    result = check_message_url_consistency(
        "",
        "https://example.com"
    )

    assert result["valid"] is True
    assert result["score"] == 0


def test_empty_url():

    result = check_message_url_consistency(
        "Your Amazon account is suspended.",
        ""
    )

    assert result["valid"] is False
