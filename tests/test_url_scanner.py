
from core.url_scanner import scan_url


def test_empty_url():
    result = scan_url("")
    assert result["valid"] is False


def test_ip_address_detection():
    result = scan_url("http://192.168.1.10/login")
    assert result["score"] > 0
    assert any("IP address" in item for item in result["findings"])


def test_normal_url():
    result = scan_url("https://example.com")
    assert result["valid"] is True
