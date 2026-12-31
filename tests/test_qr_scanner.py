
from utils.qr_scanner import scan_qr_code
from io import BytesIO


def test_empty_image():
    image = BytesIO(b"")

    result = scan_qr_code(image)

    assert result["success"] is False


def test_invalid_image():
    image = BytesIO(b"not a valid image")

    result = scan_qr_code(image)

    assert result["success"] is False
