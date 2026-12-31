
import cv2
import numpy as np


def scan_qr_code(image_file):
    """
    Extract text or URL from an uploaded QR-code image.
    """

    try:
        image_bytes = image_file.read()

        if not image_bytes:
            return {
                "success": False,
                "content": None,
                "message": "The uploaded image is empty."
            }

        image_array = np.frombuffer(image_bytes, np.uint8)
        image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)

        if image is None:
            return {
                "success": False,
                "content": None,
                "message": "Invalid image file."
            }

        detector = cv2.QRCodeDetector()

        content, points, _ = detector.detectAndDecode(image)

        if not content:
            return {
                "success": False,
                "content": None,
                "message": "No readable QR code found."
            }

        return {
            "success": True,
            "content": content,
            "message": "QR code successfully scanned."
        }

    except Exception:
        return {
            "success": False,
            "content": None,
            "message": "Unable to process the QR image."
        }
