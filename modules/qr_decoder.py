import cv2
import numpy as np
from PIL import Image
from pathlib import Path
from typing import Union, Dict, Any, Optional
import io


def _load_image_as_bgr(image_input: Union[str, Path, bytes, Image.Image, np.ndarray, Any]) -> Optional[np.ndarray]:
    """
    Converts various input types (file path, Streamlit UploadedFile, PIL Image,
    bytes, or numpy array) into an OpenCV BGR numpy array.
    Handles transparent PNGs safely by compositing them onto a white background.
    """
    if isinstance(image_input, np.ndarray):
        if image_input.ndim == 2:
            return cv2.cvtColor(image_input, cv2.COLOR_GRAY2BGR)
        if image_input.shape[2] == 4:
            return cv2.cvtColor(image_input, cv2.COLOR_RGBA2BGR)
        return image_input.copy()

    pil_img = None

    if isinstance(image_input, (str, Path)):
        pil_img = Image.open(image_input)
    elif isinstance(image_input, Image.Image):
        pil_img = image_input
    elif isinstance(image_input, bytes):
        pil_img = Image.open(io.BytesIO(image_input))
    elif hasattr(image_input, "read"):
        # Supports Streamlit UploadedFile or standard file objects
        image_input.seek(0)
        pil_img = Image.open(io.BytesIO(image_input.read()))
    else:
        raise TypeError(f"Unsupported image input type: {type(image_input)}")

    # Handle PNGs with transparent backgrounds (prevents black-on-black QR failure)
    if pil_img.mode in ("RGBA", "LA") or (pil_img.mode == "P" and "transparency" in pil_img.info):
        alpha_img = pil_img.convert("RGBA")
        white_bg = Image.new("RGBA", alpha_img.size, (255, 255, 255, 255))
        pil_img = Image.alpha_composite(white_bg, alpha_img).convert("RGB")
    else:
        pil_img = pil_img.convert("RGB")

    rgb_array = np.array(pil_img)
    return cv2.cvtColor(rgb_array, cv2.COLOR_RGB2BGR)


def _add_white_border(img: np.ndarray, border_size: int = 40) -> np.ndarray:
    """Adds a white quiet-zone around cropped QR images so OpenCV can detect them."""
    color = [255, 255, 255] if img.ndim == 3 else 255
    return cv2.copyMakeBorder(
        img,
        top=border_size,
        bottom=border_size,
        left=border_size,
        right=border_size,
        borderType=cv2.BORDER_CONSTANT,
        value=color,
    )


def _try_decode(detector: cv2.QRCodeDetector, img: np.ndarray) -> Optional[str]:
    """Safely attempts to decode a QR code from an image."""
    try:
        data, bbox, _ = detector.detectAndDecode(img)
        if data and data.strip():
            return data.strip()
    except cv2.error:
        pass
    return None


def decode_qr(image_input: Union[str, Path, bytes, Image.Image, np.ndarray, Any]) -> Dict[str, Any]:
    """
    Decodes a QR code using a multi-pass OpenCV strategy:
      Pass 1: Original image with white quiet-zone border
      Pass 2: Grayscale + Gaussian blur + Otsu thresholding (helps with shadows/glare)
      Pass 3: Upscaled 2x image (helps with small/low-resolution QR screenshots)

    Returns:
        dict: {
            "success": bool,
            "payload": str or None,
            "method": str or None,
            "error": str or None
        }
    """
    try:
        bgr_img = _load_image_as_bgr(image_input)
        if bgr_img is None or bgr_img.size == 0:
            return {"success": False, "payload": None, "method": None, "error": "Empty or invalid image."}
    except Exception as e:
        return {"success": False, "payload": None, "method": None, "error": f"Failed to load image: {str(e)}"}

    detector = cv2.QRCodeDetector()

    # Pass 1: Standard image with padded quiet zone
    padded_bgr = _add_white_border(bgr_img)
    payload = _try_decode(detector, padded_bgr)
    if payload:
        return {"success": True, "payload": payload, "method": "standard", "error": None}

    # Pass 2: Grayscale + Otsu binary threshold (good for uneven lighting/camera photos)
    gray = cv2.cvtColor(padded_bgr, cv2.COLOR_BGR2GRAY)
    blurred = cv2.GaussianBlur(gray, (5, 5), 0)
    _, thresh = cv2.threshold(blurred, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    payload = _try_decode(detector, thresh)
    if payload:
        return {"success": True, "payload": payload, "method": "threshold", "error": None}

    # Pass 3: Upscale 2x (good for tiny QR images)
    upscaled = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
    payload = _try_decode(detector, upscaled)
    if payload:
        return {"success": True, "payload": payload, "method": "upscaled", "error": None}

    return {
        "success": False,
        "payload": None,
        "method": None,
        "error": "No valid QR code detected. Try a clearer or better-lit image.",
    }


# Standalone test block
if __name__ == "__main__":
    import qrcode

    # Create a quick test QR in memory
    test_url = "https://example-bank-kyc-update.com/login"
    qr_img = qrcode.make(test_url).get_image()

    result = decode_qr(qr_img)
    print("Test Decode Result:", result)
