"""Screenshot OCR Service with OpenCV preprocessing + RapidOCR/Tesseract + QR detection (SRS 3.2)."""

from __future__ import annotations

import shutil
from typing import Any

import cv2
import numpy as np
from PIL import Image
import io

from app.services.qr_scanner import decode_qr_from_image_bytes

_RAPID_OCR = None


def _get_rapid_ocr():
    global _RAPID_OCR
    if _RAPID_OCR is None:
        from rapidocr_onnxruntime import RapidOCR
        _RAPID_OCR = RapidOCR()
    return _RAPID_OCR


def preprocess_screenshot_cv2(image_bytes: bytes) -> tuple[np.ndarray, np.ndarray, list[str]]:
    """Preprocess screenshot with OpenCV (upscale if needed, denoise, CLAHE contrast) for higher OCR accuracy."""
    steps: list[str] = []
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    bgr = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if bgr is None:
        raise ValueError("Invalid or unsupported image file")

    h, w = bgr.shape[:2]
    # Upscale smaller mobile screenshots for crisp text edges
    if max(h, w) < 900:
        bgr = cv2.resize(bgr, None, fx=1.75, fy=1.75, interpolation=cv2.INTER_CUBIC)
        steps.append("bicubic_upscale_1.75x")

    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    steps.append("grayscale")

    denoised = cv2.bilateralFilter(gray, 5, 50, 50)
    steps.append("bilateral_denoise")

    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    enhanced = clahe.apply(denoised)
    steps.append("clahe_contrast")

    thresh = cv2.adaptiveThreshold(
        enhanced, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 21, 11
    )
    steps.append("adaptive_threshold")

    return bgr, thresh, steps


def extract_text_from_screenshot(image_bytes: bytes, lang: str = "en") -> dict[str, Any]:
    """Run OpenCV preprocessing + RapidOCR (or Tesseract if binary present) and check for embedded QR codes."""
    bgr, thresh, prep_steps = preprocess_screenshot_cv2(image_bytes)
    qr_payloads = decode_qr_from_image_bytes(image_bytes)

    extracted_lines: list[str] = []
    confidences: list[float] = []
    engine_used = "rapidocr_onnx"

    # Try Tesseract first only if executable is installed AND non-English Indic script requested
    tesseract_bin = shutil.which("tesseract")
    tess_lang_map = {
        "en": "eng",
        "ml": "mal+eng",
        "hi": "hin+eng",
        "ta": "tam+eng",
        "kn": "kan+eng",
        "te": "tel+eng",
        "bn": "ben+eng",
        "mr": "mar+eng",
    }
    if tesseract_bin and lang != "en":
        try:
            import pytesseract
            pil_img = Image.fromarray(thresh)
            txt = pytesseract.image_to_string(pil_img, lang=tess_lang_map.get(lang, "eng"))
            if txt and txt.strip():
                extracted_lines = [l.strip() for l in txt.splitlines() if l.strip()]
                confidences = [0.85]
                engine_used = f"tesseract ({tess_lang_map.get(lang, 'eng')})"
        except Exception:
            extracted_lines = []

    if not extracted_lines:
        ocr = _get_rapid_ocr()
        # Run on enhanced BGR (better for dark-mode WhatsApp screenshots!) and fallback to thresholded image
        result, _ = ocr(bgr)
        if not result:
            result, _ = ocr(cv2.cvtColor(thresh, cv2.COLOR_GRAY2BGR))
        if result:
            for box_info in result:
                # RapidOCR returns [box, text, score]
                if len(box_info) >= 3:
                    txt = str(box_info[1]).strip()
                    score = float(box_info[2])
                    if txt:
                        extracted_lines.append(txt)
                        confidences.append(score)

    extracted_text = "\n".join(extracted_lines).strip()
    avg_conf = round(float(np.mean(confidences)), 4) if confidences else 0.0

    return {
        "extracted_text": extracted_text,
        "line_count": len(extracted_lines),
        "ocr_confidence": avg_conf,
        "ocr_engine": engine_used,
        "preprocessing_steps": prep_steps,
        "qr_payloads_found": qr_payloads,
        "review_required": True,
        "review_instruction": "Please review and edit the extracted text if needed before confirming threat analysis (SRS 3.2).",
    }
