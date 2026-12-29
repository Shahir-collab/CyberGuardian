"""Tests for Screenshot OCR (OpenCV + RapidOCR), Voice Audio, and Video Deepfake Screening (Module 14)."""

from __future__ import annotations

import io
import os
import tempfile
import wave

import cv2
import numpy as np
import qrcode
from PIL import Image, ImageDraw, ImageFont


def _make_screenshot_png(lines: list[str]) -> bytes:
    img = Image.new("RGB", (900, 320), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default(size=24) if hasattr(ImageFont, "load_default") else ImageFont.load_default()
    y = 30
    for line in lines:
        draw.text((30, y), line, fill=(10, 10, 10), font=font)
        y += 45
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_screenshot_ocr_extract_and_scam_detection(client):
    png_bytes = _make_screenshot_png([
        "URGENT SBI ALERT",
        "Your bank account will be blocked in 24 hours.",
        "Install AnyDesk and share OTP immediately!",
    ])
    resp = client.post(
        "/api/analyze/ocr",
        files={"file": ("whatsapp_shot.png", png_bytes, "image/png")},
        data={"language": "en", "auto_analyze": "true"},
    )
    assert resp.status_code == 200
    body = resp.json()
    ocr = body["ocr"]
    assert ocr["review_required"] is True
    assert len(ocr["extracted_text"]) > 15
    assert "blocked" in ocr["extracted_text"].lower() or "anydesk" in ocr["extracted_text"].lower() or "sbi" in ocr["extracted_text"].lower()
    assert body["analysis"] is not None
    assert body["analysis"]["risk_level"] in ("High", "Critical")


def test_screenshot_ocr_also_detects_embedded_qr(client):
    qr_img = qrcode.make("upi://pay?pa=helpdesk@okicici&pn=PrizeClaim&am=2000").convert("RGB")
    buf = io.BytesIO()
    qr_img.save(buf, format="PNG")
    resp = client.post(
        "/api/analyze/ocr",
        files={"file": ("qr_shot.png", buf.getvalue(), "image/png")},
        data={"auto_analyze": "false"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["qr_analyses"]) == 1
    assert body["qr_analyses"][0]["payee_details"]["vpa"] == "helpdesk@okicici"


def test_audio_and_video_module_14_screening(client):
    # Create valid 0.2s WAV audio
    wav_buf = io.BytesIO()
    with wave.open(wav_buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        wf.writeframes(np.zeros(3200, dtype=np.int16).tobytes())

    resp_aud = client.post(
        "/api/analyze/audio",
        files={"file": ("call.wav", wav_buf.getvalue(), "audio/wav")},
        data={"transcript": "This is CBI officer. You are under digital arrest. Transfer Rs 50000 via UPI now."},
    )
    assert resp_aud.status_code == 200
    a_aud = resp_aud.json()["analysis"]
    assert a_aud["audio_metadata"]["sample_rate"] == 16000
    assert a_aud["risk_level"] in ("High", "Critical")

    # Create valid short AVI video
    with tempfile.NamedTemporaryFile(suffix=".avi", delete=False) as tf:
        vid_path = tf.name
    try:
        out = cv2.VideoWriter(vid_path, cv2.VideoWriter_fourcc(*"MJPG"), 10.0, (160, 120))
        for i in range(6):
            frame = np.full((120, 160, 3), 80 + i * 10, dtype=np.uint8)
            out.write(frame)
        out.release()
        with open(vid_path, "rb") as fh:
            vid_bytes = fh.read()
    finally:
        if os.path.exists(vid_path):
            os.unlink(vid_path)

    resp_vid = client.post(
        "/api/analyze/video",
        files={"file": ("call.avi", vid_bytes, "video/avi")},
        data={"transcript": "Stay on Skype video call, do not inform family"},
    )
    assert resp_vid.status_code == 200
    a_vid = resp_vid.json()["analysis"]
    assert a_vid["video_metadata"]["frames"] >= 1
    assert "never treat" in a_vid["uncertainty_disclaimer"].lower()
