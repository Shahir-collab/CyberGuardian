"""Extended Voice & Video Scam / Deepfake Heuristic Analyzer (SRS Module 14: 3.41 & 3.42)."""

from __future__ import annotations

import io
import wave
from typing import Any

import cv2
import numpy as np
from sqlalchemy.orm import Session

from app.services.scam_detector import analyze_text


def analyze_audio_upload(
    audio_bytes: bytes,
    mime_type: str,
    transcript_hint: str | None = None,
    db: Session | None = None,
) -> dict[str, Any]:
    """Analyze uploaded voice/audio file metadata + transcript (Module 14: 3.41)."""
    audio_info: dict[str, Any] = {
        "mime_type": mime_type,
        "size_bytes": len(audio_bytes),
        "duration_seconds": None,
        "sample_rate": None,
        "channels": None,
        "rms_energy": None,
    }

    if mime_type == "audio/wav" or audio_bytes[:4] == b"RIFF":
        try:
            with wave.open(io.BytesIO(audio_bytes), "rb") as wf:
                frames = wf.getnframes()
                rate = wf.getframerate()
                channels = wf.getnchannels()
                sampwidth = wf.getsampwidth()
                raw = wf.readframes(min(frames, rate * 30))
                audio_info["sample_rate"] = rate
                audio_info["channels"] = channels
                audio_info["duration_seconds"] = round(frames / max(rate, 1), 2)
                if sampwidth == 2 and raw:
                    arr = np.frombuffer(raw, dtype=np.int16).astype(np.float32)
                    audio_info["rms_energy"] = round(float(np.sqrt(np.mean(arr ** 2))), 2)
        except Exception:
            pass

    transcript = (transcript_hint or "").strip()
    if transcript:
        text_analysis = analyze_text(transcript, db=db, source_type="audio")
        transcription_status = "transcript_analyzed"
    else:
        text_analysis = None
        transcription_status = "audio_metadata_only_no_local_whisper_weights"

    return {
        "module": "voice_scam_detection_extended",
        "audio_metadata": audio_info,
        "transcription_status": transcription_status,
        "transcript": transcript or None,
        "text_analysis": text_analysis,
        "risk_level": text_analysis["risk_level"] if text_analysis else "Low",
        "risk_score": text_analysis["risk_score"] if text_analysis else 15,
        "uncertainty_notice": (
            "Voice analysis uses submitted/transcribed speech indicators; when automatic ASR weights are not installed locally, "
            "provide call transcript alongside audio for full linguistic scam detection."
        ),
    }


def analyze_video_upload(
    video_bytes: bytes,
    mime_type: str,
    transcript_hint: str | None = None,
    db: Session | None = None,
) -> dict[str, Any]:
    """Perform preliminary video manipulation/deepfake frame heuristics with explicit uncertainty (SRS 3.42)."""
    import tempfile
    import os

    frame_count = 0
    fps = 0.0
    width = height = 0
    blur_scores: list[float] = []
    brightness_diffs: list[float] = []
    indicators: list[str] = []

    suffix = ".mp4" if "mp4" in mime_type else ".webm" if "webm" in mime_type else ".avi"
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(video_bytes)
            tmp_path = tmp.name

        cap = cv2.VideoCapture(tmp_path)
        if cap.isOpened():
            fps = float(cap.get(cv2.CAP_PROP_FPS) or 0.0)
            frame_count = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
            width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
            height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)

            prev_mean = None
            sampled = 0
            idx = 0
            step = max(1, frame_count // 12) if frame_count > 12 else 1
            while sampled < 12:
                ret, frame = cap.read()
                if not ret:
                    break
                if idx % step == 0:
                    gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                    lap_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())
                    blur_scores.append(lap_var)
                    mean_val = float(np.mean(gray))
                    if prev_mean is not None:
                        brightness_diffs.append(abs(mean_val - prev_mean))
                    prev_mean = mean_val
                    sampled += 1
                idx += 1
        cap.release()
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    sharpness_std = float(np.std(blur_scores)) if len(blur_scores) >= 2 else 0.0
    mean_sharpness = float(np.mean(blur_scores)) if blur_scores else 0.0
    flicker = float(np.max(brightness_diffs)) if brightness_diffs else 0.0

    heuristic_score = 15
    if blur_scores and mean_sharpness < 35.0:
        heuristic_score += 18
        indicators.append("Low spatial sharpness / heavy facial smoothing or re-encoding observed")
    if sharpness_std > 120.0:
        heuristic_score += 15
        indicators.append("Inconsistent frame-to-frame sharpness variance")
    if flicker > 25.0:
        heuristic_score += 15
        indicators.append("Abrupt inter-frame luminance jumps")

    transcript_res = analyze_text(transcript_hint, db=db, source_type="video") if transcript_hint and transcript_hint.strip() else None
    if transcript_res:
        heuristic_score = max(heuristic_score, transcript_res["risk_score"])
        indicators.extend(transcript_res.get("reasons", []))

    risk_score = min(100, heuristic_score)
    risk_level = "High" if risk_score >= 60 else "Medium" if risk_score >= 30 else "Low"

    return {
        "module": "video_deepfake_screening_future",
        "video_metadata": {
            "mime_type": mime_type,
            "size_bytes": len(video_bytes),
            "frames": frame_count,
            "fps": round(fps, 2),
            "resolution": f"{width}x{height}" if width and height else "unknown",
            "mean_laplacian_sharpness": round(mean_sharpness, 2),
            "sharpness_variance": round(sharpness_std, 2),
        },
        "risk_level": risk_level,
        "risk_score": risk_score,
        "indicators": indicators or ["No strong temporal/sharpness anomalies detected in sampled frames"],
        "transcript_analysis": transcript_res,
        "uncertainty_disclaimer": (
            "IMPORTANT (SRS 3.42): Video manipulation heuristics are preliminary indicators ONLY and can be wrong "
            "(compression, lighting, and camera artifacts trigger false signals). NEVER treat automated video scores as forensic proof."
        ),
    }
