#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Web tai nhac Suno - dan link, tai MP3/WAV. Chay: uvicorn app:app --host 0.0.0.0 --port 7860"""
import base64
import hashlib
import io
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

import requests
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from pydantic import BaseModel

INDEX_PATH = Path(__file__).parent / "index.html"

app = FastAPI(title="Tai nhac Suno")


@app.get("/", response_class=HTMLResponse)
def index():
    return INDEX_PATH.read_text(encoding="utf-8")


@app.get("/healthz")
def healthz():
    return {"ok": True}


class DownloadReq(BaseModel):
    url: str
    format: str = "mp3"


# ---- Giai ma Suno ----
# Suno dung AES-GCM, key duoc sinh tu password mac dinh + salt co dinh.
SUNO_PASSWORD = b"SunoMusic123!@#"
SUNO_SALT = b"suno-salt-2024"


def _derive_key() -> bytes:
    # PBKDF2-HMAC-SHA256, 10000 vong -> key 32 byte cho AES-256-GCM
    return hashlib.pbkdf2_hmac("sha256", SUNO_PASSWORD, SUNO_SALT, 10000, dklen=32)


def decrypt_suno_audio(data: bytes) -> bytes:
    """Thu giai ma AES-GCM. Neu khong phai du lieu ma hoa thi tra ve nguyen ban."""
    # Format: [12 byte nonce][ciphertext + 16 byte tag]
    if len(data) < 12 + 16:
        return data
    nonce, ct = data[:12], data[12:]
    try:
        return AESGCM(_derive_key()).decrypt(nonce, ct, None)
    except Exception:
        return data


def aes_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    out = dec.update(data) + dec.finalize()
    pad = out[-1]
    if 0 < pad <= 16:
        out = out[:-pad]
    return out


# ---- Lay thong tin bai hat tu Suno ----
def fetch_track_info(url: str) -> dict:
    """Lay audio_url + title tu trang Suno (khong can dang nhap)."""
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    r = requests.get(url, headers=headers, timeout=30)
    r.raise_for_status()
    html = r.text

    # Tim audio_url trong JSON nhung trong HTML
    m = re.search(r'"audio_url"\s*:\s*"([^"]+)"', html)
    if not m:
        m = re.search(r'"audioUrl"\s*:\s*"([^"]+)"', html)
    if not m:
        m = re.search(r'(https://cdn[^"\'\s]+\.mp3[^"\'\s]*)', html)
    if not m:
        raise HTTPException(400, "Khong tim thay link audio trong trang Suno. Link co the sai hoac bai hat khong cong khai.")
    audio_url = m.group(1).encode().decode("unicode_escape")

    title = "suno-track"
    mt = re.search(r'"title"\s*:\s*"([^"]+)"', html)
    if mt:
        title = mt.group(1)
    else:
        mt = re.search(r'<title>([^<]+)</title>', html)
        if mt:
            title = mt.group(1).strip().split("|")[0].strip()
    return {"audio_url": audio_url, "title": title}


BAD_CHARS = r'[<>:"/\\|?*\x00-\x1f]'


def safe_filename(name: str) -> str:
    name = re.sub(BAD_CHARS, "", name).strip().strip(".")
    name = re.sub(r"\s+", " ", name)
    return name[:120] or "suno-track"


def download_bytes(url: str) -> bytes:
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"}
    with requests.get(url, headers=headers, timeout=120, stream=True) as r:
        r.raise_for_status()
        buf = io.BytesIO()
        for chunk in r.iter_content(chunk_size=1 << 16):
            if chunk:
                buf.write(chunk)
    return buf.getvalue()


def convert_to_wav(mp3_bytes: bytes) -> bytes:
    """Dung ffmpeg de doi MP3 -> WAV (neu co ffmpeg)."""
    with tempfile.TemporaryDirectory() as td:
        src, dst = Path(td) / "in.mp3", Path(td) / "out.wav"
        src.write_bytes(mp3_bytes)
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", str(src), str(dst)], check=True, timeout=120)
        return dst.read_bytes()


@app.post("/download")
def download(req: DownloadReq):
    fmt = req.format.lower().strip()
    if fmt not in ("mp3", "wav"):
        raise HTTPException(400, "format chi ho tro mp3 hoac wav")
    url = req.url.strip()
    if not url or urlparse(url).netloc not in ("suno.com", "www.suno.com"):
        raise HTTPException(400, "Chi ho tro link suno.com")

    info = fetch_track_info(url)
    raw = download_bytes(info["audio_url"])
    audio = decrypt_suno_audio(raw)

    if fmt == "wav":
        try:
            audio = convert_to_wav(audio)
        except Exception as e:
            raise HTTPException(500, f"Khong doi duoc sang WAV (can ffmpeg): {e}")
        media = "audio/wav"
    else:
        media = "audio/mpeg"

    filename = f"{safe_filename(info['title'])}.{fmt}"
    return StreamingResponse(
        io.BytesIO(audio),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "Content-Length": str(len(audio))},
    )
