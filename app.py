#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Web tai nhac Suno v2 - dang ky/dang nhap, xem truoc loi bai hat,
mo khoa vinh vien 200K qua PayOS. Chay: uvicorn app:app --port 7860"""
import base64
import hashlib
import hmac
import io
import os
import random
import re
import secrets
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

import requests
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from pydantic import BaseModel
from sqlalchemy import (Boolean, Column, DateTime, ForeignKey, Integer,
                        String, create_engine, func)
from sqlalchemy.orm import declarative_base, sessionmaker

# ---------------- Cau hinh ----------------
BASE_DIR = Path(__file__).resolve().parent
BASE_URL = os.environ.get("BASE_URL", "https://tai-nhac-suno.onrender.com").rstrip("/")
PRICE_VND = 200_000
PAYOS_CLIENT_ID = os.environ.get("PAYOS_CLIENT_ID", "")
PAYOS_API_KEY = os.environ.get("PAYOS_API_KEY", "")
PAYOS_CHECKSUM_KEY = os.environ.get("PAYOS_CHECKSUM_KEY", "")
PAYOS_API = "https://api-merchant.payos.vn"

DATABASE_URL = os.environ.get("DATABASE_URL", "")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len("postgres://"):]
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len("postgresql://"):]
if not DATABASE_URL:
    DATABASE_URL = f"sqlite:///{BASE_DIR / 'app.db'}"
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    phone = Column(String(20), nullable=False)
    password_hash = Column(String(256), nullable=False)
    is_paid = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, server_default=func.now())


class SessionRow(Base):
    __tablename__ = "sessions"
    token = Column(String(64), primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    created_at = Column(DateTime, server_default=func.now())


class Order(Base):
    __tablename__ = "orders"
    order_code = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    amount = Column(Integer, nullable=False)
    status = Column(String(20), default="PENDING", nullable=False)
    created_at = Column(DateTime, server_default=func.now())
    paid_at = Column(DateTime, nullable=True)


Base.metadata.create_all(engine)

# Cache file da chuyen doi (song+format) de nguoi sau tai gan nhu ngay lap tuc
CACHE_DIR = Path(tempfile.gettempdir()) / "suno_cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)
# Ve tai xuong dung 1 lan, song 10 phut: {ticket: (het_han, url, format)}
DOWNLOAD_TICKETS = {}

# ---------------- Suno core ----------------
CLIP_API = "https://studio-api.prod.suno.com/api/clip/{id}"
RIGHTS_API = "https://studio-api.prod.suno.com/api/mango/rights"
HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
BAD_CHARS = r'[<>:"/\\|?*\x00-\x1f]'

app = FastAPI(title="Suno Downloader")


def resolve_clip_id(session, url):
    host = (urlparse(url).hostname or "").lower()
    if host != "suno.com" and not host.endswith(".suno.com"):
        raise HTTPException(400, "Link này không phải của Suno.")
    resp = session.get(url, headers=HEADERS, timeout=30)
    resp.raise_for_status()
    match = re.search(r"/song/([0-9a-f-]{36})", resp.url, re.IGNORECASE)
    if not match:
        raise HTTPException(400, "Không tìm thấy mã bài hát trong link.")
    return match.group(1)


def get_clip(session, clip_id):
    resp = session.get(CLIP_API.format(id=clip_id), headers=HEADERS, timeout=30)
    resp.raise_for_status()
    data = resp.json()
    media_urls = data.get("media_urls") or []
    media_url = media_urls[0].get("url") if media_urls else None
    if not media_url:
        raise HTTPException(404, "Bài này không có media tải được (có thể đã bị gỡ).")
    return data, media_url


def unwrap(wrapped_value, content_id, guest_token):
    encrypted = base64.b64decode(wrapped_value)
    user_key = hashlib.sha256(guest_token.encode()).digest()
    return AESGCM(user_key).decrypt(encrypted[:12], encrypted[12:], content_id.encode())


def get_key_iv(session, content_id):
    resp = session.post(
        RIGHTS_API,
        json={"content_params": {"content_id": content_id, "content_type": "clip"}},
        headers=HEADERS, timeout=30,
    )
    resp.raise_for_status()
    data = resp.json()
    return unwrap(data["key"], content_id, data["glt"]), unwrap(data["iv"], content_id, data["glt"])


def fetch_decrypted(session, media_url, key, iv):
    decryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
    buf = io.BytesIO()
    with session.get(media_url, headers=HEADERS, stream=True, timeout=180) as resp:
        resp.raise_for_status()
        for chunk in resp.iter_content(chunk_size=64 * 1024):
            if chunk:
                buf.write(decryptor.update(chunk))
    buf.write(decryptor.finalize())
    return buf.getvalue()


def convert(raw_bytes, audio_format):
    codec_args = (["-codec:a", "libmp3lame", "-b:a", "320k"]
                  if audio_format == "mp3" else ["-codec:a", "pcm_s16le"])
    with tempfile.NamedTemporaryFile(suffix=".m4a", delete=False) as src:
        src.write(raw_bytes)
        src_path = src.name
    out_path = src_path + "." + audio_format
    try:
        subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
                        "-i", src_path, "-vn", *codec_args, out_path], check=True)
        return Path(out_path).read_bytes()
    finally:
        Path(src_path).unlink(missing_ok=True)
        Path(out_path).unlink(missing_ok=True)


def safe_filename(value):
    return re.sub(BAD_CHARS, "_", value).strip(" .") or "suno-song"


# ---------------- Auth ----------------
def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000)
    return f"{salt}${digest.hex()}"


def check_password(password, stored):
    try:
        salt, _ = stored.split("$", 1)
    except ValueError:
        return False
    return hmac.compare_digest(hash_password(password, salt), stored)


def current_user(authorization: str = Header(default="")):
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise HTTPException(401, "Bạn chưa đăng nhập.")
    db = SessionLocal()
    try:
        row = db.get(SessionRow, token)
        if not row:
            raise HTTPException(401, "Phiên đăng nhập hết hạn, hãy đăng nhập lại.")
        user = db.get(User, row.user_id)
        if not user:
            raise HTTPException(401, "Tài khoản không tồn tại.")
        return {"id": user.id, "username": user.username,
                "phone": user.phone, "is_paid": bool(user.is_paid)}
    finally:
        db.close()


def user_json(user):
    return {"username": user["username"], "phone": user["phone"],
            "is_paid": user["is_paid"], "price": PRICE_VND}


class AuthRequest(BaseModel):
    username: str
    password: str
    phone: str = ""


@app.post("/api/auth/register")
def register(req: AuthRequest):
    username = req.username.strip()
    phone = re.sub(r"\D", "", req.phone or "")
    if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
        raise HTTPException(400, "Tên đăng nhập cần 3-30 ký tự (chữ, số, dấu _).")
    if not re.fullmatch(r"0\d{9,10}", phone):
        raise HTTPException(400, "Số điện thoại chưa đúng (bắt đầu bằng 0, 10-11 số).")
    if len(req.password) < 6:
        raise HTTPException(400, "Mật khẩu cần ít nhất 6 ký tự.")
    db = SessionLocal()
    try:
        exists = db.query(User).filter(func.lower(User.username) == username.lower()).first()
        if exists:
            raise HTTPException(400, "Tên đăng nhập này đã có người dùng.")
        user = User(username=username, phone=phone,
                    password_hash=hash_password(req.password))
        db.add(user)
        db.commit()
        token = secrets.token_urlsafe(32)
        db.add(SessionRow(token=token, user_id=user.id))
        db.commit()
        return {"token": token, "user": user_json(
            {"username": user.username, "phone": user.phone, "is_paid": False})}
    finally:
        db.close()


@app.post("/api/auth/login")
def login(req: AuthRequest):
    db = SessionLocal()
    try:
        user = db.query(User).filter(
            func.lower(User.username) == req.username.strip().lower()).first()
        if not user or not check_password(req.password, user.password_hash):
            raise HTTPException(401, "Sai tên đăng nhập hoặc mật khẩu.")
        token = secrets.token_urlsafe(32)
        db.add(SessionRow(token=token, user_id=user.id))
        db.commit()
        return {"token": token, "user": user_json(
            {"username": user.username, "phone": user.phone,
             "is_paid": bool(user.is_paid)})}
    finally:
        db.close()


@app.get("/api/auth/me")
def me(user=Depends(current_user)):
    return user_json(user)


@app.post("/api/auth/logout")
def logout(authorization: str = Header(default="")):
    token = authorization.removeprefix("Bearer ").strip()
    db = SessionLocal()
    try:
        row = db.get(SessionRow, token)
        if row:
            db.delete(row)
            db.commit()
    finally:
        db.close()
    return {"ok": True}


# ---------------- Xem truoc & tai nhac ----------------
class PreviewRequest(BaseModel):
    url: str


@app.post("/api/preview")
def preview(req: PreviewRequest, user=Depends(current_user)):
    session = requests.Session()
    try:
        clip_id = resolve_clip_id(session, req.url.strip())
        data, _media = get_clip(session, clip_id)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Không lấy được thông tin bài hát: {exc}") from exc
    md = data.get("metadata") or {}
    return {
        "clip_id": clip_id,
        "title": data.get("title") or "Suno song",
        "artist": data.get("display_name") or "",
        "duration": md.get("duration"),
        "lyrics": (md.get("prompt") or "").strip(),
        "is_paid": user["is_paid"],
    }


class DownloadRequest(BaseModel):
    url: str
    format: str = "mp3"


@app.post("/api/download")
def download(req: DownloadRequest, user=Depends(current_user)):
    if not user["is_paid"]:
        raise HTTPException(403, "Tài khoản chưa mở khóa. Hãy ủng hộ 200K để dùng vĩnh viễn.")
    if req.format not in ("mp3", "wav"):
        raise HTTPException(400, "Định dạng phải là mp3 hoặc wav.")
    session = requests.Session()
    try:
        clip_id = resolve_clip_id(session, req.url.strip())
        data, media_url = get_clip(session, clip_id)
        key, iv = get_key_iv(session, clip_id)
        raw = fetch_decrypted(session, media_url, key, iv)
        audio = convert(raw, req.format)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Tải thất bại: {exc}") from exc
    title = data.get("title") or "Suno song"
    filename = f"{safe_filename(title)}.{req.format}"
    media_type = "audio/mpeg" if req.format == "mp3" else "audio/wav"
    return StreamingResponse(
        io.BytesIO(audio), media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"',
                 "X-Song-Title": requests.utils.quote(title)})


# ---------------- Tai dang chay (streaming) + cache ----------------
class TicketRequest(BaseModel):
    url: str
    format: str = "mp3"


@app.post("/api/download-ticket")
def download_ticket(req: TicketRequest, user=Depends(current_user)):
    if not user["is_paid"]:
        raise HTTPException(403, "Tài khoản chưa mở khóa. Hãy ủng hộ 200K để dùng vĩnh viễn.")
    if req.format not in ("mp3", "wav"):
        raise HTTPException(400, "Định dạng phải là mp3 hoặc wav.")
    ticket = secrets.token_urlsafe(24)
    DOWNLOAD_TICKETS[ticket] = (time.time() + 600, req.url.strip(), req.format)
    return {"download_url": f"/api/download-file?t={ticket}"}


def stream_convert(session, media_url, key, iv, audio_format, cache_final):
    """Giai ma dang chay -> ffmpeg -> vua gui cho nguoi dung vua ghi cache."""
    codec_args = (["-codec:a", "libmp3lame", "-b:a", "320k"]
                  if audio_format == "mp3" else ["-codec:a", "pcm_s16le"])
    proc = subprocess.Popen(
        ["ffmpeg", "-hide_banner", "-loglevel", "error", "-i", "pipe:0",
         "-vn", *codec_args, "-f", audio_format, "pipe:1"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def pump():
        try:
            decryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
            with session.get(media_url, headers=HEADERS, stream=True, timeout=180) as resp:
                resp.raise_for_status()
                for chunk in resp.iter_content(chunk_size=64 * 1024):
                    if chunk:
                        proc.stdin.write(decryptor.update(chunk))
            proc.stdin.write(decryptor.finalize())
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                proc.stdin.close()
            except Exception:  # noqa: BLE001
                pass

    threading.Thread(target=pump, daemon=True).start()
    cache_tmp = cache_final.with_suffix(cache_final.suffix + f".{secrets.token_hex(4)}.tmp")
    complete = False
    try:
        with open(cache_tmp, "wb") as cache_file:
            while True:
                data = proc.stdout.read(64 * 1024)
                if not data:
                    break
                cache_file.write(data)
                yield data
        complete = proc.wait(timeout=30) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
        if complete and cache_tmp.exists() and cache_tmp.stat().st_size > 0:
            cache_tmp.replace(cache_final)
        else:
            cache_tmp.unlink(missing_ok=True)


@app.get("/api/download-file")
def download_file(t: str):
    entry = DOWNLOAD_TICKETS.pop(t, None)
    if not entry or entry[0] < time.time():
        raise HTTPException(403, "Link tải đã hết hạn, hãy bấm Download lại.")
    _exp, url, audio_format = entry
    session = requests.Session()
    try:
        clip_id = resolve_clip_id(session, url)
        data, media_url = get_clip(session, clip_id)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Tải thất bại: {exc}") from exc
    title = data.get("title") or "Suno song"
    filename = f"{safe_filename(title)}.{audio_format}"
    media_type = "audio/mpeg" if audio_format == "mp3" else "audio/wav"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"',
               "X-Song-Title": requests.utils.quote(title)}
    cache_final = CACHE_DIR / f"{clip_id}.{audio_format}"
    if cache_final.exists() and cache_final.stat().st_size > 0:
        return FileResponse(cache_final, media_type=media_type, headers=headers)
    try:
        key, iv = get_key_iv(session, clip_id)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Tải thất bại: {exc}") from exc
    return StreamingResponse(
        stream_convert(session, media_url, key, iv, audio_format, cache_final),
        media_type=media_type, headers=headers)


# ---------------- PayOS ----------------
def payos_sign(data_str):
    return hmac.new(PAYOS_CHECKSUM_KEY.encode(), data_str.encode(),
                    hashlib.sha256).hexdigest()


def payos_headers():
    return {"x-client-id": PAYOS_CLIENT_ID, "x-api-key": PAYOS_API_KEY,
            "Content-Type": "application/json"}


def mark_order_paid(order_code):
    db = SessionLocal()
    try:
        order = db.get(Order, int(order_code))
        if not order or order.status == "PAID":
            return
        order.status = "PAID"
        order.paid_at = func.now()
        owner = db.get(User, order.user_id)
        if owner:
            owner.is_paid = True
        db.commit()
    finally:
        db.close()


@app.post("/api/payments/create")
def create_payment(user=Depends(current_user)):
    if user["is_paid"]:
        return {"already_paid": True}
    if not (PAYOS_CLIENT_ID and PAYOS_API_KEY and PAYOS_CHECKSUM_KEY):
        raise HTTPException(503, "Cổng thanh toán đang được cài đặt, bạn quay lại sau ít phút nhé.")
    db = SessionLocal()
    try:
        order_code = None
        for _ in range(10):
            candidate = random.randint(100_000_000, 999_999_999)
            if not db.get(Order, candidate):
                order_code = candidate
                break
        if order_code is None:
            raise HTTPException(500, "Không tạo được mã đơn, thử lại sau.")
        db.add(Order(order_code=order_code, user_id=user["id"], amount=PRICE_VND))
        db.commit()
    finally:
        db.close()
    description = f"Suno VIP {order_code}"
    return_url = BASE_URL + "/"
    cancel_url = BASE_URL + "/"
    sign_str = (f"amount={PRICE_VND}&cancelUrl={cancel_url}"
                f"&description={description}&orderCode={order_code}&returnUrl={return_url}")
    body = {"orderCode": order_code, "amount": PRICE_VND, "description": description,
            "returnUrl": return_url, "cancelUrl": cancel_url,
            "signature": payos_sign(sign_str)}
    try:
        resp = requests.post(f"{PAYOS_API}/v2/payment-requests", json=body,
                             headers=payos_headers(), timeout=30)
        data = resp.json()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"Không kết nối được cổng thanh toán: {exc}") from exc
    if str(data.get("code")) != "00" or not data.get("data"):
        raise HTTPException(502, f"Cổng thanh toán báo lỗi: {data.get('desc') or data}")
    pay = data["data"]
    return {"order_code": order_code, "amount": PRICE_VND,
            "qr_code": pay.get("qrCode"), "checkout_url": pay.get("checkoutUrl"),
            "account_number": pay.get("accountNumber"),
            "account_name": pay.get("accountName"),
            "description": description}


@app.get("/api/payments/status/{order_code}")
def payment_status(order_code: int, user=Depends(current_user)):
    db = SessionLocal()
    try:
        order = db.get(Order, order_code)
        if not order or order.user_id != user["id"]:
            raise HTTPException(404, "Không tìm thấy đơn.")
        status = order.status
    finally:
        db.close()
    if status != "PAID":
        # Hoi thang PayOS phong khi webhook cham
        try:
            resp = requests.get(f"{PAYOS_API}/v2/payment-requests/{order_code}",
                                headers=payos_headers(), timeout=15)
            info = resp.json().get("data") or {}
            if str(info.get("status", "")).upper() == "PAID":
                mark_order_paid(order_code)
                status = "PAID"
        except Exception:  # noqa: BLE001
            pass
    return {"status": status, "is_paid": status == "PAID"}


def webhook_signature_valid(payload):
    data = payload.get("data") or {}
    signature = payload.get("signature") or ""
    parts = []
    for key in sorted(data.keys()):
        value = data[key]
        if value is None:
            value = ""
        elif isinstance(value, bool):
            value = str(value).lower()
        parts.append(f"{key}={value}")
    return hmac.compare_digest(payos_sign("&".join(parts)), signature)


@app.post("/api/payos/webhook")
async def payos_webhook(request: Request):
    try:
        payload = await request.json()
    except Exception:  # noqa: BLE001
        return {"success": False}
    if PAYOS_CHECKSUM_KEY and webhook_signature_valid(payload):
        data = payload.get("data") or {}
        if str(data.get("code")) == "00" and data.get("orderCode") is not None:
            mark_order_paid(data["orderCode"])
    return {"success": True}


def confirm_webhook():
    if not (PAYOS_CLIENT_ID and PAYOS_API_KEY):
        return
    try:
        requests.post(f"{PAYOS_API}/confirm-webhook",
                      json={"webhookUrl": BASE_URL + "/api/payos/webhook"},
                      headers=payos_headers(), timeout=15)
    except Exception:  # noqa: BLE001
        pass


threading.Thread(target=confirm_webhook, daemon=True).start()


@app.get("/", response_class=HTMLResponse)
def home():
    return (BASE_DIR / "index.html").read_text(encoding="utf-8")
