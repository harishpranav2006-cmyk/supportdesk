"""Single-use links for password recovery."""
import hashlib
import hmac
import os
import secrets
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr
import time

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import delete, insert, select, text, update

from .database import email_codes, sessions, users
from .main import db

router = APIRouter(prefix="/api/email-auth")


class EmailRequest(BaseModel):
    email: str = Field(max_length=254)


def mail_settings():
    gmail = os.environ.get("SUPPORTDESK_GMAIL_ADDRESS", "").strip()
    app_password = "".join(os.environ.get("SUPPORTDESK_GMAIL_APP_PASSWORD", "").split())
    if gmail and app_password:
        return "gmail", gmail, app_password
    sender = os.environ.get("SUPPORTDESK_EMAIL_FROM")
    api_key = os.environ.get("RESEND_API_KEY")
    if sender and api_key:
        return "resend", sender, api_key
    return None


def reset_secret():
    return os.environ.get("SUPPORTDESK_OTP_SECRET", "")


@router.get("/availability")
def availability():
    return {"enabled": len(reset_secret()) >= 32 and mail_settings() is not None}


def configuration():
    secret = reset_secret()
    settings = mail_settings()
    if len(secret) < 32 or settings is None:
        raise HTTPException(503, "Email password reset is not configured.")
    return secret, settings


def send_reset_email(settings, recipient, link):
    provider, sender, credential = settings
    subject = "Reset your SupportDesk password"
    body = (
        f"Open this one-time link within 15 minutes to set a new password:\n{link}\n\n"
        "If you did not request this reset, ignore this email. Please do not reply."
    )
    if provider == "gmail":
        message = EmailMessage()
        message["From"] = formataddr(("SupportDesk No Reply", sender))
        message["To"] = recipient
        message["Subject"] = subject
        message.set_content(body)
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=8, context=ssl.create_default_context()) as smtp:
            smtp.login(sender, credential)
            smtp.send_message(message)
        return
    delivery = httpx.post(
        "https://api.resend.com/emails", headers={"Authorization": f"Bearer {credential}"},
        json={"from": sender, "to": [recipient], "subject": subject, "text": body},
        timeout=8,
    )
    delivery.raise_for_status()


def digest(secret, challenge, code):
    return hmac.new(secret.encode(), f"{challenge}:{code}".encode(), hashlib.sha256).hexdigest()


class ResetPassword(BaseModel):
    token: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    password: str = Field(min_length=12, max_length=256)


@router.post("/reset-link")
def request_reset_link(data: EmailRequest):
    from .database import password_reset_links

    secret, settings = configuration()
    email = data.email.strip().lower()
    if "@" not in email or email.rsplit("@", 1)[-1].endswith(".local"):
        return {"ok": True}
    now = int(time.time())
    token = secrets.token_urlsafe(32)
    token_digest = digest(secret, token, "password-reset")
    with db() as connection:
        if connection.dialect.name == "postgresql":
            connection.execute(text("SELECT pg_advisory_xact_lock(hashtext(:account), 612)"), {"account": email})
        account = connection.execute(select(users.c.id).where(users.c.email == email)).scalar_one_or_none()
        if account is None:
            return {"ok": True}
        recent = connection.execute(select(password_reset_links.c.digest).where(
            password_reset_links.c.user_id == account, password_reset_links.c.expires > now + 840
        )).first()
        if recent:
            return {"ok": True}
        connection.execute(delete(password_reset_links).where(
            (password_reset_links.c.user_id == account) | (password_reset_links.c.expires <= now)
        ))
        connection.execute(insert(password_reset_links).values(digest=token_digest, user_id=account, expires=now + 900))
    origin = os.environ.get("SUPPORTDESK_PUBLIC_URL", "https://assistflow-beryl.vercel.app").rstrip("/")
    link = f"{origin}/#reset={token}"
    try:
        send_reset_email(settings, email, link)
    except (httpx.HTTPError, OSError):
        with db() as connection:
            connection.execute(delete(password_reset_links).where(password_reset_links.c.digest == token_digest))
    return {"ok": True}


@router.post("/reset-password")
def reset_password(data: ResetPassword):
    from .database import login_attempts, password_reset_links
    from .main import hash_password

    secret, _ = configuration()
    token_digest = digest(secret, data.token, "password-reset")
    with db() as connection:
        user_id = connection.execute(delete(password_reset_links).where(
            password_reset_links.c.digest == token_digest,
            password_reset_links.c.expires > int(time.time()),
        ).returning(password_reset_links.c.user_id)).scalar_one_or_none()
        if user_id is None:
            raise HTTPException(400, "This reset link is invalid, expired, or already used.")
        email = connection.execute(select(users.c.email).where(users.c.id == user_id)).scalar_one()
        connection.execute(update(users).where(users.c.id == user_id).values(password=hash_password(data.password)))
        connection.execute(delete(sessions).where(sessions.c.user_id == user_id))
        connection.execute(delete(email_codes).where(email_codes.c.user_id == user_id))
        connection.execute(delete(login_attempts).where(login_attempts.c.email == email))
    return {"ok": True}
