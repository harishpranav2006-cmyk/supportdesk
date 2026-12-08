"""Single-use email codes for passwordless sign-in."""
import hashlib
import hmac
import os
import secrets
import time

import httpx
from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, insert, select, text, update

from .database import email_codes, employee_profiles, sessions, users
from .main import SECURE_COOKIE, db, user_context

router = APIRouter(prefix="/api/email-auth")


class EmailRequest(BaseModel):
    email: str = Field(max_length=254)


class VerifyRequest(BaseModel):
    challenge: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    code: str = Field(pattern=r"^[0-9]{6}$")


def email_code_available():
    return (
        len(os.environ.get("SUPPORTDESK_OTP_SECRET", "")) >= 32
        and bool(os.environ.get("RESEND_API_KEY"))
        and bool(os.environ.get("SUPPORTDESK_EMAIL_FROM"))
    )


@router.get("/availability")
def availability():
    return {"enabled": email_code_available()}


def configuration():
    keys = tuple(os.environ.get(key) for key in ("SUPPORTDESK_OTP_SECRET", "RESEND_API_KEY", "SUPPORTDESK_EMAIL_FROM"))
    if not all(keys) or len(keys[0]) < 32:
        raise HTTPException(503, "Email sign-in is unavailable. Use your password.")
    return keys


def digest(secret, challenge, code):
    return hmac.new(secret.encode(), f"{challenge}:{code}".encode(), hashlib.sha256).hexdigest()


@router.post("/request")
def request_code(data: EmailRequest):
    secret, api_key, sender = configuration()
    email = data.email.strip().lower()
    challenge = secrets.token_urlsafe(32)
    code = f"{secrets.randbelow(1000000):06d}"
    now = int(time.time())
    if "@" not in email or email.rsplit("@", 1)[-1].endswith(".local"):
        return {"challenge": challenge}
    with db() as connection:
        if connection.dialect.name == "postgresql":
            connection.execute(text("SELECT pg_advisory_xact_lock(hashtext(:account), 611)"), {"account": email})
        account = connection.execute(select(users.c.id).where(users.c.email == email)).scalar_one_or_none()
        if account is None:
            return {"challenge": challenge}
        recent = connection.execute(select(email_codes.c.id).where(
            email_codes.c.user_id == account, email_codes.c.expires > now + 540
        )).first()
        if recent:
            return {"challenge": recent[0]}
        connection.execute(delete(email_codes).where(
            email_codes.c.expires <= now
        ))
        connection.execute(delete(email_codes).where(email_codes.c.user_id == account))
        connection.execute(insert(email_codes).values(
            id=challenge, user_id=account, digest=digest(secret, challenge, code),
            expires=now + 600, attempts=0,
        ))
    try:
        response = httpx.post(
            "https://api.resend.com/emails", headers={"Authorization": f"Bearer {api_key}"},
            json={"from": sender, "to": [email], "subject": "Your SupportDesk sign-in code",
                  "text": f"Your SupportDesk sign-in code is {code}. It expires in 10 minutes."},
            timeout=8,
        )
        response.raise_for_status()
    except httpx.HTTPError:
        with db() as connection:
            connection.execute(delete(email_codes).where(email_codes.c.id == challenge))
        # Keep the same public response for existing and unknown addresses.
    return {"challenge": challenge}


@router.post("/verify")
def verify_code(data: VerifyRequest, response: Response):
    secret, _, _ = configuration()
    now = int(time.time())
    signed_in = None
    token = secrets.token_urlsafe(32)
    with db() as connection:
        record = connection.execute(update(email_codes).where(
            email_codes.c.id == data.challenge, email_codes.c.expires > now, email_codes.c.attempts < 5
        ).values(attempts=email_codes.c.attempts + 1).returning(
            email_codes.c.digest, email_codes.c.user_id
        )).mappings().first()
        if record and hmac.compare_digest(record["digest"], digest(secret, data.challenge, data.code)):
            connection.execute(delete(email_codes).where(email_codes.c.id == data.challenge))
            user = connection.execute(select(users).where(users.c.id == record["user_id"])).mappings().one()
            active = user["role"] == "customer" or connection.execute(
                select(employee_profiles.c.is_active).where(employee_profiles.c.user_id == user["id"])
            ).scalar_one_or_none()
            if active:
                connection.execute(insert(sessions).values(
                    token=hashlib.sha256(token.encode()).hexdigest(), user_id=user["id"], expires=now + 28800
                ))
                signed_in = user_context(connection, user)
    if signed_in is None:
        raise HTTPException(400, "Code is invalid or expired. Request a new code.")
    response.set_cookie("session", token, httponly=True, samesite="strict", secure=SECURE_COOKIE, max_age=28800)
    return signed_in
