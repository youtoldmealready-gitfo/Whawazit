import hashlib
import os
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Iterable

import httpx
import jwt
from fastapi import FastAPI, HTTPException, status
from jwt import InvalidTokenError
from pydantic import BaseModel


APPLE_KEYS_URL = "https://appleid.apple.com/auth/keys"
APPLE_ISSUER = "https://appleid.apple.com"
JWKS_CACHE_SECONDS = 3600


class AppleIdentityRequest(BaseModel):
    identityToken: str
    nonce: str
    authorizationCode: str | None = None


class AccountResponse(BaseModel):
    subject: str
    email: str | None = None


class VerificationError(Exception):
    pass


def _audiences() -> tuple[str, ...]:
    values = os.getenv("APPLE_AUDIENCE", "")
    return tuple(value.strip() for value in values.split(",") if value.strip())


def _database_path() -> Path:
    return Path(os.getenv("OUTPOST_DATABASE_PATH", "outpost.sqlite3"))


def init_database() -> None:
    path = _database_path()
    if path.parent != Path("."):
        path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS accounts (
                subject TEXT PRIMARY KEY,
                email TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )


def upsert_account(subject: str, email: str | None) -> None:
    now = int(time.time())
    with sqlite3.connect(_database_path()) as connection:
        connection.execute(
            """
            INSERT INTO accounts (subject, email, created_at, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(subject) DO UPDATE SET
                email = COALESCE(excluded.email, accounts.email),
                updated_at = excluded.updated_at
            """,
            (subject, email, now, now),
        )


async def fetch_apple_jwks(client: httpx.AsyncClient) -> dict:
    response = await client.get(APPLE_KEYS_URL)
    response.raise_for_status()
    return response.json()


def select_signing_key(header: dict, keys: Iterable[dict]) -> dict:
    kid = header.get("kid")
    for key in keys:
        if key.get("kid") == kid:
            return key
    raise VerificationError("Apple signing key was not found")


async def verify_apple_identity(
    identity_token: str,
    nonce: str,
    client: httpx.AsyncClient,
) -> dict:
    audiences = _audiences()
    if not audiences:
        raise VerificationError("APPLE_AUDIENCE is not configured")

    try:
        header = jwt.get_unverified_header(identity_token)
        jwks = await fetch_apple_jwks(client)
        signing_key = select_signing_key(header, jwks.get("keys", []))
        claims = jwt.decode(
            identity_token,
            signing_key,
            algorithms=["RS256"],
            audience=audiences,
            issuer=APPLE_ISSUER,
        )
    except VerificationError:
        raise
    except (InvalidTokenError, httpx.HTTPError) as error:
        raise VerificationError(str(error)) from error

    expected_nonce = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
    token_nonce = claims.get("nonce")
    if not token_nonce or token_nonce != expected_nonce:
        raise VerificationError("Identity token nonce does not match")

    subject = claims.get("sub")
    if not subject:
        raise VerificationError("Identity token has no subject")
    return claims


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_database()
    yield


app = FastAPI(title="Whawazit Outpost", lifespan=lifespan)


@app.post("/auth/apple", response_model=AccountResponse)
async def authenticate_apple(request: AppleIdentityRequest) -> AccountResponse:
    if not request.nonce:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A nonce is required",
        )

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            claims = await verify_apple_identity(
                request.identityToken,
                request.nonce,
                client,
            )
    except VerificationError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(error),
        ) from error

    subject = claims["sub"]
    email = claims.get("email")
    upsert_account(subject, email)
    return AccountResponse(subject=subject, email=email)
