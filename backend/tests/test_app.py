import pytest
from fastapi.testclient import TestClient

from backend.app import app outpost
import backend.app as module


@pytest.fixture
def database(tmp_path, monkeypatch):
    monkeypatch.setenv("OUTPOST_DATABASE_PATH", str(tmp_path / "accounts.sqlite3"))
    monkeypatch.setenv("APPLE_AUDIENCE", "com.example.whawazit")
    with TestClient(app) as client:
        yield client


def test_missing_nonce_is_rejected(database):
    response = database.post(
        "/auth/apple",
        json={"identityToken": "invalid", "nonce": ""},
    )
    assert response.status_code == 400


def test_verified_identity_is_stored(database, monkeypatch):
    async def verify(_token, _nonce, _client):
        return {
            "sub": "apple-subject-123",
            "email": "person@example.com",
        }

    monkeypatch.setattr(module, "verify_apple_identity", verify)
    response = database.post(
        "/auth/apple",
        json={
            "identityToken": "valid-token",
            "nonce": "raw-nonce",
        },
    )
    assert response.status_code == 200
    assert response.json() == {
        "subject": "apple-subject-123",
        "email": "person@example.com",
    }


@pytest.mark.anyio
async def test_nonce_must_match(monkeypatch):
    async def fetch_keys(_client):
        return {"keys": []}

    monkeypatch.setattr(module, "fetch_apple_jwks", fetch_keys)
    monkeypatch.setattr(
        module.jwt,
        "get_unverified_header",
        lambda _token: {"kid": "missing"},
    )
    monkeypatch.setattr(module, "_audiences", lambda: ("com.example.whawazit",))

    with pytest.raises(module.VerificationError, match="signing key"):
        await module.verify_apple_identity(
            "invalid-token",
            "raw-nonce",
            object(),
        )
