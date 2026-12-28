# Whawazit

Native iOS/macOS Sign in with Apple and an Outpost-compatible identity API.

Sign in with Apple authenticates the user; iCloud is not a direct sign-in API.
The Swift client requests a nonce, sends the Apple identity token to Outpost, and
Outpost verifies it against Apple's public keys before storing the account.

## Layout

- `backend/`: FastAPI identity-verification service
- `Sources/AppleSignIn/`: reusable Swift AuthenticationServices client
- `Tests/AppleSignInTests/`: Swift package tests

## Backend

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
uvicorn backend.app:app --reload
```

Set `APPLE_AUDIENCE` to a comma-separated list of accepted app bundle IDs.
Set `OUTPOST_DATABASE_PATH` to override the default local SQLite database path.

`POST /auth/apple`

```json
{
  "identityToken": "<Apple identity JWT>",
  "nonce": "<raw nonce sent to Apple>",
  "authorizationCode": "<optional authorization code>"
}
```

The endpoint verifies the token issuer, audience, nonce, signature, and expiration.
The subject and optional email are then stored or updated in SQLite.
