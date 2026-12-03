# Corporate Billing API (Demo)

Minimal FastAPI demo repository representing a corporate billing API with zero external database dependencies (in-memory dict seeded on startup) and an automated live BOLA / CWE-639 GitHub Actions security gate.

## Quick Start

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

## Run Tests

```bash
pytest -v
```

## Seeded Sandbox Accounts

| User ID | Role | Bearer Token | Invoice ID |
| --- | --- | --- | --- |
| `user_a` | `customer` | `token_user_a` | `1042` |
| `user_b` | `customer` | `token_user_b` | `1043` |

## Endpoints

- `GET /health` — Service health check.
- `GET /api/me` — Returns the authenticated user (`Authorization: Bearer <token>`).
