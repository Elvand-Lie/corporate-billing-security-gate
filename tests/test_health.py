"""Basic smoke tests for health, auth, and seeded data."""

from fastapi.testclient import TestClient

from app.data import INVOICES_BY_ID
from app.main import app

client = TestClient(app)


def test_health_endpoint() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_me_requires_token() -> None:
    response = client.get("/api/me")
    assert response.status_code == 401


def test_me_rejects_invalid_token() -> None:
    response = client.get(
        "/api/me",
        headers={"Authorization": "Bearer invalid_token"},
    )
    assert response.status_code == 401


def test_me_returns_authenticated_user_a() -> None:
    response = client.get(
        "/api/me",
        headers={"Authorization": "Bearer token_user_a"},
    )
    assert response.status_code == 200
    assert response.json() == {"id": "user_a", "role": "customer"}


def test_me_returns_authenticated_user_b() -> None:
    response = client.get(
        "/api/me",
        headers={"Authorization": "Bearer token_user_b"},
    )
    assert response.status_code == 200
    assert response.json() == {"id": "user_b", "role": "customer"}


def test_seeded_invoices() -> None:
    assert 1042 in INVOICES_BY_ID
    assert INVOICES_BY_ID[1042].owner_id == "user_a"
    assert INVOICES_BY_ID[1042].customer_name == "Budi Santoso"
    assert INVOICES_BY_ID[1042].nik == "3273011205950001"
    assert INVOICES_BY_ID[1042].amount_idr == 4850000
    assert INVOICES_BY_ID[1042].status == "PAID"

    assert 1043 in INVOICES_BY_ID
    assert INVOICES_BY_ID[1043].owner_id == "user_b"
    assert INVOICES_BY_ID[1043].customer_name == "Siti Rahma"
    assert INVOICES_BY_ID[1043].nik == "3174024408980002"
    assert INVOICES_BY_ID[1043].amount_idr == 1250000
    assert INVOICES_BY_ID[1043].status == "PAID"
