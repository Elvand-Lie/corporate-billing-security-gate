"""Happy-path unit tests for the invoice download endpoint."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_owner_can_download_own_invoice() -> None:
    response = client.get(
        "/api/invoices/1042",
        headers={"Authorization": "Bearer token_user_a"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["invoice_id"] == 1042
    assert payload["owner_id"] == "user_a"
    assert payload["customer_name"] == "Budi Santoso"


def test_download_missing_invoice_returns_404() -> None:
    response = client.get(
        "/api/invoices/9999",
        headers={"Authorization": "Bearer token_user_a"},
    )
    assert response.status_code == 404


def test_download_invoice_requires_auth() -> None:
    response = client.get("/api/invoices/1042")
    assert response.status_code == 401
