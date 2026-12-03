"""In-memory data store seeded on application startup."""

from typing import Dict
from pydantic import BaseModel


class User(BaseModel):
    id: str
    role: str
    token: str


class Invoice(BaseModel):
    invoice_id: int
    owner_id: str
    customer_name: str
    nik: str
    amount_idr: int
    status: str


USERS_BY_TOKEN: Dict[str, User] = {}
INVOICES_BY_ID: Dict[int, Invoice] = {}


def seed_data() -> None:
    """Seed deterministic dummy users and invoices into memory."""
    USERS_BY_TOKEN.clear()
    INVOICES_BY_ID.clear()

    users = [
        User(id="user_a", role="customer", token="token_user_a"),
        User(id="user_b", role="customer", token="token_user_b"),
    ]
    for user in users:
        USERS_BY_TOKEN[user.token] = user

    invoices = [
        Invoice(
            invoice_id=1042,
            owner_id="user_a",
            customer_name="Budi Santoso",
            nik="3273011205950001",
            amount_idr=4850000,
            status="PAID",
        ),
        Invoice(
            invoice_id=1043,
            owner_id="user_b",
            customer_name="Siti Rahma",
            nik="3174024408980002",
            amount_idr=1250000,
            status="PAID",
        ),
    ]
    for invoice in invoices:
        INVOICES_BY_ID[invoice.invoice_id] = invoice


# Ensure data is ready immediately on import as well as startup
seed_data()
