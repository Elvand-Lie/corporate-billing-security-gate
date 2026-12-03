"""FastAPI entrypoint for the Corporate Billing API demo."""

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from app.auth import get_current_user
from app.data import INVOICES_BY_ID, Invoice, User, seed_data

app = FastAPI(
    title="Corporate Billing API",
    version="0.1.0",
    description="Minimal FastAPI corporate billing demo with in-memory seeded data.",
)


class UserProfile(BaseModel):
    id: str
    role: str


@app.on_event("startup")
def on_startup() -> None:
    seed_data()


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/api/me", response_model=UserProfile)
def read_current_user(current_user: User = Depends(get_current_user)) -> UserProfile:
    return UserProfile(id=current_user.id, role=current_user.role)


@app.get("/api/invoices/{invoice_id}", response_model=Invoice)
def download_invoice(
    invoice_id: int,
    current_user: User = Depends(get_current_user),
) -> Invoice:
    invoice = INVOICES_BY_ID.get(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Invoice not found")
    is_owner = invoice.owner_id == current_user.id
    is_same_tenant = getattr(invoice, "tenant_id", None) == getattr(current_user, "tenant_id", None)
    if not (is_owner or is_same_tenant):
        raise HTTPException(status_code=403, detail="Forbidden")
    return invoice
