"""FastAPI entrypoint for the Corporate Billing API demo."""

from fastapi import Depends, FastAPI
from pydantic import BaseModel

from app.auth import get_current_user
from app.data import User, seed_data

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
