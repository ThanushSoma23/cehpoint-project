"""Shared authentication helper for isolated backend API test fixtures."""

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.security import create_analyst_account
from app.models.analyst import AnalystUser

TEST_ANALYST_PASSWORD = "SentinelDesk-Test-Password-2026!"


def login_test_analyst(
    client: TestClient,
    db: Session,
    *,
    username: str = "soc_analyst",
    role: str = "admin",
) -> AnalystUser:
    """Create (if missing) and log in a real analyst user on the provided TestClient."""
    norm = username.strip().lower()
    analyst = db.scalar(select(AnalystUser).where(AnalystUser.username == norm))
    if analyst is None:
        analyst = create_analyst_account(
            db,
            username=norm,
            password=TEST_ANALYST_PASSWORD,
            display_name=norm,
            role=role,
            actor="test_fixture",
        )
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": norm, "password": TEST_ANALYST_PASSWORD},
    )
    assert resp.status_code == 200, f"Test fixture login failed: {resp.text}"
    return analyst
