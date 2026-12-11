"""Tests for self-service analyst registration, atomic initial admin assignment, and security."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys

from fastapi import Depends
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.auth.security import create_analyst_account, require_admin  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import create_db_engine, get_db, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.analyst import AnalystUser  # noqa: E402
from app.models.audit_log import AuditLog  # noqa: E402

STRONG_PW = "SentinelDesk-RegPass-2026!"


@pytest.fixture()
def reg_client_and_db(tmp_path: Path):
    db_file = tmp_path / "reg_test.db"
    test_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(test_engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

    def _override_get_db():
        db = TestSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    db = TestSessionLocal()
    try:
        with TestClient(app) as client:
            yield client, db, TestSessionLocal, test_engine
    finally:
        db.close()
        app.dependency_overrides.clear()
        test_engine.dispose()


def test_first_user_becomes_admin_subsequent_become_analyst_and_login_works(reg_client_and_db) -> None:
    client, db, _, _ = reg_client_and_db

    # 1. First registered user becomes administrator
    resp1 = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Maya Lin",
            "email": "Maya.Lin@Company.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
        },
    )
    assert resp1.status_code == 201, resp1.text
    body1 = resp1.json()
    assert body1["registered"] is True
    assert body1["authenticated"] is False
    assert body1["analyst"]["role"] == "admin"
    assert body1["analyst"]["email"] == "maya.lin@company.com"
    assert body1["analyst"]["display_name"] == "Maya Lin"
    assert STRONG_PW not in resp1.text
    assert "password_hash" not in resp1.text.lower()
    assert "password_hash" not in body1["analyst"]
    assert "argon2" not in resp1.text.lower()

    # 2. Second registered user receives analyst role
    resp2 = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Alex Rivera",
            "email": "alex.rivera@company.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
        },
    )
    assert resp2.status_code == 201, resp2.text
    body2 = resp2.json()
    assert body2["analyst"]["role"] == "analyst"
    assert body2["analyst"]["email"] == "alex.rivera@company.com"

    # 3. Argon2id hashing and audit trail verified without plaintext secrets
    users = db.scalars(select(AnalystUser).order_by(AnalystUser.created_at.asc())).all()
    assert len(users) == 2
    assert all(u.password_hash.startswith("$argon2id$") for u in users)

    audits = db.scalars(
        select(AuditLog).where(AuditLog.action == "analyst_registered").order_by(AuditLog.created_at.asc())
    ).all()
    assert len(audits) == 2
    assert audits[0].details["is_initial_admin"] is True
    assert audits[1].details["is_initial_admin"] is False
    assert all(STRONG_PW not in str(a.details) for a in audits)

    # 4. Subsequent logins by email work and preserve JWT, role checks, and logout revocation
    @app.get("/api/v1/_test_reg_admin")
    def _admin_check(_admin: AnalystUser = Depends(require_admin)):
        return {"ok": True}

    try:
        login_admin = client.post(
            "/api/v1/auth/login",
            json={"username": "maya.lin@company.com", "password": STRONG_PW},
        )
        assert login_admin.status_code == 200
        assert client.get("/api/v1/auth/me").json()["analyst"]["role"] == "admin"
        assert client.get("/api/v1/_test_reg_admin").status_code == 200
        assert client.post("/api/v1/auth/logout").status_code == 200
        assert client.get("/api/v1/auth/me").status_code == 401

        login_analyst = client.post(
            "/api/v1/auth/login",
            json={"username": "alex.rivera@company.com", "password": STRONG_PW},
        )
        assert login_analyst.status_code == 200
        assert client.get("/api/v1/auth/me").json()["analyst"]["role"] == "analyst"
        assert client.get("/api/v1/_test_reg_admin").status_code == 403
    finally:
        app.router.routes = [r for r in app.router.routes if getattr(r, "path", "") != "/api/v1/_test_reg_admin"]


def test_duplicate_email_weak_password_and_role_escalation_rejected(reg_client_and_db) -> None:
    client, db, _, _ = reg_client_and_db

    # Role escalation attempts via extra fields must be rejected with 422
    esc1 = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Mallory",
            "email": "mallory@company.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
            "role": "admin",
        },
    )
    assert esc1.status_code == 422

    esc2 = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Mallory",
            "email": "mallory@company.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
            "is_admin": True,
        },
    )
    assert esc2.status_code == 422
    assert db.scalars(select(AnalystUser)).all() == []

    # Invalid / weak passwords & mismatched confirm_password rejected
    weak_passwords = [
        "Short1!",
        "alllowercase1234!",
        "ALLUPPERCASE1234!",
        "NoDigitsHereAtAll!",
        "NoSpecialChars12345",
        "            ",
    ]
    for bad_pw in weak_passwords:
        r_weak = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Weak Test",
                "email": "weak@company.com",
                "password": bad_pw,
                "confirm_password": bad_pw,
            },
        )
        assert r_weak.status_code == 422, f"Expected 422 for weak password {bad_pw!r}"

    r_mismatch = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Mismatch Test",
            "email": "mismatch@company.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW + "X",
        },
    )
    assert r_mismatch.status_code == 422

    # Valid registration then case-insensitive duplicate email check -> 409 Conflict
    r_ok = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Jordan Lee",
            "email": "jordan.lee@company.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
        },
    )
    assert r_ok.status_code == 201

    r_dup = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Jordan Imposter",
            "email": "JORDAN.LEE@company.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
        },
    )
    assert r_dup.status_code == 409


def test_concurrent_first_registrations_assign_single_admin_atomically(reg_client_and_db) -> None:
    _, db, TestSessionLocal, _ = reg_client_and_db

    def _register_worker(idx: int) -> tuple[int, str | None]:
        with TestClient(app) as worker_client:
            resp = worker_client.post(
                "/api/v1/auth/register",
                json={
                    "full_name": f"Analyst {idx}",
                    "email": f"analyst{idx}@company.com",
                    "password": STRONG_PW,
                    "confirm_password": STRONG_PW,
                },
            )
            role = resp.json()["analyst"]["role"] if resp.status_code == 201 else None
            return resp.status_code, role

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_register_worker, range(8)))

    assert all(code == 201 for code, _ in outcomes), outcomes
    roles = [role for _, role in outcomes]
    assert roles.count("admin") == 1, roles
    assert roles.count("analyst") == 7, roles

    db.expire_all()
    persisted = db.scalars(select(AnalystUser)).all()
    assert len(persisted) == 8
    assert [u.role for u in persisted].count("admin") == 1


def test_trusted_deployment_controls_existing_account_preservation_and_migration(
    reg_client_and_db, monkeypatch, tmp_path: Path
) -> None:
    client, db, _, _ = reg_client_and_db

    # Pre-existing provisioned analyst account remains intact and makes next self-registered user 'analyst'
    existing = create_analyst_account(
        db,
        username="soc_analyst",
        password=STRONG_PW,
        display_name="Initial Provisioned Admin",
        role="admin",
    )

    # Non-localhost company deployment origin (via Host or configured CORS_ORIGINS) is permitted
    monkeypatch.setattr(settings, "cors_origins", ["https://soc.company.internal"])
    r_company = client.post(
        "/api/v1/auth/register",
        headers={"Origin": "https://soc.company.internal", "Sec-Fetch-Site": "same-origin"},
        json={
            "full_name": "Company Analyst",
            "email": "team.member@company.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
        },
    )
    assert r_company.status_code == 201, r_company.text
    assert r_company.json()["analyst"]["role"] == "analyst"

    # Untrusted external origin or cross-site request is blocked with 403
    r_untrusted = client.post(
        "/api/v1/auth/register",
        headers={"Origin": "https://evil.attacker.example"},
        json={
            "full_name": "External Attacker",
            "email": "attacker@evil.example",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
        },
    )
    assert r_untrusted.status_code == 403

    r_cross_site = client.post(
        "/api/v1/auth/register",
        headers={"Sec-Fetch-Site": "cross-site"},
        json={
            "full_name": "Cross Site",
            "email": "csrf@company.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
        },
    )
    assert r_cross_site.status_code == 403

    # Optional email domain allowlist enforcement
    monkeypatch.setattr(settings, "registration_allowed_email_domains", ["company.com"])
    r_wrong_domain = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Outside User",
            "email": "outside@gmail.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
        },
    )
    assert r_wrong_domain.status_code == 422

    # Disabling self-registration blocks registration without breaking existing login
    monkeypatch.setattr(settings, "allow_self_registration", False)
    r_disabled = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Disabled Test",
            "email": "disabled@company.com",
            "password": STRONG_PW,
            "confirm_password": STRONG_PW,
        },
    )
    assert r_disabled.status_code == 403

    # Existing provisioned analyst account still logs in normally
    r_existing_login = client.post(
        "/api/v1/auth/login",
        json={"username": existing.username, "password": STRONG_PW},
    )
    assert r_existing_login.status_code == 200

    # Legacy analysts table migration adds email column without losing existing users
    legacy_db = tmp_path / "legacy_analysts.db"
    legacy_engine = create_engine(f"sqlite:///{legacy_db.as_posix()}")
    with legacy_engine.begin() as conn:
        conn.exec_driver_sql(
            """
            CREATE TABLE analysts (
                analyst_id VARCHAR(64) PRIMARY KEY,
                username VARCHAR(64) NOT NULL UNIQUE,
                display_name VARCHAR(128) NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                role VARCHAR(32) NOT NULL,
                is_active BOOLEAN NOT NULL,
                failed_login_attempts INTEGER NOT NULL,
                locked_until DATETIME,
                last_login_at DATETIME,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            INSERT INTO analysts (
                analyst_id, username, display_name, password_hash, role,
                is_active, failed_login_attempts, created_at, updated_at
            ) VALUES (
                'legacy-1', 'soc_analyst', 'SOC Admin', 'hash', 'admin',
                1, 0, '2026-12-10T00:00:00', '2026-12-10T00:00:00'
            )
            """
        )
    init_db(legacy_engine)
    cols = {c["name"] for c in inspect(legacy_engine).get_columns("analysts")}
    assert "email" in cols
    with legacy_engine.connect() as conn:
        row = conn.execute(text("SELECT username, email, role FROM analysts WHERE analyst_id='legacy-1'")).fetchone()
        assert row == ("soc_analyst", None, "admin")
    legacy_engine.dispose()
