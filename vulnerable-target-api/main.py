"""Deliberately flawed FastAPI expense-tracker target API for SpecGuard testing."""

from __future__ import annotations

import copy
import os
from typing import Any

import jwt
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

JWT_SECRET = os.getenv(
    "JWT_SECRET",
    "specguard-local-demo-hs256-secret-key-2026",
)
JWT_ALGORITHM = "HS256"

app = FastAPI(
    title="ExpenseTracker Target API (Intentionally Vulnerable)",
    version="1.0.0",
    description=(
        "Deliberately flawed FastAPI app for local SpecGuard authorization testing. "
        "DO NOT deploy to production."
    ),
)

security = HTTPBearer(auto_error=False)

INITIAL_USERS: dict[str, dict[str, Any]] = {
    "user_a": {
        "id": "user_a",
        "username": "alice",
        "email": "alice@example.com",
        "full_name": "Alice Chen",
        "role": "user",
    },
    "user_b": {
        "id": "user_b",
        "username": "bob",
        "email": "bob@example.com",
        "full_name": "Bob Patel",
        "role": "user",
    },
}

INITIAL_EXPENSES: dict[str, dict[str, Any]] = {
    "exp-101": {
        "id": "exp-101",
        "owner_id": "user_a",
        "title": "Q4 Cloud Hosting Invoice",
        "amount": 482.50,
        "currency": "USD",
        "category": "infrastructure",
        "receipt_note": "Corp Visa ending 4421",
    },
    "exp-102": {
        "id": "exp-102",
        "owner_id": "user_a",
        "title": "Client Travel - Flight",
        "amount": 735.00,
        "currency": "USD",
        "category": "travel",
        "receipt_note": "Confidential client visit",
    },
    "exp-103": {
        "id": "exp-103",
        "owner_id": "user_a",
        "title": "Security Conference Pass",
        "amount": 1200.00,
        "currency": "USD",
        "category": "training",
        "receipt_note": "Approved by VP Engineering",
    },
    "exp-201": {
        "id": "exp-201",
        "owner_id": "user_b",
        "title": "Office Monitor",
        "amount": 319.99,
        "currency": "USD",
        "category": "hardware",
        "receipt_note": "Bob home office setup",
    },
}

USERS: dict[str, dict[str, Any]] = copy.deepcopy(INITIAL_USERS)
EXPENSES: dict[str, dict[str, Any]] = copy.deepcopy(INITIAL_EXPENSES)


def reset_store() -> None:
    """Restore in-memory data to initial seeded state (used by test fixtures)."""
    global USERS, EXPENSES
    USERS = copy.deepcopy(INITIAL_USERS)
    EXPENSES = copy.deepcopy(INITIAL_EXPENSES)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> dict[str, Any]:
    """Validate HS256 Bearer JWT and return the matching seeded user."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header",
        )
    try:
        payload = jwt.decode(
            credentials.credentials,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {exc}",
        ) from exc

    user_id = payload.get("sub")
    user = USERS.get(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unknown user in token",
        )
    return user


# 1. Public control route (must NOT be flagged)
@app.get("/public/health", tags=["public"])
def public_health() -> dict[str, str]:
    return {"status": "ok"}


# 2. Properly secured route (must NOT be flagged)
@app.get("/profile/me", tags=["profile"])
def get_my_profile(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return dict(current_user)


# 3. Intentional BOLA/IDOR: verifies JWT, forgets owner_id check
@app.get("/expenses/{expense_id}", tags=["expenses"])
def get_expense(
    expense_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    expense = EXPENSES.get(expense_id)
    if not expense:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Expense not found")
    # FLAW: missing check `if expense["owner_id"] != current_user["id"]: raise 403`
    return dict(expense)


# 4. Intentional BOLA/IDOR: verifies JWT, lets User B delete User A's expense
@app.delete("/expenses/{expense_id}", tags=["expenses"])
def delete_expense(
    expense_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    expense = EXPENSES.get(expense_id)
    if not expense:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Expense not found")
    # FLAW: missing check `if expense["owner_id"] != current_user["id"]: raise 403`
    deleted = EXPENSES.pop(expense_id)
    return {
        "deleted": True,
        "expense_id": deleted["id"],
        "owner_id": deleted["owner_id"],
        "deleted_by": current_user["id"],
    }


# 5. Intentional Missing Auth: forgot Depends(get_current_user), leaks user list publicly
@app.get("/admin/users", tags=["admin"])
def list_all_users() -> dict[str, Any]:
    # FLAW: missing `current_user: dict = Depends(get_current_user)` and admin role check
    return {
        "count": len(USERS),
        "users": list(USERS.values()),
    }
