"""Generate HS256 JWT tokens for user_a and user_b and print sample expense IDs."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone

import jwt

JWT_SECRET = os.getenv(
    "JWT_SECRET",
    "specguard-local-demo-hs256-secret-key-2026",
)
JWT_ALGORITHM = "HS256"

USER_A_SAMPLE_EXPENSE_IDS = ["exp-101", "exp-102", "exp-103"]


def create_token(user_id: str, role: str = "user", hours: int = 24) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=hours)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def get_seed_bundle() -> dict[str, object]:
    return {
        "token_a": create_token("user_a", role="user"),
        "token_b": create_token("user_b", role="user"),
        "sample_ids": list(USER_A_SAMPLE_EXPENSE_IDS),
    }


if __name__ == "__main__":
    bundle = get_seed_bundle()
    print("=== SpecGuard Target API Seed Credentials ===")
    print(f"user_a JWT (TOKEN_A): {bundle['token_a']}")
    print(f"user_b JWT (TOKEN_B): {bundle['token_b']}")
    print(f"user_a sample expense_ids: {', '.join(USER_A_SAMPLE_EXPENSE_IDS)}")
    print("\nJSON:")
    print(json.dumps(bundle, indent=2))
