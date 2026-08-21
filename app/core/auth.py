"""
app/core/auth.py

PHASE 3 — Authentication
---------------------------
Section 1.1: "separate login page for administrators / normal users",
"secure password handling and role-based access control" (section 3.1).

Two things happen here:
1. Password hashing - we NEVER store what the user typed. We store a
   bcrypt hash, which is a one-way transformation. "Password123" always
   hashes to the same string, but you can't reverse the hash back into
   the original password - that's the whole point.

2. JWT tokens ("JSON Web Tokens") - after a user logs in successfully,
   we give them a signed token instead of asking for their password on
   every single request. The token proves who they are for a limited time.
"""

import bcrypt
from jose import jwt, JWTError
from datetime import datetime, timedelta
from typing import Optional
import os

# bcrypt is the industry-standard password hashing algorithm - it's
# deliberately slow, which makes brute-force password guessing impractical.
# We call the bcrypt library directly (rather than through passlib) to
# avoid a known passlib/bcrypt version-compatibility issue.
#
# NOTE: bcrypt has a hard 72-BYTE limit on password length (a quirk of the
# underlying algorithm, not a security weakness) - we truncate defensively
# below so unusually long passwords don't cause an error.

# In a REAL deployment, this secret key must come from an environment
# variable, never hardcoded in source code (and never committed to GitHub).
# For development, a placeholder is fine.
# In production, SECRET_KEY MUST come from an environment variable -
# never hardcode a real secret in source code that goes on GitHub.
# For local development, if no environment variable is set, we fall
# back to a placeholder - fine for running on your own machine, but
# you should set a real, random SECRET_KEY before deploying anywhere
# public-facing. Generate one with: python -c "import secrets; print(secrets.token_hex(32))"
SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "dev-secret-key-change-this-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24  # tokens valid for 24 hours


def hash_password(plain_password: str) -> str:
    """Turns a plain password into a secure hash for storage."""
    password_bytes = plain_password.encode("utf-8")[:72]  # bcrypt's hard limit
    hashed = bcrypt.hashpw(password_bytes, bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Checks a login attempt's password against the stored hash."""
    password_bytes = plain_password.encode("utf-8")[:72]
    return bcrypt.checkpw(password_bytes, hashed_password.encode("utf-8"))


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """
    Creates a signed JWT token containing the user's identity (and role,
    so we can enforce section 1.1's "access controlled according to the
    authenticated user's role" requirement).
    """
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> Optional[dict]:
    """Verifies and decodes a token. Returns None if invalid or expired."""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        return None
