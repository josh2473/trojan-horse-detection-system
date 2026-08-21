"""
app/core/dependencies.py

FastAPI "dependencies" - reusable pieces of logic that routes can request.
This one extracts and validates the current logged-in user from the
Authorization header on every protected request, enforcing section 1.1's
"Access to system functions shall be controlled according to the
authenticated user's role."
"""

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.models.database import get_db, User
from app.core.auth import decode_access_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    """Every protected route depends on this - it decodes the token,
    looks up the user, and rejects the request if anything is invalid."""
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    payload = decode_access_token(token)
    if payload is None:
        raise credentials_error

    username = payload.get("sub")
    if username is None:
        raise credentials_error

    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise credentials_error

    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """Use this instead of get_current_user on routes that should be
    admin-only (fulfills the "separate administrative access" requirement)."""
    if current_user.role.value != "admin":
        raise HTTPException(status_code=403, detail="Admin access required.")
    return current_user
