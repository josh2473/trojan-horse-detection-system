"""
app/routes/auth_routes.py

Section 1.1: registration, login, role-based access.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.models.database import get_db, User, UserRole
from app.models.schemas import DateOfBirthIn, DateOfBirthOut, UserCreate, UserLogin, UserOut, Token
from app.core.auth import hash_password, verify_password, create_access_token
from app.core.dependencies import get_current_user

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(user_data: UserCreate, db: Session = Depends(get_db)):
    """
    New user registration (section 1.1: "New users shall be able to
    register and create an account").
    """
    existing = db.query(User).filter(
        (User.username == user_data.username) | (User.email == user_data.email)
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username or email already registered.")

    new_user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=hash_password(user_data.password),
        role=UserRole.USER,  # new registrations are always normal users, never admin
        date_of_birth=user_data.date_of_birth,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


@router.post("/login", response_model=Token)
def login(credentials: UserLogin, db: Session = Depends(get_db)):
    """
    Login endpoint - verifies credentials and issues a JWT token.
    Works identically for admins and normal users; the ROLE stored in
    the token is what determines what they can access afterward,
    fulfilling section 1.1's "separate login page for administrators /
    normal users" at the frontend level while sharing this one secure
    backend flow.
    """
    user = db.query(User).filter(User.username == credentials.username).first()

    if not user or not verify_password(credentials.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password.",
        )

    if not user.is_active:
        raise HTTPException(status_code=403, detail="This account has been deactivated.")

    token = create_access_token(data={"sub": user.username, "role": user.role.value, "user_id": user.id})
    return Token(access_token=token)


@router.get("/me/date-of-birth", response_model=DateOfBirthOut)
def read_date_of_birth(current_user: User = Depends(get_current_user)):
    """The signed-in user's own date of birth. No route returns anyone else's."""
    return DateOfBirthOut(date_of_birth=current_user.date_of_birth)


@router.put("/me/date-of-birth", response_model=DateOfBirthOut)
def save_date_of_birth(
    body: DateOfBirthIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Lets accounts made before registration asked for it add the date."""
    current_user.date_of_birth = body.date_of_birth
    db.commit()
    return DateOfBirthOut(date_of_birth=body.date_of_birth)
