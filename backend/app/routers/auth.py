from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from ..audit import log_action
from ..database import get_db
from ..deps import get_current_user
from ..models import User
from ..schemas import Token, UserOut
from ..security import create_access_token, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login", response_model=Token)
def login(request: Request, form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == form.username).first()
    # Inactive (disabled) accounts get the same 401 as bad credentials to
    # avoid leaking account status.
    if not user or not user.is_active or not verify_password(form.password, user.password_hash):
        log_action(db, username=form.username, action="login_failed",
                   ip_address=request.client.host if request.client else None)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
    token = create_access_token(user.username, user.role.value)
    log_action(db, username=user.username, action="login",
               ip_address=request.client.host if request.client else None)
    return Token(access_token=token, role=user.role, username=user.username)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user
