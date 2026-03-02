"""
Authentication module with JWT + HTTP-only Cookie support for FastAPI.
Provides secure session management with 60-minute expiration.

Features:
- JWT tokens with configurable expiration
- HTTP-only cookie for secure session persistence
- Password hashing with bcrypt
- Password complexity validation
- Admin role support
- Bearer token + Cookie authentication

Usage:
    from auth import get_current_user, get_admin_user, authenticate_user
    
    @app.get("/protected")
    async def protected_route(user: dict = Depends(get_current_user)):
        return {"user": user["username"]}
"""

import os
import secrets
from datetime import datetime, timedelta
from typing import Optional
from pathlib import Path
import bcrypt
import jwt
from fastapi import HTTPException, Depends, status, Request, Response
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

# Import your database module
import database as db

# Optional: import your logger (or use print/logging)
try:
    from logger import auth_logger as log
except ImportError:
    import logging
    log = logging.getLogger("auth")

# ============== Cookie Configuration ==============
COOKIE_NAME = "session_token"
COOKIE_MAX_AGE = 60 * 60  # 60 minutes in seconds
COOKIE_SECURE = False  # Set True in production with HTTPS
COOKIE_HTTPONLY = True
COOKIE_SAMESITE = "lax"

# ============== JWT Configuration ==============
def _get_or_create_secret_key() -> str:
    """Get JWT secret from env, or load/create from file for persistence."""
    env_key = os.environ.get("JWT_SECRET_KEY")
    if env_key:
        return env_key
    
    secret_file = Path(__file__).parent / ".jwt_secret"
    if secret_file.exists():
        return secret_file.read_text().strip()
    
    new_secret = secrets.token_hex(32)
    secret_file.write_text(new_secret)
    secret_file.chmod(0o600)
    return new_secret

SECRET_KEY = _get_or_create_secret_key()
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

security = HTTPBearer(auto_error=False)

# ============== Password Configuration ==============
MIN_PASSWORD_LENGTH = 8
REQUIRE_UPPERCASE = True
REQUIRE_LOWERCASE = True
REQUIRE_DIGIT = True
REQUIRE_SPECIAL = False

def validate_password(password: str) -> tuple[bool, str]:
    """
    Validate password complexity.
    Returns (is_valid, error_message).
    """
    if len(password) < MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters"
    
    if REQUIRE_UPPERCASE and not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter"
    
    if REQUIRE_LOWERCASE and not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter"
    
    if REQUIRE_DIGIT and not any(c.isdigit() for c in password):
        return False, "Password must contain at least one digit"
    
    if REQUIRE_SPECIAL and not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
        return False, "Password must contain at least one special character"
    
    return True, ""

# ============== Password Hashing ==============
def hash_password(password: str) -> str:
    """Hash a password using bcrypt."""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash."""
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

# ============== JWT Token Management ==============
def create_access_token(user_id: int, username: str, is_admin: bool) -> str:
    """Create a JWT access token."""
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": str(user_id),
        "username": username,
        "is_admin": is_admin,
        "exp": expire,
        "iat": datetime.utcnow()
    }
    log.debug(f"Creating access token for user: {username} (expires={expire})")
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str) -> dict:
    """Decode and validate a JWT token."""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        log.warning("Token expired")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired"
        )
    except jwt.InvalidTokenError:
        log.warning("Invalid token attempted")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )

# ============== Cookie Management ==============
def set_auth_cookie(response: Response, token: str):
    """Set authentication cookie on response."""
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=COOKIE_MAX_AGE,
        httponly=COOKIE_HTTPONLY,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        path="/"
    )
    log.debug(f"Set auth cookie, max_age={COOKIE_MAX_AGE}s")

def clear_auth_cookie(response: Response):
    """Clear authentication cookie."""
    response.delete_cookie(key=COOKIE_NAME, path="/")
    log.debug("Cleared auth cookie")

# ============== Token Extraction ==============
def get_token_from_request(request: Request, credentials: HTTPAuthorizationCredentials = None) -> Optional[str]:
    """Extract token from Bearer header or cookie."""
    if credentials and credentials.credentials:
        return credentials.credentials
    
    token = request.cookies.get(COOKIE_NAME)
    if token:
        return token
    
    return None

# ============== FastAPI Dependencies ==============
async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security)
) -> dict:
    """Dependency to get current authenticated user from Bearer token or cookie."""
    token = get_token_from_request(request, credentials)
    
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated"
        )
    
    payload = decode_token(token)
    
    user_id = int(payload.get("sub"))
    user = db.get_user_by_id(user_id)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    return {
        "id": user["id"],
        "username": user["username"],
        "is_admin": bool(user["is_admin"]),
        "must_change_password": bool(user.get("must_change_password", False))
    }

async def get_admin_user(current_user: dict = Depends(get_current_user)) -> dict:
    """Dependency to require admin privileges."""
    if not current_user.get("is_admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required"
        )
    return current_user

# ============== Authentication ==============
def authenticate_user(username: str, password: str) -> Optional[dict]:
    """Authenticate a user with username and password."""
    log.info(f"Authentication attempt for user: {username}")
    user = db.get_user_by_username(username)
    if not user:
        log.warning(f"Authentication failed: user not found - {username}")
        return None
    if not verify_password(password, user["password_hash"]):
        log.warning(f"Authentication failed: invalid password - {username}")
        return None
    
    db.update_user_login(user["id"])
    log.info(f"Authentication successful: {username}")
    return user

# ============== Admin Bootstrap ==============
def create_admin_user_if_not_exists():
    """Create default admin user if no users exist."""
    users = db.get_all_users()
    if not users:
        password_hash = hash_password("admin")
        db.create_user("admin", password_hash, is_admin=True, must_change_password=True)
        log.info("Created default admin user: admin (password change required)")

# Auto-create admin on module load
create_admin_user_if_not_exists()
