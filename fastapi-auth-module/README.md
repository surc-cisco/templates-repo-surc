# FastAPI Auth Module

A complete authentication module for FastAPI applications with JWT tokens, HTTP-only cookies, and admin management.

## Features

- **JWT Authentication** - Secure token-based authentication
- **HTTP-only Cookies** - 60-minute session persistence (configurable)
- **Password Hashing** - bcrypt with configurable complexity requirements
- **Admin Role Support** - Role-based access control
- **Self-Signup Workflow** - With admin approval
- **Security Audit Logging** - Track all auth events
- **SQLite Database** - Simple setup, upgradeable to PostgreSQL

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run the example app
python main_example.py

# Or with uvicorn
uvicorn main_example:app --reload
```

Default admin credentials: `admin` / `admin` (password change required on first login)

## Usage

### 1. Copy files to your project

```
your_project/
├── auth.py
├── database.py
├── logger.py
└── main.py
```

### 2. Protect routes with dependencies

```python
from fastapi import Depends
import auth

# Require authentication
@app.get("/protected")
async def protected_route(user: dict = Depends(auth.get_current_user)):
    return {"user": user["username"]}

# Require admin role
@app.get("/admin-only")
async def admin_route(admin: dict = Depends(auth.get_admin_user)):
    return {"admin": admin["username"]}
```

### 3. Login endpoint

```python
@app.post("/api/auth/login")
async def login(request: LoginRequest, response: Response):
    user = auth.authenticate_user(request.username, request.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    token = auth.create_access_token(user["id"], user["username"], user["is_admin"])
    auth.set_auth_cookie(response, token)  # Set HTTP-only cookie
    
    return {"token": token, "user": {...}}
```

## Configuration

### auth.py

```python
# Cookie settings
COOKIE_MAX_AGE = 60 * 60  # 60 minutes
COOKIE_SECURE = False     # Set True for HTTPS
COOKIE_HTTPONLY = True
COOKIE_SAMESITE = "lax"

# JWT settings
ACCESS_TOKEN_EXPIRE_MINUTES = 60

# Password requirements
MIN_PASSWORD_LENGTH = 8
REQUIRE_UPPERCASE = True
REQUIRE_LOWERCASE = True
REQUIRE_DIGIT = True
REQUIRE_SPECIAL = False
```

### Environment Variables

```bash
JWT_SECRET_KEY=your-secret-key      # Optional: auto-generated if not set
DB_ENCRYPTION_KEY=your-encryption-key  # Optional: for encrypting sensitive data
```

## API Endpoints

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/auth/login` | POST | No | Login and get token |
| `/api/auth/logout` | POST | Yes | Logout and clear cookie |
| `/api/auth/me` | GET | Yes | Get current user info |
| `/api/auth/signup` | POST | No | Self-signup (pending approval) |
| `/api/auth/change-password` | POST | Yes | Change password |
| `/api/admin/users` | GET | Admin | List all users |
| `/api/admin/users` | POST | Admin | Create user |
| `/api/admin/users/{id}` | DELETE | Admin | Delete user |
| `/api/admin/users/pending` | GET | Admin | Get pending users |
| `/api/admin/users/{id}/approve` | POST | Admin | Approve user |
| `/api/admin/users/{id}/reject` | POST | Admin | Reject user |
| `/api/admin/audit-logs` | GET | Admin | Get security logs |

## Database Schema

### users
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER | Primary key |
| username | TEXT | Unique username |
| password_hash | TEXT | bcrypt hash |
| is_admin | INTEGER | Admin flag |
| must_change_password | INTEGER | Force password change |
| approval_status | TEXT | approved/pending/rejected |
| team_name | TEXT | User's team |
| created_at | TIMESTAMP | Creation time |
| last_login | TIMESTAMP | Last login time |

### security_audit_logs
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER | Primary key |
| timestamp | TIMESTAMP | Event time |
| event_type | TEXT | LOGIN_SUCCESS, LOGIN_FAILED, etc. |
| severity | TEXT | INFO, WARNING, ERROR, CRITICAL |
| user_id | INTEGER | Related user |
| ip_address | TEXT | Client IP |
| details | TEXT | Event details |

## Security Notes

- Secrets are auto-generated and stored in `.jwt_secret` and `.encryption_key`
- Add these files to `.gitignore`
- In production, use environment variables for secrets
- Enable `COOKIE_SECURE = True` when using HTTPS

## License

MIT
