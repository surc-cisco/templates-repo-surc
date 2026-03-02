"""
Example FastAPI application using the auth module.
Copy and adapt this for your project.
"""

from fastapi import FastAPI, Depends, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import auth
import database as db
from logger import api_logger as log

app = FastAPI(title="My App", version="1.0.0")

# CORS - adjust origins for your needs
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ============== Request Models ==============
class LoginRequest(BaseModel):
    username: str
    password: str

class SignupRequest(BaseModel):
    username: str
    password: str
    team_name: str = ""

class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str

class CreateUserRequest(BaseModel):
    username: str
    password: str
    is_admin: bool = False

# ============== Auth Endpoints ==============
@app.post("/api/auth/login")
async def login(request: LoginRequest, req: Request, response: Response):
    """Login and get JWT token (also sets HTTP-only cookie)."""
    user = auth.authenticate_user(request.username, request.password)
    if not user:
        db.log_security_event(
            event_type=db.AuditEventType.LOGIN_FAILED,
            severity=db.AuditSeverity.WARNING,
            username=request.username,
            ip_address=req.client.host if req.client else "unknown",
            details="Invalid credentials"
        )
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    # Check approval status
    if user.get("approval_status") == "pending":
        raise HTTPException(status_code=403, detail="Account pending approval")
    if user.get("approval_status") == "rejected":
        raise HTTPException(status_code=403, detail="Account has been rejected")
    
    token = auth.create_access_token(user["id"], user["username"], bool(user["is_admin"]))
    
    # Set HTTP-only cookie
    auth.set_auth_cookie(response, token)
    log.info(f"Session cookie set for user: {user['username']} (60 min)")
    
    # Log successful login
    db.log_security_event(
        event_type=db.AuditEventType.LOGIN_SUCCESS,
        severity=db.AuditSeverity.INFO,
        user_id=user["id"],
        username=user["username"],
        ip_address=req.client.host if req.client else "unknown"
    )
    
    return {
        "token": token,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "is_admin": bool(user["is_admin"]),
            "must_change_password": bool(user.get("must_change_password", False))
        }
    }

@app.post("/api/auth/logout")
async def logout(response: Response, current_user: dict = Depends(auth.get_current_user)):
    """Logout and clear session cookie."""
    auth.clear_auth_cookie(response)
    db.log_security_event(
        event_type=db.AuditEventType.LOGOUT,
        severity=db.AuditSeverity.INFO,
        user_id=current_user["id"],
        username=current_user["username"]
    )
    return {"message": "Logged out successfully"}

@app.get("/api/auth/me")
async def get_me(current_user: dict = Depends(auth.get_current_user)):
    """Get current user info."""
    return current_user

@app.post("/api/auth/signup")
async def signup(request: SignupRequest, req: Request):
    """Self-signup (requires admin approval)."""
    # Validate password
    is_valid, error = auth.validate_password(request.password)
    if not is_valid:
        raise HTTPException(status_code=400, detail=error)
    
    # Check if username exists
    if db.get_user_by_username(request.username):
        raise HTTPException(status_code=400, detail="Username already exists")
    
    password_hash = auth.hash_password(request.password)
    user_id = db.create_signup_user(request.username, password_hash, request.team_name)
    
    db.log_security_event(
        event_type=db.AuditEventType.USER_CREATED,
        severity=db.AuditSeverity.INFO,
        user_id=user_id,
        username=request.username,
        ip_address=req.client.host if req.client else "unknown",
        details=f"Self-signup, team: {request.team_name}"
    )
    
    return {"status": "pending", "message": "Account created, pending admin approval"}

@app.post("/api/auth/change-password")
async def change_password(
    request: ChangePasswordRequest,
    req: Request,
    current_user: dict = Depends(auth.get_current_user)
):
    """Change current user's password."""
    user = db.get_user_by_id(current_user["id"])
    
    if not auth.verify_password(request.current_password, user["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    
    is_valid, error = auth.validate_password(request.new_password)
    if not is_valid:
        raise HTTPException(status_code=400, detail=error)
    
    new_hash = auth.hash_password(request.new_password)
    db.update_user_password(current_user["id"], new_hash, clear_must_change=True)
    
    db.log_security_event(
        event_type=db.AuditEventType.PASSWORD_CHANGE,
        severity=db.AuditSeverity.INFO,
        user_id=current_user["id"],
        username=current_user["username"],
        ip_address=req.client.host if req.client else "unknown"
    )
    
    return {"status": "success", "message": "Password changed successfully"}

# ============== Admin Endpoints ==============
@app.get("/api/admin/users")
async def list_users(admin: dict = Depends(auth.get_admin_user)):
    """List all users (admin only)."""
    return {"users": db.get_all_users()}

@app.post("/api/admin/users")
async def create_user(request: CreateUserRequest, req: Request, admin: dict = Depends(auth.get_admin_user)):
    """Create a new user (admin only)."""
    if db.get_user_by_username(request.username):
        raise HTTPException(status_code=400, detail="Username already exists")
    
    is_valid, error = auth.validate_password(request.password)
    if not is_valid:
        raise HTTPException(status_code=400, detail=error)
    
    password_hash = auth.hash_password(request.password)
    user_id = db.create_user(request.username, password_hash, is_admin=request.is_admin, must_change_password=True)
    
    db.log_security_event(
        event_type=db.AuditEventType.USER_CREATED,
        severity=db.AuditSeverity.INFO,
        user_id=admin["id"],
        username=admin["username"],
        ip_address=req.client.host if req.client else "unknown",
        details=f"Created user: {request.username}"
    )
    
    return {"status": "created", "user_id": user_id}

@app.delete("/api/admin/users/{user_id}")
async def delete_user(user_id: int, req: Request, admin: dict = Depends(auth.get_admin_user)):
    """Delete a user (admin only)."""
    if user_id == admin["id"]:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    
    user = db.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    db.delete_user(user_id)
    
    db.log_security_event(
        event_type=db.AuditEventType.USER_DELETED,
        severity=db.AuditSeverity.WARNING,
        user_id=admin["id"],
        username=admin["username"],
        ip_address=req.client.host if req.client else "unknown",
        details=f"Deleted user: {user['username']}"
    )
    
    return {"status": "deleted"}

@app.get("/api/admin/users/pending")
async def get_pending_users(admin: dict = Depends(auth.get_admin_user)):
    """Get users pending approval (admin only)."""
    return {"pending_users": db.get_pending_users()}

@app.post("/api/admin/users/{user_id}/approve")
async def approve_user(user_id: int, req: Request, admin: dict = Depends(auth.get_admin_user)):
    """Approve a pending user (admin only)."""
    user = db.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    db.approve_user(user_id)
    
    db.log_security_event(
        event_type=db.AuditEventType.USER_APPROVED,
        severity=db.AuditSeverity.INFO,
        user_id=admin["id"],
        username=admin["username"],
        ip_address=req.client.host if req.client else "unknown",
        details=f"Approved user: {user['username']}"
    )
    
    return {"status": "approved"}

@app.post("/api/admin/users/{user_id}/reject")
async def reject_user(user_id: int, req: Request, admin: dict = Depends(auth.get_admin_user)):
    """Reject a pending user (admin only)."""
    user = db.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    db.reject_user(user_id)
    
    db.log_security_event(
        event_type=db.AuditEventType.USER_REJECTED,
        severity=db.AuditSeverity.WARNING,
        user_id=admin["id"],
        username=admin["username"],
        ip_address=req.client.host if req.client else "unknown",
        details=f"Rejected user: {user['username']}"
    )
    
    return {"status": "rejected"}

@app.get("/api/admin/audit-logs")
async def get_audit_logs(limit: int = 100, admin: dict = Depends(auth.get_admin_user)):
    """Get security audit logs (admin only)."""
    return {"logs": db.get_audit_logs(limit)}

@app.get("/api/admin/audit-logs/stats")
async def get_audit_stats(admin: dict = Depends(auth.get_admin_user)):
    """Get audit log statistics (admin only)."""
    return db.get_audit_log_stats()

# ============== Protected Routes Example ==============
@app.get("/api/protected")
async def protected_route(current_user: dict = Depends(auth.get_current_user)):
    """Example protected route - requires authentication."""
    return {"message": f"Hello, {current_user['username']}!"}

@app.get("/api/admin-only")
async def admin_only_route(admin: dict = Depends(auth.get_admin_user)):
    """Example admin-only route."""
    return {"message": f"Hello Admin {admin['username']}!"}

# ============== Run ==============
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
