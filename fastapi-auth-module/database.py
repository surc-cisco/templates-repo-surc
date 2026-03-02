"""
Database module for user authentication and session management.
Uses SQLite for simplicity - can be upgraded to PostgreSQL later.

Features:
- User CRUD operations
- Password management
- Admin approval workflow
- Security audit logging
- Encrypted sensitive data storage

Usage:
    import database as db
    
    # Create user
    user_id = db.create_user("john", password_hash, is_admin=False)
    
    # Get user
    user = db.get_user_by_username("john")
"""

import sqlite3
import os
import json
import secrets
from datetime import datetime, timedelta
from contextlib import contextmanager
from pathlib import Path
from typing import Optional, List
from enum import Enum

# Optional: encryption for sensitive data
try:
    from cryptography.fernet import Fernet
    ENCRYPTION_AVAILABLE = True
except ImportError:
    ENCRYPTION_AVAILABLE = False

# Optional: import your logger
try:
    from logger import db_logger as log
except ImportError:
    import logging
    log = logging.getLogger("database")

# ============== Database Configuration ==============
DB_DIR = Path(__file__).parent
DB_PATH = DB_DIR / "app.db"

# ============== Encryption (Optional) ==============
def _get_or_create_encryption_key() -> bytes:
    """Get encryption key from env or file for persistence."""
    if not ENCRYPTION_AVAILABLE:
        return None
    
    env_key = os.environ.get("DB_ENCRYPTION_KEY")
    if env_key:
        return env_key.encode()
    
    key_file = DB_DIR / ".encryption_key"
    if key_file.exists():
        return key_file.read_bytes()
    
    new_key = Fernet.generate_key()
    key_file.write_bytes(new_key)
    key_file.chmod(0o600)
    return new_key

_ENCRYPTION_KEY = _get_or_create_encryption_key()
_fernet = Fernet(_ENCRYPTION_KEY) if ENCRYPTION_AVAILABLE and _ENCRYPTION_KEY else None

def encrypt_value(value: str) -> str:
    """Encrypt a string value."""
    if not value or not _fernet:
        return value
    return _fernet.encrypt(value.encode()).decode()

def decrypt_value(encrypted: str) -> str:
    """Decrypt an encrypted string value."""
    if not encrypted or not _fernet:
        return encrypted
    try:
        return _fernet.decrypt(encrypted.encode()).decode()
    except Exception:
        return encrypted

# ============== Database Connection ==============
def get_db_path():
    return str(DB_PATH)

@contextmanager
def get_db():
    """Context manager for database connections."""
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception as e:
        log.error(f"Database transaction failed: {e}")
        conn.rollback()
        raise
    finally:
        conn.close()

# ============== Database Initialization ==============
def init_db():
    """Initialize database tables."""
    log.info(f"Initializing database at {DB_PATH}")
    with get_db() as conn:
        cursor = conn.cursor()
        
        # Users table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_admin INTEGER DEFAULT 0,
                must_change_password INTEGER DEFAULT 0,
                approval_status TEXT DEFAULT 'approved',
                team_name TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )
        """)
        
        # Add columns if they don't exist (migration support)
        migrations = [
            "ALTER TABLE users ADD COLUMN must_change_password INTEGER DEFAULT 0",
            "ALTER TABLE users ADD COLUMN approval_status TEXT DEFAULT 'approved'",
            "ALTER TABLE users ADD COLUMN team_name TEXT",
        ]
        for migration in migrations:
            try:
                cursor.execute(migration)
            except sqlite3.OperationalError:
                pass  # Column already exists
        
        # Security audit logs
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                user_id INTEGER,
                username TEXT,
                ip_address TEXT,
                user_agent TEXT,
                details TEXT,
                success INTEGER DEFAULT 1,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
            )
        """)
        
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp 
            ON security_audit_logs(timestamp DESC)
        """)
        
        conn.commit()

# ============== Audit Event Types ==============
class AuditEventType:
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILED = "LOGIN_FAILED"
    LOGOUT = "LOGOUT"
    PASSWORD_CHANGE = "PASSWORD_CHANGE"
    USER_CREATED = "USER_CREATED"
    USER_DELETED = "USER_DELETED"
    USER_APPROVED = "USER_APPROVED"
    USER_REJECTED = "USER_REJECTED"
    ADMIN_ACCESS = "ADMIN_ACCESS"

class AuditSeverity:
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"

# ============== User Operations ==============
def create_user(username: str, password_hash: str, is_admin: bool = False, must_change_password: bool = False) -> int:
    """Create a new user. Returns user ID."""
    log.info(f"Creating user: {username}, is_admin={is_admin}")
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password_hash, is_admin, must_change_password) VALUES (?, ?, ?, ?)",
            (username, password_hash, 1 if is_admin else 0, 1 if must_change_password else 0)
        )
        user_id = cursor.lastrowid
        log.info(f"User created: id={user_id}, username={username}")
        return user_id

def get_user_by_username(username: str) -> Optional[dict]:
    """Get user by username."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        return dict(row) if row else None

def get_user_by_id(user_id: int) -> Optional[dict]:
    """Get user by ID."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

def get_all_users() -> list:
    """Get all users (for admin panel)."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, is_admin, created_at, last_login, approval_status, team_name FROM users")
        return [dict(row) for row in cursor.fetchall()]

def get_pending_users() -> list:
    """Get users pending approval."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, team_name, created_at FROM users WHERE approval_status = 'pending'")
        return [dict(row) for row in cursor.fetchall()]

def approve_user(user_id: int):
    """Approve a pending user."""
    log.info(f"Approving user: id={user_id}")
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET approval_status = 'approved' WHERE id = ?", (user_id,))

def reject_user(user_id: int):
    """Reject a pending user."""
    log.info(f"Rejecting user: id={user_id}")
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET approval_status = 'rejected' WHERE id = ?", (user_id,))

def create_signup_user(username: str, password_hash: str, team_name: str) -> int:
    """Create a new user from self-signup (pending approval)."""
    log.info(f"Creating signup user: {username}, team: {team_name}")
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password_hash, is_admin, approval_status, team_name, must_change_password) VALUES (?, ?, 0, 'pending', ?, 0)",
            (username, password_hash, team_name)
        )
        return cursor.lastrowid

def update_user_login(user_id: int):
    """Update last login timestamp."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE users SET last_login = ? WHERE id = ?",
            (datetime.utcnow().isoformat(), user_id)
        )

def delete_user(user_id: int):
    """Delete a user."""
    log.info(f"Deleting user: id={user_id}")
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))

def update_user_password(user_id: int, password_hash: str, clear_must_change: bool = True):
    """Update user's password and optionally clear must_change_password flag."""
    with get_db() as conn:
        cursor = conn.cursor()
        if clear_must_change:
            cursor.execute(
                "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
                (password_hash, user_id)
            )
        else:
            cursor.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (password_hash, user_id)
            )

# ============== Security Audit Logging ==============
def log_security_event(
    event_type: str,
    severity: str,
    user_id: int = None,
    username: str = None,
    ip_address: str = None,
    user_agent: str = None,
    details: str = None,
    success: bool = True
):
    """Log a security audit event."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO security_audit_logs 
            (event_type, severity, user_id, username, ip_address, user_agent, details, success)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (event_type, severity, user_id, username, ip_address, user_agent, details, 1 if success else 0))

def get_audit_logs(limit: int = 100, event_type: str = None) -> list:
    """Get security audit logs."""
    with get_db() as conn:
        cursor = conn.cursor()
        if event_type:
            cursor.execute(
                "SELECT * FROM security_audit_logs WHERE event_type = ? ORDER BY timestamp DESC LIMIT ?",
                (event_type, limit)
            )
        else:
            cursor.execute(
                "SELECT * FROM security_audit_logs ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            )
        return [dict(row) for row in cursor.fetchall()]

def get_audit_log_stats() -> dict:
    """Get audit log statistics."""
    with get_db() as conn:
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) as total FROM security_audit_logs")
        total = cursor.fetchone()['total']
        
        cursor.execute("""
            SELECT COUNT(*) as count FROM security_audit_logs 
            WHERE event_type = 'LOGIN_FAILED' 
            AND timestamp > datetime('now', '-24 hours')
        """)
        failed_logins_24h = cursor.fetchone()['count']
        
        cursor.execute("""
            SELECT event_type, COUNT(*) as count 
            FROM security_audit_logs 
            WHERE timestamp > datetime('now', '-7 days')
            GROUP BY event_type
            ORDER BY count DESC
        """)
        events_by_type = [dict(row) for row in cursor.fetchall()]
        
        return {
            "total_events": total,
            "failed_logins_24h": failed_logins_24h,
            "events_by_type": events_by_type
        }

# Initialize database on module import
init_db()
