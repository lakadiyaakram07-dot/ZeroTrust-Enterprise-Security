from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)

from app.database.connection import Base


# ============================================================
# ENTERPRISE USERS
# ============================================================

class User(Base):
    __tablename__ = "users"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    username = Column(
        String(100),
        unique=True,
        index=True,
        nullable=False
    )

    email = Column(
        String(150),
        unique=True,
        index=True,
        nullable=False
    )

    password_hash = Column(
        String(255),
        nullable=False
    )

    # admin / employee / auditor
    role = Column(
        String(50),
        default="employee",
        nullable=False
    )

    is_active = Column(
        Boolean,
        default=True,
        nullable=False
    )

    # MFA
    mfa_enabled = Column(
        Boolean,
        default=False,
        nullable=False
    )

    mfa_secret = Column(
        String(255),
        nullable=True
    )

    # Login protection
    failed_login_attempts = Column(
        Integer,
        default=0,
        nullable=False
    )

    locked_until = Column(
        DateTime,
        nullable=True
    )

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )


# ============================================================
# DEVICE TRUST
# ============================================================

class TrustedDevice(Base):
    __tablename__ = "trusted_devices"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    device_id = Column(
        String(150),
        unique=True,
        index=True,
        nullable=False
    )

    device_name = Column(
        String(150),
        nullable=False
    )

    # trusted / untrusted / blocked
    trust_status = Column(
        String(50),
        default="untrusted",
        nullable=False
    )

    last_seen = Column(
        DateTime,
        default=datetime.utcnow
    )

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )


# ============================================================
# IAM ACCESS POLICIES
# ============================================================

class AccessPolicy(Base):
    __tablename__ = "access_policies"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    name = Column(
        String(150),
        nullable=False
    )

    # admin / employee / auditor
    role = Column(
        String(50),
        nullable=False
    )

    # Example:
    # finance
    # hr
    # security_logs
    # admin_console
    resource = Column(
        String(100),
        nullable=False
    )

    # read / write / delete / manage
    action = Column(
        String(50),
        nullable=False
    )

    # allow / deny
    effect = Column(
        String(20),
        default="deny",
        nullable=False
    )

    requires_mfa = Column(
        Boolean,
        default=True,
        nullable=False
    )

    requires_trusted_device = Column(
        Boolean,
        default=True,
        nullable=False
    )

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )


# ============================================================
# ZERO TRUST AUDIT LOG
# ============================================================

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=True
    )

    event_type = Column(
        String(100),
        nullable=False
    )

    action = Column(
        String(100),
        nullable=True
    )

    resource = Column(
        String(100),
        nullable=True
    )

    ip_address = Column(
        String(50),
        nullable=True
    )

    device_id = Column(
        String(150),
        nullable=True
    )

    # ALLOW / DENY / INFO
    decision = Column(
        String(20),
        nullable=False
    )

    details = Column(
        Text,
        nullable=True
    )

    timestamp = Column(
        DateTime,
        default=datetime.utcnow
    )

    # ============================================================
# ENCRYPTED ENTERPRISE DATA
# ============================================================

class SecureRecord(Base):
    __tablename__ = "secure_records"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    owner_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    title = Column(
        String(150),
        nullable=False
    )

    classification = Column(
        String(50),
        default="CONFIDENTIAL",
        nullable=False
    )

    encrypted_data = Column(
        Text,
        nullable=False
    )

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )