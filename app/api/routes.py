from datetime import datetime, timedelta

from app.services.iam_service import IAMService

from app.services.encryption_service import EncryptionService

import pyotp

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Request,
    status,
)

from sqlalchemy.orm import Session

from app.api.schemas import (
    DeviceRegister,
    OTPCode,
    TokenResponse,
    UserLogin,
    UserRegister,
    SecureRecordCreate
)

from app.database.connection import get_db

from app.database.models import (
    AccessPolicy,
    AuditLog,
    TrustedDevice,
    User,
    SecureRecord
)

from app.security.auth import (
    get_current_user,
    require_role,
)

from app.security.security import (
    create_access_token,
    hash_password,
    verify_password,
)


# ============================================================
# ROUTER
# ============================================================

router = APIRouter(
    prefix="/api"
)


# ============================================================
# USER REGISTRATION
# ============================================================

@router.post("/auth/register")
def register_user(
    user_data: UserRegister,
    request: Request,
    db: Session = Depends(get_db),
):

    # --------------------------------------------------------
    # Check username
    # --------------------------------------------------------

    existing_username = (
        db.query(User)
        .filter(
            User.username == user_data.username
        )
        .first()
    )

    if existing_username:

        raise HTTPException(
            status_code=400,
            detail="Username already exists",
        )


    # --------------------------------------------------------
    # Check email
    # --------------------------------------------------------

    existing_email = (
        db.query(User)
        .filter(
            User.email == user_data.email
        )
        .first()
    )

    if existing_email:

        raise HTTPException(
            status_code=400,
            detail="Email already exists",
        )


    # --------------------------------------------------------
    # Create user
    # --------------------------------------------------------

    new_user = User(
        username=user_data.username,
        email=user_data.email,

        password_hash=hash_password(
            user_data.password
        ),

        # Public registration always receives
        # least-privilege employee role.
        role="employee",

        is_active=True,
        mfa_enabled=False,
    )


    db.add(
        new_user
    )

    # Gives us the user ID before commit.
    db.flush()


    # --------------------------------------------------------
    # Audit registration
    # --------------------------------------------------------

    audit = AuditLog(
        user_id=new_user.id,

        event_type="USER_REGISTERED",

        action="register",

        resource="identity",

        ip_address=(
            request.client.host
            if request.client
            else None
        ),

        decision="ALLOW",

        details="New employee account created",
    )


    db.add(
        audit
    )

    db.commit()

    db.refresh(
        new_user
    )


    return {
        "message": "User registered successfully",
        "username": new_user.username,
        "role": new_user.role,
    }


# ============================================================
# MFA SETUP
# ============================================================

@router.post("/mfa/setup")
def setup_mfa(
    current_user: User = Depends(
        get_current_user
    ),
    db: Session = Depends(get_db),
):

    # --------------------------------------------------------
    # Prevent duplicate activation
    # --------------------------------------------------------

    if current_user.mfa_enabled:

        raise HTTPException(
            status_code=400,
            detail="MFA is already enabled",
        )


    # --------------------------------------------------------
    # Generate secret
    # --------------------------------------------------------

    if not current_user.mfa_secret:

        current_user.mfa_secret = (
            pyotp.random_base32()
        )

        db.commit()

        db.refresh(
            current_user
        )


    # --------------------------------------------------------
    # Generate authenticator provisioning URI
    # --------------------------------------------------------

    totp = pyotp.TOTP(
        current_user.mfa_secret
    )


    provisioning_uri = (
        totp.provisioning_uri(
            name=current_user.email,
            issuer_name=(
                "ZeroTrust Enterprise Security"
            ),
        )
    )


    return {
        "message": "MFA setup initiated",
        "secret": current_user.mfa_secret,
        "provisioning_uri": provisioning_uri,
    }


# ============================================================
# MFA VERIFY / ACTIVATE
# ============================================================

@router.post("/mfa/verify")
def verify_mfa_setup(
    otp_data: OTPCode,
    request: Request,

    current_user: User = Depends(
        get_current_user
    ),

    db: Session = Depends(get_db),
):

    # --------------------------------------------------------
    # Ensure setup started
    # --------------------------------------------------------

    if not current_user.mfa_secret:

        raise HTTPException(
            status_code=400,
            detail="MFA setup has not been started",
        )


    # --------------------------------------------------------
    # Verify TOTP
    # --------------------------------------------------------

    totp = pyotp.TOTP(
        current_user.mfa_secret
    )


    valid = totp.verify(
        otp_data.code,

        # Allows a very small clock difference.
        valid_window=1,
    )


    # --------------------------------------------------------
    # Invalid MFA activation code
    # --------------------------------------------------------

    if not valid:

        audit = AuditLog(
            user_id=current_user.id,

            event_type=(
                "MFA_VERIFICATION_FAILED"
            ),

            action="mfa_verify",

            resource="identity",

            ip_address=(
                request.client.host
                if request.client
                else None
            ),

            decision="DENY",

            details=(
                "Invalid MFA activation code"
            ),
        )


        db.add(
            audit
        )

        db.commit()


        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )


    # --------------------------------------------------------
    # Enable MFA
    # --------------------------------------------------------

    current_user.mfa_enabled = True


    audit = AuditLog(
        user_id=current_user.id,

        event_type="MFA_ENABLED",

        action="mfa_enable",

        resource="identity",

        ip_address=(
            request.client.host
            if request.client
            else None
        ),

        decision="ALLOW",

        details=(
            "TOTP multi-factor authentication enabled"
        ),
    )


    db.add(
        audit
    )

    db.commit()


    return {
        "message": "MFA enabled successfully"
    }


# ============================================================
# USER LOGIN
# ============================================================

@router.post(
    "/auth/login",
    response_model=TokenResponse,
)
def login_user(
    login_data: UserLogin,
    request: Request,
    db: Session = Depends(get_db),
):

    # --------------------------------------------------------
    # Find user
    # --------------------------------------------------------

    user = (
        db.query(User)
        .filter(
            User.username == login_data.username
        )
        .first()
    )


    # --------------------------------------------------------
    # Unknown username
    # --------------------------------------------------------

    if not user:

        audit = AuditLog(
            user_id=None,

            event_type="LOGIN_FAILED",

            action="login",

            resource="identity",

            ip_address=(
                request.client.host
                if request.client
                else None
            ),

            decision="DENY",

            details=(
                "Login attempt for unknown username: "
                + login_data.username
            ),
        )


        db.add(
            audit
        )

        db.commit()


        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )


    # --------------------------------------------------------
    # Disabled account
    # --------------------------------------------------------

    if not user.is_active:

        audit = AuditLog(
            user_id=user.id,

            event_type="LOGIN_BLOCKED",

            action="login",

            resource="identity",

            ip_address=(
                request.client.host
                if request.client
                else None
            ),

            decision="DENY",

            details="User account is disabled",
        )


        db.add(
            audit
        )

        db.commit()


        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )


    # --------------------------------------------------------
    # Check existing account lock
    # --------------------------------------------------------

    if user.locked_until:

        if (
            user.locked_until
            > datetime.utcnow()
        ):

            audit = AuditLog(
                user_id=user.id,

                event_type="LOGIN_BLOCKED",

                action="login",

                resource="identity",

                ip_address=(
                    request.client.host
                    if request.client
                    else None
                ),

                decision="DENY",

                details=(
                    "Login blocked because "
                    "account is temporarily locked"
                ),
            )


            db.add(
                audit
            )

            db.commit()


            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account temporarily locked",
            )


        # Lock expired.
        user.locked_until = None
        user.failed_login_attempts = 0


    # --------------------------------------------------------
    # Password verification
    # --------------------------------------------------------

    if not verify_password(
        login_data.password,
        user.password_hash,
    ):

        user.failed_login_attempts += 1


        # ----------------------------------------------------
        # Account lock after 5 failures
        # ----------------------------------------------------

        if user.failed_login_attempts >= 5:

            user.locked_until = (
                datetime.utcnow()
                + timedelta(
                    minutes=5
                )
            )

            event_type = (
                "ACCOUNT_LOCKED"
            )

            details = (
                "Account locked for 5 minutes "
                "after repeated failed login attempts"
            )


        else:

            event_type = (
                "LOGIN_FAILED"
            )

            details = (
                f"Failed login attempt "
                f"{user.failed_login_attempts}/5"
            )


        audit = AuditLog(
            user_id=user.id,

            event_type=event_type,

            action="login",

            resource="identity",

            ip_address=(
                request.client.host
                if request.client
                else None
            ),

            decision="DENY",

            details=details,
        )


        db.add(
            audit
        )

        db.commit()


        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )


    # ========================================================
    # MFA CHECK
    # ========================================================

    if user.mfa_enabled:

        # ----------------------------------------------------
        # OTP not supplied
        # ----------------------------------------------------

        if not login_data.otp:

            audit = AuditLog(
                user_id=user.id,

                event_type="MFA_REQUIRED",

                action="login",

                resource="identity",

                ip_address=(
                    request.client.host
                    if request.client
                    else None
                ),

                decision="DENY",

                details=(
                    "Password verified but "
                    "MFA code was not provided"
                ),
            )


            db.add(
                audit
            )

            db.commit()


            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA code required",
            )


        # ----------------------------------------------------
        # Configuration check
        # ----------------------------------------------------

        if not user.mfa_secret:

            raise HTTPException(
                status_code=500,
                detail="MFA configuration error",
            )


        # ----------------------------------------------------
        # Verify login OTP
        # ----------------------------------------------------

        totp = pyotp.TOTP(
            user.mfa_secret
        )


        valid_otp = totp.verify(
            login_data.otp,
            valid_window=1,
        )


        if not valid_otp:

            audit = AuditLog(
                user_id=user.id,

                event_type="MFA_LOGIN_FAILED",

                action="login",

                resource="identity",

                ip_address=(
                    request.client.host
                    if request.client
                    else None
                ),

                decision="DENY",

                details=(
                    "Invalid MFA code during login"
                ),
            )


            db.add(
                audit
            )

            db.commit()


            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid MFA code",
            )


    # ========================================================
    # SUCCESSFUL AUTHENTICATION
    # ========================================================

    user.failed_login_attempts = 0

    user.locked_until = None


    # --------------------------------------------------------
    # Create JWT
    # --------------------------------------------------------

    token = create_access_token(
        {
            "sub": user.username,

            "role": user.role,

            # True means MFA is enabled and,
            # for this login, successfully verified.
            "mfa": user.mfa_enabled,
        }
    )


    # --------------------------------------------------------
    # Audit successful login
    # --------------------------------------------------------

    audit = AuditLog(
        user_id=user.id,

        event_type="LOGIN_SUCCESS",

        action="login",

        resource="identity",

        ip_address=(
            request.client.host
            if request.client
            else None
        ),

        decision="ALLOW",

        details=(
            "Identity verification successful"
            + (
                " with MFA"
                if user.mfa_enabled
                else ""
            )
        ),
    )


    db.add(
        audit
    )

    db.commit()


    return {
        "access_token": token,
        "token_type": "bearer",
    }


# ============================================================
# CURRENT AUTHENTICATED USER
# ============================================================

@router.get("/auth/me")
def current_user_profile(
    current_user: User = Depends(
        get_current_user
    )
):

    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role,
        "mfa_enabled": current_user.mfa_enabled,
        "is_active": current_user.is_active,
    }

# ============================================================
# ZERO TRUST PROTECTED RESOURCES
# ============================================================


@router.get("/resources/employee")
def employee_resource(
    current_user: User = Depends(
        require_role(
            "admin",
            "employee"
        )
    )
):

    return {
        "resource": "employee_portal",
        "decision": "ALLOW",
        "message": "Employee resource accessed successfully",
        "user": current_user.username,
        "role": current_user.role,
    }


@router.get("/resources/audit")
def audit_resource(
    current_user: User = Depends(
        require_role(
            "admin",
            "auditor"
        )
    )
):

    return {
        "resource": "security_audit",
        "decision": "ALLOW",
        "message": "Audit resource accessed successfully",
        "user": current_user.username,
        "role": current_user.role,
    }


@router.get("/resources/admin")
def admin_resource(
    current_user: User = Depends(
        require_role(
            "admin"
        )
    )
):

    return {
        "resource": "admin_console",
        "decision": "ALLOW",
        "message": "Administrator resource accessed successfully",
        "user": current_user.username,
        "role": current_user.role,
    }

# ============================================================
# DATABASE-DRIVEN ZERO TRUST IAM RESOURCES
# ============================================================


# ------------------------------------------------------------
# EMPLOYEE PORTAL
# ------------------------------------------------------------

@router.get("/zero-trust/employee-data")
def zero_trust_employee_data(
    request: Request,

    x_device_id: str | None = Header(
        default=None,
        alias="X-Device-ID",
    ),

    current_user: User = Depends(
        get_current_user
    ),

    db: Session = Depends(get_db),
):

    decision = IAMService.evaluate_access(
        db=db,
        user=current_user,
        resource="employee_portal",
        action="read",

        ip_address=(
            request.client.host
            if request.client
            else None
        ),

        device_id=x_device_id,
    )


    return {
        "message": "Enterprise employee data accessed",
        "zero_trust": decision,
        "data": {
            "portal": "Employee Enterprise Portal",
            "classification": "Internal",
        },
    }


# ------------------------------------------------------------
# SECURITY LOGS
# ------------------------------------------------------------

@router.get("/zero-trust/security-logs")
def zero_trust_security_logs(
    request: Request,

    x_device_id: str | None = Header(
        default=None,
        alias="X-Device-ID",
    ),

    current_user: User = Depends(
        get_current_user
    ),

    db: Session = Depends(get_db),
):

    decision = IAMService.evaluate_access(
        db=db,
        user=current_user,
        resource="security_logs",
        action="read",

        ip_address=(
            request.client.host
            if request.client
            else None
        ),

        device_id=x_device_id,
    )


    logs = (
        db.query(AuditLog)
        .order_by(
            AuditLog.timestamp.desc()
        )
        .limit(20)
        .all()
    )


    return {
        "message": "Security logs accessed",
        "zero_trust": decision,
        "logs": logs,
    }


# ------------------------------------------------------------
# ADMIN CONSOLE
# ------------------------------------------------------------

@router.get("/zero-trust/admin-console")
def zero_trust_admin_console(
    request: Request,

    x_device_id: str | None = Header(
        default=None,
        alias="X-Device-ID",
    ),

    current_user: User = Depends(
        get_current_user
    ),

    db: Session = Depends(get_db),
):

    decision = IAMService.evaluate_access(
        db=db,
        user=current_user,
        resource="admin_console",
        action="manage",

        ip_address=(
            request.client.host
            if request.client
            else None
        ),

        device_id=x_device_id,
    )


    return {
        "message": "Administrator console access granted",
        "zero_trust": decision,
        "admin_console": {
            "status": "secured",
            "classification": "Restricted",
        },
    }

# ============================================================
# DEVICE TRUST
# ============================================================


@router.post("/devices/register")
def register_device(
    device_data: DeviceRegister,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):

    existing_device = (
        db.query(TrustedDevice)
        .filter(
            TrustedDevice.device_id
            == device_data.device_id
        )
        .first()
    )

    if existing_device:

        if existing_device.user_id != current_user.id:

            raise HTTPException(
                status_code=409,
                detail="Device ID already belongs to another user",
            )

        existing_device.device_name = (
            device_data.device_name
        )

        existing_device.last_seen = (
            datetime.utcnow()
        )

        db.commit()

        return {
            "message": "Device already registered",
            "device_id": existing_device.device_id,
            "trust_status": existing_device.trust_status,
        }


    device = TrustedDevice(
        user_id=current_user.id,
        device_id=device_data.device_id,
        device_name=device_data.device_name,

        # Zero Trust:
        # Never trust a new device automatically.
        trust_status="untrusted",
    )

    db.add(device)
    db.flush()


    audit = AuditLog(
        user_id=current_user.id,
        event_type="DEVICE_REGISTERED",
        action="register_device",
        resource="device_trust",
        ip_address=(
            request.client.host
            if request.client
            else None
        ),
        device_id=device.device_id,
        decision="INFO",
        details="New device registered as untrusted",
    )

    db.add(audit)
    db.commit()


    return {
        "message": "Device registered successfully",
        "device_id": device.device_id,
        "device_name": device.device_name,
        "trust_status": device.trust_status,
    }

@router.get("/devices/my")
def get_my_devices(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):

    devices = (
        db.query(TrustedDevice)
        .filter(
            TrustedDevice.user_id
            == current_user.id
        )
        .all()
    )

    return devices

@router.post("/devices/{device_id}/trust")
def trust_device(
    device_id: str,
    request: Request,

    current_user: User = Depends(
        require_role("admin")
    ),

    db: Session = Depends(get_db),
):

    # Admin must use MFA before approving devices.
    if not current_user.mfa_enabled:

        raise HTTPException(
            status_code=403,
            detail="Admin MFA is required to approve devices",
        )


    device = (
        db.query(TrustedDevice)
        .filter(
            TrustedDevice.device_id
            == device_id
        )
        .first()
    )


    if not device:

        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )


    device.trust_status = "trusted"


    audit = AuditLog(
        user_id=current_user.id,
        event_type="DEVICE_TRUSTED",
        action="approve_device",
        resource="device_trust",
        ip_address=(
            request.client.host
            if request.client
            else None
        ),
        device_id=device.device_id,
        decision="ALLOW",
        details=(
            f"Device approved by administrator "
            f"{current_user.username}"
        ),
    )


    db.add(audit)
    db.commit()


    return {
        "message": "Device marked as trusted",
        "device_id": device.device_id,
        "trust_status": device.trust_status,
    }

# ============================================================
# ENCRYPTED ENTERPRISE VAULT
# ============================================================


@router.post("/secure-vault")
def create_secure_record(
    record_data: SecureRecordCreate,
    request: Request,

    x_device_id: str | None = Header(
        default=None,
        alias="X-Device-ID",
    ),

    current_user: User = Depends(
        get_current_user
    ),

    db: Session = Depends(get_db),
):

    decision = IAMService.evaluate_access(
        db=db,
        user=current_user,
        resource="secure_vault",
        action="write",

        ip_address=(
            request.client.host
            if request.client
            else None
        ),

        device_id=x_device_id,
    )


    encrypted_value = (
        EncryptionService.encrypt(
            record_data.data
        )
    )


    record = SecureRecord(
        owner_id=current_user.id,
        title=record_data.title,
        classification=record_data.classification,
        encrypted_data=encrypted_value,
    )


    db.add(record)
    db.commit()
    db.refresh(record)


    return {
        "message": "Sensitive data encrypted and stored",
        "record_id": record.id,
        "classification": record.classification,
        "zero_trust": decision,
    }

@router.get("/secure-vault/{record_id}")
def read_secure_record(
    record_id: int,
    request: Request,

    x_device_id: str | None = Header(
        default=None,
        alias="X-Device-ID",
    ),

    current_user: User = Depends(
        get_current_user
    ),

    db: Session = Depends(get_db),
):

    decision = IAMService.evaluate_access(
        db=db,
        user=current_user,
        resource="secure_vault",
        action="read",

        ip_address=(
            request.client.host
            if request.client
            else None
        ),

        device_id=x_device_id,
    )


    record = (
        db.query(SecureRecord)
        .filter(
            SecureRecord.id == record_id
        )
        .first()
    )


    if not record:

        raise HTTPException(
            status_code=404,
            detail="Secure record not found",
        )


    decrypted_value = (
        EncryptionService.decrypt(
            record.encrypted_data
        )
    )


    return {
        "record_id": record.id,
        "title": record.title,
        "classification": record.classification,
        "data": decrypted_value,
        "zero_trust": decision,
    }

# ============================================================
# SECURITY AUDIT / THREAT MONITORING
# ============================================================


@router.get("/audit-logs")
def get_audit_logs(
    current_user: User = Depends(
        require_role(
            "admin",
            "auditor",
        )
    ),
    db: Session = Depends(get_db),
):

    logs = (
        db.query(AuditLog)
        .order_by(
            AuditLog.timestamp.desc()
        )
        .limit(100)
        .all()
    )

    return logs

@router.get("/security/summary")
def security_summary(
    current_user: User = Depends(
        require_role(
            "admin",
            "auditor",
        )
    ),
    db: Session = Depends(get_db),
):

    total_events = (
        db.query(AuditLog)
        .count()
    )

    allowed = (
        db.query(AuditLog)
        .filter(
            AuditLog.decision == "ALLOW"
        )
        .count()
    )

    denied = (
        db.query(AuditLog)
        .filter(
            AuditLog.decision == "DENY"
        )
        .count()
    )

    login_failures = (
        db.query(AuditLog)
        .filter(
            AuditLog.event_type.in_(
                [
                    "LOGIN_FAILED",
                    "ACCOUNT_LOCKED",
                    "LOGIN_BLOCKED",
                    "MFA_LOGIN_FAILED",
                ]
            )
        )
        .count()
    )

    policy_denials = (
        db.query(AuditLog)
        .filter(
            AuditLog.event_type
            == "ZERO_TRUST_POLICY_DECISION",
            AuditLog.decision
            == "DENY",
        )
        .count()
    )

    return {
        "total_security_events": total_events,
        "allowed_events": allowed,
        "denied_events": denied,
        "login_failures": login_failures,
        "zero_trust_policy_denials": policy_denials,
    }