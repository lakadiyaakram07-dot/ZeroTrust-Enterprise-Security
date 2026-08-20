from typing import Optional

from pydantic import BaseModel, Field


# ============================================================
# USER REGISTRATION
# ============================================================

class UserRegister(BaseModel):

    username: str = Field(
        min_length=3,
        max_length=100
    )

    email: str = Field(
        min_length=5,
        max_length=150
    )

    password: str = Field(
        min_length=8,
        max_length=100
    )


# ============================================================
# USER LOGIN
# ============================================================

class UserLogin(BaseModel):

    username: str

    password: str

    otp: Optional[str] = None


# ============================================================
# MFA OTP
# ============================================================

class OTPCode(BaseModel):

    code: str = Field(
        min_length=6,
        max_length=6
    )


# ============================================================
# TOKEN RESPONSE
# ============================================================

class TokenResponse(BaseModel):

    access_token: str

    token_type: str


# ============================================================
# DEVICE REGISTRATION
# ============================================================

class DeviceRegister(BaseModel):

    device_id: str = Field(
        min_length=3,
        max_length=150
    )

    device_name: str = Field(
        min_length=2,
        max_length=150
    )


# ============================================================
# SECURE VAULT RECORD
# ============================================================

class SecureRecordCreate(BaseModel):

    title: str = Field(
        min_length=2,
        max_length=150
    )

    data: str = Field(
        min_length=1,
        max_length=5000
    )

    classification: str = Field(
        default="CONFIDENTIAL",
        max_length=50
    )