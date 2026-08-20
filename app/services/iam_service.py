from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.database.models import (
    AccessPolicy,
    AuditLog,
    TrustedDevice,
    User,
)


class IAMService:

    # ========================================================
    # AUDIT POLICY DECISION
    # ========================================================

    @staticmethod
    def _audit(
        db: Session,
        user: User,
        resource: str,
        action: str,
        decision: str,
        details: str,
        ip_address: str | None = None,
        device_id: str | None = None,
    ):

        log = AuditLog(
            user_id=user.id,
            event_type="ZERO_TRUST_POLICY_DECISION",
            action=action,
            resource=resource,
            ip_address=ip_address,
            device_id=device_id,
            decision=decision,
            details=details,
        )

        db.add(log)
        db.commit()


    # ========================================================
    # EVALUATE ACCESS
    # ========================================================

    @staticmethod
    def evaluate_access(
        db: Session,
        user: User,
        resource: str,
        action: str,
        ip_address: str | None = None,
        device_id: str | None = None,
    ):

        # ----------------------------------------------------
        # 1. VERIFY USER STATUS
        # ----------------------------------------------------

        if not user.is_active:

            IAMService._audit(
                db=db,
                user=user,
                resource=resource,
                action=action,
                decision="DENY",
                details="User account is disabled",
                ip_address=ip_address,
                device_id=device_id,
            )

            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: user account disabled",
            )


        # ----------------------------------------------------
        # 2. FIND MATCHING IAM POLICIES
        # ----------------------------------------------------

        policies = (
            db.query(AccessPolicy)
            .filter(
                AccessPolicy.role == user.role,
                AccessPolicy.resource == resource,
                AccessPolicy.action == action,
            )
            .all()
        )


        # ----------------------------------------------------
        # 3. DEFAULT DENY
        # ----------------------------------------------------

        if not policies:

            IAMService._audit(
                db=db,
                user=user,
                resource=resource,
                action=action,
                decision="DENY",
                details=(
                    f"No IAM policy permits role "
                    f"'{user.role}' to perform "
                    f"'{action}' on '{resource}'"
                ),
                ip_address=ip_address,
                device_id=device_id,
            )

            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied by Zero Trust policy",
            )


        # ----------------------------------------------------
        # 4. EXPLICIT DENY HAS PRIORITY
        # ----------------------------------------------------

        for policy in policies:

            if policy.effect.lower() == "deny":

                IAMService._audit(
                    db=db,
                    user=user,
                    resource=resource,
                    action=action,
                    decision="DENY",
                    details=(
                        f"Explicit IAM deny policy: "
                        f"{policy.name}"
                    ),
                    ip_address=ip_address,
                    device_id=device_id,
                )

                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access explicitly denied by IAM policy",
                )


        # Find an allow policy
        allow_policy = next(
            (
                policy
                for policy in policies
                if policy.effect.lower() == "allow"
            ),
            None,
        )


        if not allow_policy:

            IAMService._audit(
                db=db,
                user=user,
                resource=resource,
                action=action,
                decision="DENY",
                details="No ALLOW policy found",
                ip_address=ip_address,
                device_id=device_id,
            )

            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied by Zero Trust policy",
            )


        # ----------------------------------------------------
        # 5. VERIFY MFA REQUIREMENT
        # ----------------------------------------------------

        if (
            allow_policy.requires_mfa
            and not user.mfa_enabled
        ):

            IAMService._audit(
                db=db,
                user=user,
                resource=resource,
                action=action,
                decision="DENY",
                details=(
                    "MFA required by IAM policy "
                    "but MFA is not enabled"
                ),
                ip_address=ip_address,
                device_id=device_id,
            )

            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: MFA is required",
            )


        # ----------------------------------------------------
        # 6. VERIFY TRUSTED DEVICE
        # ----------------------------------------------------

        if allow_policy.requires_trusted_device:

            if not device_id:

                IAMService._audit(
                    db=db,
                    user=user,
                    resource=resource,
                    action=action,
                    decision="DENY",
                    details=(
                        "Trusted device required but "
                        "no device ID was provided"
                    ),
                    ip_address=ip_address,
                    device_id=None,
                )

                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access denied: trusted device required",
                )


            device = (
                db.query(TrustedDevice)
                .filter(
                    TrustedDevice.user_id == user.id,
                    TrustedDevice.device_id == device_id,
                )
                .first()
            )


            if (
                not device
                or device.trust_status != "trusted"
            ):

                IAMService._audit(
                    db=db,
                    user=user,
                    resource=resource,
                    action=action,
                    decision="DENY",
                    details=(
                        "Device is not registered "
                        "as a trusted device"
                    ),
                    ip_address=ip_address,
                    device_id=device_id,
                )

                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access denied: device is not trusted",
                )


        # ----------------------------------------------------
        # 7. ACCESS GRANTED
        # ----------------------------------------------------

        IAMService._audit(
            db=db,
            user=user,
            resource=resource,
            action=action,
            decision="ALLOW",
            details=(
                f"IAM policy '{allow_policy.name}' "
                f"authorized the request"
            ),
            ip_address=ip_address,
            device_id=device_id,
        )


        return {
            "decision": "ALLOW",
            "policy": allow_policy.name,
            "role": user.role,
            "resource": resource,
            "action": action,
            "mfa_verified": user.mfa_enabled,
            "trusted_device_required": (
                allow_policy.requires_trusted_device
            ),
        }