from getpass import getpass

from app.database.connection import SessionLocal
from app.database.models import AccessPolicy, User
from app.security.security import hash_password


def create_user(
    db,
    username,
    email,
    role,
    password,
):

    existing_user = (
        db.query(User)
        .filter(User.username == username)
        .first()
    )

    if existing_user:

        print(
            f"{username} already exists "
            f"with role: {existing_user.role}"
        )

        return existing_user

    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        role=role,
        is_active=True,
        mfa_enabled=False,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    print(
        f"Created {username} "
        f"with role: {role}"
    )

    return user


def create_policy(
    db,
    name,
    role,
    resource,
    action,
    requires_mfa=True,
    requires_trusted_device=False,
):

    existing_policy = (
        db.query(AccessPolicy)
        .filter(
            AccessPolicy.role == role,
            AccessPolicy.resource == resource,
            AccessPolicy.action == action,
        )
        .first()
    )

    if existing_policy:

        print(
            f"Policy already exists: "
            f"{role} -> {resource} -> {action}"
        )

        return

    policy = AccessPolicy(
        name=name,
        role=role,
        resource=resource,
        action=action,
        effect="allow",
        requires_mfa=requires_mfa,
        requires_trusted_device=requires_trusted_device,
    )

    db.add(policy)
    db.commit()

    print(
        f"Created policy: "
        f"{role} -> {resource} -> {action}"
    )


def main():

    db = SessionLocal()

    try:

        print()
        print("ZERO TRUST IAM SEED")
        print("===================")
        print()

        admin_password = getpass(
            "Create password for admin1: "
        )

        auditor_password = getpass(
            "Create password for auditor1: "
        )

        create_user(
            db=db,
            username="admin1",
            email="admin1@example.com",
            role="admin",
            password=admin_password,
        )

        create_user(
            db=db,
            username="auditor1",
            email="auditor1@example.com",
            role="auditor",
            password=auditor_password,
        )


        # ====================================================
        # EMPLOYEE POLICIES
        # ====================================================

        create_policy(
            db=db,
            name="Employee Portal Read",
            role="employee",
            resource="employee_portal",
            action="read",
            requires_mfa=True,
            requires_trusted_device=False,
        )


        # ====================================================
        # AUDITOR POLICIES
        # ====================================================

        create_policy(
            db=db,
            name="Security Logs Read",
            role="auditor",
            resource="security_logs",
            action="read",
            requires_mfa=True,
            requires_trusted_device=False,
        )


        # ====================================================
        # ADMIN POLICIES
        # ====================================================

        create_policy(
            db=db,
            name="Admin Console Management",
            role="admin",
            resource="admin_console",
            action="manage",
            requires_mfa=True,
            requires_trusted_device=True,
        )

        create_policy(
            db=db,
            name="Admin Security Logs",
            role="admin",
            resource="security_logs",
            action="read",
            requires_mfa=True,
            requires_trusted_device=False,
        )


        print()
        print("IAM seed completed successfully.")

    finally:

        db.close()


if __name__ == "__main__":
    main()