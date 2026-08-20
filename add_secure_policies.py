from app.database.connection import SessionLocal
from app.database.models import AccessPolicy


db = SessionLocal()


policies = [
    {
        "name": "Admin Secure Vault Read",
        "role": "admin",
        "resource": "secure_vault",
        "action": "read",
    },
    {
        "name": "Admin Secure Vault Write",
        "role": "admin",
        "resource": "secure_vault",
        "action": "write",
    },
]


for item in policies:

    existing = (
        db.query(AccessPolicy)
        .filter(
            AccessPolicy.role == item["role"],
            AccessPolicy.resource == item["resource"],
            AccessPolicy.action == item["action"],
        )
        .first()
    )

    if existing:
        print(
            "Already exists:",
            item["name"]
        )
        continue

    policy = AccessPolicy(
        name=item["name"],
        role=item["role"],
        resource=item["resource"],
        action=item["action"],
        effect="allow",
        requires_mfa=True,
        requires_trusted_device=True,
    )

    db.add(policy)


db.commit()
db.close()

print("Secure vault IAM policies ready.")