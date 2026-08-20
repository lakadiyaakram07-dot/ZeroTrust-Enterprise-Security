# ZeroTrust Enterprise Security Lab

## Zero Trust Architecture for Enterprise Security

ZeroTrust Enterprise Security Lab is an academic cybersecurity project
that demonstrates the implementation of Zero Trust security principles
in a simulated enterprise environment.

The project follows the principle:

**Never Trust, Always Verify**

Every protected request is evaluated using identity, MFA, role,
device trust, IAM policies, resource, and requested action before
access is granted.

---

## Project Objectives

- Understand and implement Zero Trust principles
- Implement secure identity verification
- Implement TOTP Multi-Factor Authentication
- Implement Role-Based Access Control
- Build database-driven IAM policies
- Implement device trust verification
- Protect confidential data using encryption
- Demonstrate Docker-based micro-segmentation
- Simulate insider and external threats
- Maintain security audit logs
- Provide a professional security dashboard

---

## Technology Stack

### Backend
- Python
- FastAPI
- SQLAlchemy
- SQLite

### Security
- JWT Authentication
- Argon2 Password Hashing
- TOTP MFA
- Role-Based Access Control
- IAM Policy Engine
- Device Trust
- Fernet Encryption
- Account Lockout
- Audit Logging

### Infrastructure
- Docker
- Docker Compose
- Nginx
- WSL 2

### Frontend
- HTML
- CSS
- JavaScript

---

## Zero Trust Decision Model

Identity
↓
MFA Verification
↓
Device Trust
↓
IAM Policy Evaluation
↓
Resource + Action Validation
↓
ALLOW / DENY

The system follows a default-deny approach.

---

## User Roles

### Admin

- Administrative access
- Security logs
- Secure vault
- Device approval
- Restricted enterprise resources

### Employee

- Employee portal access
- Restricted from administrative resources

### Auditor

- Security monitoring and audit access
- Read-only security visibility

---

## Multi-Factor Authentication

TOTP-based MFA is implemented using authenticator applications such as:

- Google Authenticator
- Microsoft Authenticator

Protected accounts require both password verification and a valid
six-digit OTP.

---

## Device Trust

Newly registered devices are marked as:

`untrusted`

An administrator must explicitly approve the device before it becomes:

`trusted`

Restricted resources can require a trusted device before access is allowed.

---

## IAM Policy Engine

The database-driven IAM engine evaluates:

- User identity
- User role
- Resource
- Requested action
- MFA requirement
- Trusted-device requirement
- Allow/Deny policy

Requests without an appropriate policy are denied automatically.

---

## Encrypted Enterprise Vault

Sensitive enterprise data is encrypted using Fernet symmetric encryption
before being stored in the database.

The database stores ciphertext rather than plaintext.

Authorized users can retrieve and decrypt records only after Zero Trust
policy validation.

---

## Docker Micro-Segmentation

The project uses multiple Docker networks.

Architecture:

External User
↓
Nginx Gateway
↓
FastAPI Application
↓
Internal Secure Network
↓
Protected Enterprise Service

The protected service is not directly published to the Windows host.

Only authorized containers connected to the secure internal network can
communicate with it.

---

## Threat Simulation

### Insider Threat

An authenticated employee attempts to access:

- Security logs
- Admin console
- Secure vault

The requests are denied because authentication alone does not imply trust.

### External Threat

An unknown user attempts authentication or accesses protected endpoints
without a valid JWT.

The request is rejected before access to protected resources is granted.

---

## Security Monitoring

Audit logs record events such as:

- LOGIN_SUCCESS
- LOGIN_FAILED
- ACCOUNT_LOCKED
- MFA_LOGIN_FAILED
- MFA_ENABLED
- DEVICE_REGISTERED
- DEVICE_TRUSTED
- ZERO_TRUST_POLICY_DECISION

Each policy decision can be recorded as:

- ALLOW
- DENY
- INFO

---

## Dashboard Modules

- Security Overview
- Identity & MFA
- Device Trust
- IAM Access
- Secure Vault
- Threat Monitoring
- Audit Logs
- Docker Micro-Segmentation

---

## Running Locally

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1