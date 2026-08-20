import os
from pathlib import Path

from cryptography.fernet import Fernet
from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = PROJECT_ROOT / ".env"

load_dotenv(ENV_FILE)


ENCRYPTION_KEY = os.getenv(
    "ZEROTRUST_ENCRYPTION_KEY"
)


if not ENCRYPTION_KEY:
    raise RuntimeError(
        "ZEROTRUST_ENCRYPTION_KEY is not configured in .env"
    )


cipher = Fernet(
    ENCRYPTION_KEY.encode()
)


class EncryptionService:

    @staticmethod
    def encrypt(
        plaintext: str
    ) -> str:

        encrypted = cipher.encrypt(
            plaintext.encode()
        )

        return encrypted.decode()


    @staticmethod
    def decrypt(
        ciphertext: str
    ) -> str:

        decrypted = cipher.decrypt(
            ciphertext.encode()
        )

        return decrypted.decode()
    