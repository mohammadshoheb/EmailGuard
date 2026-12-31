import os
from pathlib import Path
from typing import Optional
import uuid

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app
from werkzeug.utils import secure_filename


def _get_master_key_bytes() -> bytes:
    """Resolve or persistently create a 32-byte URL-safe Fernet key."""
    env_key = os.environ.get("EMAILGUARD_MASTER_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")

    instance_dir = Path(current_app.config["INSTANCE_FOLDER"])
    instance_dir.mkdir(parents=True, exist_ok=True)
    key_path = instance_dir / ".master.key"
    if key_path.exists():
        return key_path.read_bytes().strip()

    key = Fernet.generate_key()
    key_path.write_bytes(key)
    return key


def encrypt_secret(plaintext: str) -> str:
    """Encrypt an API key or secret before storing in the database."""
    if not plaintext:
        return ""
    fernet = Fernet(_get_master_key_bytes())
    return fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: Optional[str]) -> str:
    """Decrypt a stored API key. Returns empty string if unset or invalid."""
    if not ciphertext:
        return ""
    try:
        fernet = Fernet(_get_master_key_bytes())
        return fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        return ""


def mask_secret(secret: str) -> str:
    """Return a non-recoverable masked representation for UI display."""
    if not secret:
        return ""
    if len(secret) <= 6:
        return "•" * len(secret)
    return f"{'•' * 12}{secret[-4:]}"


def quarantine_filename(original_name: str) -> tuple[str, str]:
    """Return (sanitized_original_name, uuid_prefixed_storage_name)."""
    clean_name = secure_filename(original_name or "sample.bin") or "sample.bin"
    stored_name = f"{uuid.uuid4().hex}_{clean_name}.quarantine"
    return clean_name, stored_name


def defang_indicator(value: str) -> str:
    """Defang URLs, domains, and emails for safe SOC display."""
    if not value:
        return ""
    defanged = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
    defanged = defanged.replace(".", "[.]")
    return defanged
