"""Environment-driven settings (AEGIS_* variables)."""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

ENTROPY_THRESHOLD = 7.2
CHUNK_SIZE = 64 * 1024
VAULT_CIPHER = "aes-256-gcm"
# Refused on purpose (Week 4): short keys, 64-bit blocks (Sweet32) or broken designs.
LEGACY_CIPHERS = {
    "des": "56-bit key, brute-forceable",
    "3des": "64-bit block: Sweet32 birthday attacks; NIST deprecated TDEA",
    "tripledes": "64-bit block: Sweet32 birthday attacks; NIST deprecated TDEA",
    "des-ede3": "64-bit block: Sweet32 birthday attacks; NIST deprecated TDEA",
    "rc4": "biased keystream",
    "blowfish": "64-bit block: Sweet32 birthday attacks",
}


class ConfigError(ValueError):
    """Invalid configuration: raised at startup so a bad setting never runs silently."""


def validate_cipher(name: str) -> str:
    """Return the normalised cipher or raise ConfigError for legacy/unknown ciphers."""
    key = name.strip().lower()
    if key in LEGACY_CIPHERS:
        raise ConfigError(
            f"AEGIS_VAULT_CIPHER={name!r} is refused ({LEGACY_CIPHERS[key]}). "
            f"Use {VAULT_CIPHER}."
        )
    if key != VAULT_CIPHER:
        raise ConfigError(f"Unsupported AEGIS_VAULT_CIPHER={name!r}; only {VAULT_CIPHER} exists.")
    return key


log = logging.getLogger("aegis.config")

# Key shapes accepted before a key is ever sent to a provider. A pasted key that picked up a
# line-wrap hyphen, a quote or a stray character fails here with a clear message instead of
# surfacing later as "authentication rejected".
KEY_FORMATS: dict[str, re.Pattern[str]] = {
    "AEGIS_MB_AUTH_KEY": re.compile(r"^[A-Za-z0-9]{20,64}$"),  # abuse.ch Auth-Key
    "AEGIS_VT_API_KEY": re.compile(r"^[0-9a-fA-F]{64}$"),  # VirusTotal v3: 64 hex characters
}


def clean_api_key(name: str, raw: str) -> tuple[str, str | None]:
    """Normalise a pasted API key. Returns ``(usable_key, problem)``.

    Surrounding whitespace, newlines and matching quotes are stripped. Anything else that does
    not fit the provider's key format is *not* repaired (guessing would send a wrong key): the
    key is dropped, which disables that provider, and ``problem`` explains why. The key itself
    is never included in the message.
    """
    key = raw.strip().strip("\"'").strip()
    if not key:
        return "", None
    if re.search(r"\s", key):
        return "", f"{name} contains whitespace or a line break inside the key; use one line"
    if not KEY_FORMATS[name].fullmatch(key):
        hint = " (a hyphen usually comes from a wrapped paste)" if "-" in key else ""
        return "", f"{name} is not a valid key format{hint}; the provider is disabled until fixed"
    return key, None


def _origins(raw: str) -> list[str]:
    """Parse AEGIS_EXTRA_ORIGINS: trim, drop a trailing slash (browsers never send one)."""
    origins = [o.strip().rstrip("/") for o in raw.split(",") if o.strip()]
    if "*" in origins:
        raise ConfigError("AEGIS_EXTRA_ORIGINS must list exact origins; '*' is refused")
    return origins


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Runtime configuration. Secrets come only from the environment / .env."""

    max_scan_file_size_mb: int
    scan_workers: int
    data_dir: Path
    retention_days: int
    redact_filenames: bool
    demo_mode: bool
    vault_passphrase: str
    hmac_secret: str
    local_ioc_path: Path
    mb_auth_key: str
    vt_api_key: str
    demo_drive_path: Path
    watch_usb: bool
    port: int
    vault_cipher: str
    allowed_origins: tuple[str, ...]
    intel_offline: bool
    vt_daily_quota: int
    key_problems: tuple[str, ...] = ()

    @property
    def max_scan_file_size_bytes(self) -> int:
        return self.max_scan_file_size_mb * 1024 * 1024


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load settings once (reads backend/.env if present)."""
    load_dotenv(Path(__file__).resolve().parents[1] / ".env")
    mb_key, mb_problem = clean_api_key("AEGIS_MB_AUTH_KEY", os.getenv("AEGIS_MB_AUTH_KEY", ""))
    vt_key, vt_problem = clean_api_key("AEGIS_VT_API_KEY", os.getenv("AEGIS_VT_API_KEY", ""))
    problems = tuple(p for p in (mb_problem, vt_problem) if p)
    for problem in problems:
        log.warning("config: %s", problem)
    return Settings(
        max_scan_file_size_mb=int(os.getenv("AEGIS_MAX_SCAN_FILE_SIZE_MB", "50")),
        scan_workers=int(os.getenv("AEGIS_SCAN_WORKERS", "4")),
        data_dir=Path(os.getenv("AEGIS_DATA_DIR", "./data")).resolve(),
        retention_days=int(os.getenv("AEGIS_RETENTION_DAYS", "30")),
        redact_filenames=_bool("AEGIS_REDACT_FILENAMES", False),
        demo_mode=_bool("AEGIS_DEMO_MODE", True),
        vault_passphrase=os.getenv("AEGIS_VAULT_PASSPHRASE", ""),
        hmac_secret=os.getenv("AEGIS_HMAC_SECRET", ""),
        local_ioc_path=Path(os.getenv("AEGIS_LOCAL_IOC_PATH", "../qa_demo/local_ioc.txt")),
        mb_auth_key=mb_key,
        vt_api_key=vt_key,
        demo_drive_path=Path(
            os.getenv("AEGIS_DEMO_DRIVE_PATH", "../qa_demo/sample_usb_drive")
        ).resolve(),
        watch_usb=_bool("AEGIS_WATCH_USB", True),
        port=int(os.getenv("AEGIS_PORT", "8000")),
        vault_cipher=validate_cipher(os.getenv("AEGIS_VAULT_CIPHER", VAULT_CIPHER)),
        allowed_origins=(
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            *_origins(os.getenv("AEGIS_EXTRA_ORIGINS", "")),
        ),
        intel_offline=_bool("AEGIS_INTEL_OFFLINE", False),
        vt_daily_quota=int(os.getenv("AEGIS_VT_DAILY_QUOTA", "500")),
        key_problems=problems,
    )
