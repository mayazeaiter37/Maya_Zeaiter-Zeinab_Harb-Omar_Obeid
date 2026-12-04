# Secure configuration management (Sprint II, Professional Enhancement 3)
# Maya Zeaiter
#
# Every credential, signing key and tunable comes from the environment, never from source code.
# Lookup order for a setting NAME:
#   1. the process environment (NAME=...)             - set by Docker Compose / the shell
#   2. a secret file named by NAME_FILE (NAME_FILE=/run/secrets/...) - Docker secrets
#   3. .env.<APP_ENV> then .env in the project folder - local development only, both git-ignored
#
# APP_ENV is one of: development (default), testing, production.
# Run `python config.py --check` to print the active configuration with every secret masked.
import hashlib
import os
import secrets
import sys

from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENVIRONMENTS = ("development", "testing", "production")
MIN_SECRET_LENGTH = 32
# Values that were once committed or appear in tutorials; never accepted as a real key.
KNOWN_WEAK_SECRETS = {"dev-secret-change-me", "secret", "changeme", "change-me", "password"}


class ConfigError(RuntimeError):
    """Raised at start-up when the configuration is unsafe; the service refuses to start."""


def load_env_files(app_env):
    # override=False: real environment variables always win over files.
    # Tests read only .env.testing so a developer's local .env can never change test behaviour.
    load_dotenv(os.path.join(BASE_DIR, f".env.{app_env}"), override=False)
    if app_env != "testing":
        load_dotenv(os.path.join(BASE_DIR, ".env"), override=False)


def get_setting(name, default=None):
    """Value of NAME from the environment, or from the file that NAME_FILE points to."""
    value = os.environ.get(name)
    if value:
        return value.strip()
    path = os.environ.get(f"{name}_FILE")
    if path:
        if not os.path.isabs(path):
            path = os.path.join(BASE_DIR, path)  # relative paths are relative to the project folder
        try:
            with open(path, "r") as f:
                return f.read().strip()
        except OSError as e:
            raise ConfigError(f"{name}_FILE points to '{path}' which cannot be read: {e.strerror}")
    return default


def _setting_source(name):
    if os.environ.get(name):
        return "environment"
    if os.environ.get(f"{name}_FILE"):
        return f"file ({os.environ[f'{name}_FILE']})"
    return "not set"


def _as_bool(value, default):
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def fingerprint(value):
    """Short non-reversible id of a secret, safe to print in logs and reports."""
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()[:12] if value else "-"


class Config:
    def __init__(self):
        self.app_env = os.environ.get("APP_ENV", "development").strip().lower()
        if self.app_env not in ENVIRONMENTS:
            raise ConfigError(f"APP_ENV must be one of {', '.join(ENVIRONMENTS)}, got '{self.app_env}'")
        load_env_files(self.app_env)

        self.secret_key, self.secret_key_generated = self._load_secret_key()
        # Old keys stay valid for verifying tokens during a rotation (comma separated, newest first)
        previous = get_setting("SECRET_KEY_PREVIOUS", "")
        self.previous_secret_keys = [k.strip() for k in previous.split(",") if k.strip()]

        self.db_path = get_setting("SECURITY_DB_PATH", os.path.join(BASE_DIR, "security_system.db"))
        self.token_max_age = int(get_setting("TOKEN_MAX_AGE_SECONDS", str(8 * 60 * 60)))

        # Professional Enhancement 2 - rate limiting ("<count>/<seconds>")
        self.rate_limit_enabled = _as_bool(get_setting("RATE_LIMIT_ENABLED"), self.app_env != "testing")
        self.login_rate_limit = get_setting("LOGIN_RATE_LIMIT", "5/60")
        self.register_rate_limit = get_setting("REGISTER_RATE_LIMIT", "5/60")
        self.mfa_rate_limit = get_setting("MFA_RATE_LIMIT", "5/60")
        self.incident_create_rate_limit = get_setting("INCIDENT_CREATE_RATE_LIMIT", "10/60")

        # Professional Enhancement 1 - MFA
        self.mfa_issuer = get_setting("MFA_ISSUER", "SecurityIR-Backend")
        self.mfa_enforce_admin = _as_bool(get_setting("MFA_ENFORCE_ADMIN"), self.app_env != "testing")

        # Test-only switch used to demonstrate HTTP 500/503 handling. Never allowed in production.
        self.fault_injection = _as_bool(get_setting("ENABLE_FAULT_INJECTION"), False)
        self.validate()

    def _load_secret_key(self):
        key = get_setting("SECRET_KEY")
        if key:
            return key, False
        if self.app_env == "production":
            raise ConfigError("SECRET_KEY (or SECRET_KEY_FILE) must be set in production")
        # Development/testing: an ephemeral random key instead of a hard-coded one.
        # Tokens simply stop working after a restart, which is acceptable outside production.
        return secrets.token_urlsafe(48), True

    def validate(self):
        if self.app_env == "production":
            if len(self.secret_key) < MIN_SECRET_LENGTH:
                raise ConfigError(f"SECRET_KEY must be at least {MIN_SECRET_LENGTH} characters in production")
            if self.secret_key.lower() in KNOWN_WEAK_SECRETS:
                raise ConfigError("SECRET_KEY is a known weak/default value; generate a new one")
            if self.fault_injection:
                raise ConfigError("ENABLE_FAULT_INJECTION must not be enabled in production")

    @property
    def signing_keys(self):
        """itsdangerous key list: signs with the LAST key, accepts any of them when verifying."""
        return list(reversed(self.previous_secret_keys)) + [self.secret_key]

    def summary(self):
        """Active configuration with secrets replaced by fingerprints."""
        return {
            "APP_ENV": self.app_env,
            "SECRET_KEY": f"{fingerprint(self.secret_key)} (source: "
                          f"{'generated at start-up' if self.secret_key_generated else _setting_source('SECRET_KEY')})",
            "SECRET_KEY_PREVIOUS": [fingerprint(k) for k in self.previous_secret_keys] or "none",
            "SECURITY_DB_PATH": self.db_path,
            "TOKEN_MAX_AGE_SECONDS": self.token_max_age,
            "RATE_LIMIT_ENABLED": self.rate_limit_enabled,
            "LOGIN_RATE_LIMIT": self.login_rate_limit,
            "REGISTER_RATE_LIMIT": self.register_rate_limit,
            "MFA_RATE_LIMIT": self.mfa_rate_limit,
            "INCIDENT_CREATE_RATE_LIMIT": self.incident_create_rate_limit,
            "MFA_ENFORCE_ADMIN": self.mfa_enforce_admin,
            "ENABLE_FAULT_INJECTION": self.fault_injection,
        }


def load_config():
    return Config()


if __name__ == "__main__":
    if "--check" in sys.argv:
        try:
            cfg = load_config()
        except ConfigError as e:
            print(f"CONFIG ERROR: {e}")
            sys.exit(1)
        width = max(len(k) for k in cfg.summary())
        for k, v in cfg.summary().items():
            print(f"{k.ljust(width)} = {v}")
        print("Configuration OK")
