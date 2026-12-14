import os
import secrets
from datetime import timedelta
from pathlib import Path

try:
    from dotenv import load_dotenv
except Exception:  # optional dependency; env vars still work without it
    load_dotenv = None

# Load local .env for development/configuration without overriding existing environment variables.
if load_dotenv:
    load_dotenv(Path(__file__).resolve().parent / ".env", override=False)


def _env_flag(name, default="0"):
    return os.environ.get(name, default).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _load_secret_key(instance_path):
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key

    key_path = Path(instance_path) / "secret_key"
    if key_path.exists():
        stored = key_path.read_text(encoding="utf-8").strip()
        if stored:
            return stored

    key = secrets.token_hex(32)
    key_path.write_text(key, encoding="utf-8")
    return key


def apply_config(app):
    instance_path = Path(app.instance_path)
    instance_path.mkdir(parents=True, exist_ok=True)

    db_path = Path(
        os.environ.get("JOBSHIELD_DB_PATH", instance_path / "jobshield.db")
    )
    db_path.parent.mkdir(parents=True, exist_ok=True)

    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        database_url = "sqlite:///" + db_path.as_posix()

    secure_cookie = _env_flag("SESSION_COOKIE_SECURE")
    engine_options = {}
    if not database_url.startswith("sqlite"):
        engine_options["pool_pre_ping"] = True

    app.config.update(
        SECRET_KEY=_load_secret_key(instance_path),
        SQLALCHEMY_DATABASE_URI=database_url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SQLALCHEMY_ENGINE_OPTIONS=engine_options,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=secure_cookie,
        PERMANENT_SESSION_LIFETIME=timedelta(days=7),
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_SAMESITE="Lax",
        REMEMBER_COOKIE_SECURE=secure_cookie,
        REMEMBER_COOKIE_DURATION=timedelta(days=14),
        # Password reset (optional SMTP delivery; tokens are always stored hashed/single-use)
        PASSWORD_RESET_TOKEN_MINUTES=int(os.environ.get("PASSWORD_RESET_TOKEN_MINUTES", "30")),
        MAIL_SERVER=os.environ.get("MAIL_SERVER", ""),
        MAIL_PORT=int(os.environ.get("MAIL_PORT", "587")),
        MAIL_USE_TLS=_env_flag("MAIL_USE_TLS", "1"),
        MAIL_USERNAME=os.environ.get("MAIL_USERNAME", ""),
        MAIL_PASSWORD=os.environ.get("MAIL_PASSWORD", ""),
        MAIL_DEFAULT_SENDER=os.environ.get("MAIL_DEFAULT_SENDER", os.environ.get("MAIL_USERNAME", "")),
        APP_BASE_URL=os.environ.get("APP_BASE_URL", ""),
    )
    return app
