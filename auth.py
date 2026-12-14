import hmac
import re
import secrets
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlsplit

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_user, logout_user
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from extensions import db
from models import PasswordResetToken, User

auth_bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128


def generate_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token(token):
    expected = session.get("_csrf_token")
    if not expected or not token:
        return False
    return hmac.compare_digest(expected, token)


def _safe_next(target):
    if not target:
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return None
    if not target.startswith("/") or target.startswith("//"):
        return None
    return target


def _find_user(identifier):
    lowered = (identifier or "").strip().lower()
    if not lowered:
        return None
    return User.query.filter(
        (func.lower(User.username) == lowered) | (func.lower(User.email) == lowered)
    ).first()


def _find_user_by_email(email):
    lowered = (email or "").strip().lower()
    if not lowered:
        return None
    return User.query.filter(func.lower(User.email) == lowered).first()


def _password_policy_error(password):
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"Password must be {MAX_PASSWORD_LENGTH} characters or fewer."
    return None


def _password_reset_mail_configured():
    server = (current_app.config.get("MAIL_SERVER") or "").strip()
    sender = (current_app.config.get("MAIL_DEFAULT_SENDER") or "").strip()
    return bool(server and sender)


def _send_password_reset_email(to_email: str, reset_url: str) -> bool:
    # Send reset email when SMTP is configured.
    # Returns True only when SMTP send completes without exception.
    # Logs failures safely (no secrets, no reset URL/token, no email address).
    server = (current_app.config.get("MAIL_SERVER") or "").strip()
    sender = (current_app.config.get("MAIL_DEFAULT_SENDER") or "").strip()
    if not server or not sender or not to_email:
        current_app.logger.warning("Password reset email not sent: SMTP not configured.")
        return False
    msg = EmailMessage()
    msg["Subject"] = "Reset your JobShield AI password"
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(
        "A password reset was requested for your JobShield AI account.\n\n"
        f"Reset your password using this link (valid for a limited time, single use):\n{reset_url}\n\n"
        "If you did not request this, you can ignore this message."
    )
    try:
        port = int(current_app.config.get("MAIL_PORT") or 587)
        username = (current_app.config.get("MAIL_USERNAME") or "").strip()
        password = current_app.config.get("MAIL_PASSWORD") or ""
        use_tls = bool(current_app.config.get("MAIL_USE_TLS", True))
        with smtplib.SMTP(server, port, timeout=10) as smtp:
            smtp.ehlo()
            if use_tls:
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
            if username:
                smtp.login(username, password)
            smtp.send_message(msg)
        current_app.logger.info("Password reset email send completed.")
        return True
    except Exception as exc:
        # Do not leak mail transport details, credentials, recipients, or reset tokens.
        current_app.logger.warning("Password reset email delivery failed (%s).", type(exc).__name__)
        return False


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        flash("You are already signed in.", "info")
        return redirect(url_for("dashboard"))

    form = {"username": "", "email": ""}
    errors = []

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        form.update(username=username, email=email)

        if not validate_csrf_token(request.form.get("csrf_token", "")):
            errors.append(
                "Your session expired. Please refresh the page and try again."
            )

        if not USERNAME_RE.match(username):
            errors.append(
                "Username must be 3-30 characters using only letters, "
                "numbers, or underscores."
            )

        if not EMAIL_RE.match(email) or len(email) > 254:
            errors.append("Enter a valid email address.")

        if len(password) < MIN_PASSWORD_LENGTH:
            errors.append(
                f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
            )

        if len(password) > MAX_PASSWORD_LENGTH:
            errors.append(
                f"Password must be {MAX_PASSWORD_LENGTH} characters or fewer."
            )

        if password != confirm_password:
            errors.append("Passwords do not match.")

        if not errors:
            existing = _find_user(username) or User.query.filter_by(
                email=email
            ).first()
            if existing:
                if existing.email == email:
                    errors.append(
                        "An account with that email address already exists."
                    )
                else:
                    errors.append("That username is already taken.")

        if not errors:
            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                errors.append(
                    "That username or email address is already registered."
                )
            else:
                flash("Account created successfully. Please log in.", "success")
                return redirect(url_for("auth.login"))

    return render_template(
        "auth/register.html",
        form=form,
        errors=errors,
        csrf_token=generate_csrf_token(),
    )


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        flash("You are already signed in.", "info")
        return redirect(url_for("dashboard"))

    error = None
    username = ""
    next_url = request.args.get("next", "")

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        next_url = request.form.get("next", "") or next_url
        remember = request.form.get("remember") == "on"

        if not validate_csrf_token(request.form.get("csrf_token", "")):
            error = (
                "Your session expired. Please refresh the page and try again."
            )
        elif not username or not password:
            error = "Enter both your username and password."
        else:
            user = _find_user(username)
            if user and user.check_password(password):
                login_user(user, remember=remember)
                session.permanent = True
                flash(f"Welcome back, {user.username}.", "success")
                target = _safe_next(next_url)
                return redirect(target or url_for("dashboard"))
            error = "Invalid username/email or password."

    return render_template(
        "auth/login.html",
        error=error,
        username=username,
        next_url=next_url,
        csrf_token=generate_csrf_token(),
    )


@auth_bp.route("/logout", methods=["POST"])
def logout():
    if not validate_csrf_token(request.form.get("csrf_token", "")):
        if current_user.is_authenticated:
            flash("Your session expired. Please try again.", "error")
            return redirect(url_for("dashboard")), 400
        return render_template("auth/login.html", error="Your session expired. Please refresh the page and try again.", username="", next_url="", csrf_token=generate_csrf_token()), 400

    if current_user.is_authenticated:
        logout_user()
        flash("You have been logged out.", "success")

    return redirect(url_for("auth.login"))


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    email = ""
    if request.method == "POST":
        email = (request.form.get("email", "") or "").strip().lower()
        if not validate_csrf_token(request.form.get("csrf_token", "")):
            flash("Your session expired. Please refresh the page and try again.", "error")
            return render_template("auth/forgot_password.html", email=email, csrf_token=generate_csrf_token()), 400

        if not _password_reset_mail_configured():
            # Do not reveal account existence; indicate delivery is unavailable.
            flash("Password reset email is not configured. Please contact the administrator.", "error")
            return redirect(url_for("auth.forgot_password"))

        # Generic response regardless of account existence when delivery is configured.
        generic_success = "If an account exists for that email, a password reset link has been sent."
        generic_failure = "Unable to send password reset email right now. Please try again later."
        if EMAIL_RE.match(email) and len(email) <= 254:
            user = _find_user_by_email(email)
            if user:
                # Invalidate old active tokens for this user before issuing a new one.
                now = datetime.now(timezone.utc)
                active_tokens = PasswordResetToken.query.filter(
                    PasswordResetToken.user_id == user.id,
                    PasswordResetToken.used_at.is_(None),
                    PasswordResetToken.expires_at >= now,
                ).all()
                for t in active_tokens:
                    t.used_at = now
                raw_token, rec = PasswordResetToken.create_for_user(
                    user.id,
                    ttl_minutes=int(current_app.config.get("PASSWORD_RESET_TOKEN_MINUTES", 30)),
                )
                db.session.add(rec)
                db.session.commit()

                base = (current_app.config.get("APP_BASE_URL") or "").strip().rstrip("/")
                if base:
                    reset_url = f"{base}{url_for('auth.reset_password', token=raw_token)}"
                else:
                    reset_url = url_for("auth.reset_password", token=raw_token, _external=True)
                sent = _send_password_reset_email(user.email, reset_url)
                if not sent:
                    # Do not leave an undelivered active token behind.
                    rec.used_at = datetime.now(timezone.utc)
                    db.session.commit()
                    flash(generic_failure, "error")
                    return redirect(url_for("auth.forgot_password"))
                flash(generic_success, "info")
                return redirect(url_for("auth.forgot_password"))

        # Unknown/invalid email: same generic success to avoid account enumeration.
        flash(generic_success, "info")
        return redirect(url_for("auth.forgot_password"))

    return render_template(
        "auth/forgot_password.html",
        email=email,
        csrf_token=generate_csrf_token(),
        dev_reset_link=None,
        dev_reset_expires_at=None,
    )


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    token_hash = PasswordResetToken.hash_token(token)
    rec = PasswordResetToken.query.filter_by(token_hash=token_hash).first()
    now = datetime.now(timezone.utc)
    if not rec or not rec.is_active(now):
        flash("This password reset link is invalid or has expired. Please request a new one.", "error")
        return redirect(url_for("auth.forgot_password"))

    error = None
    if request.method == "POST":
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        if not validate_csrf_token(request.form.get("csrf_token", "")):
            error = "Your session expired. Please refresh the page and try again."
        else:
            policy_error = _password_policy_error(password)
            if policy_error:
                error = policy_error
            elif password != confirm_password:
                error = "Passwords do not match."
            else:
                user = db.session.get(User, rec.user_id)
                if not user:
                    rec.used_at = now
                    db.session.commit()
                    flash("This password reset link is invalid or has expired. Please request a new one.", "error")
                    return redirect(url_for("auth.forgot_password"))

                user.set_password(password)
                rec.used_at = now
                # Invalidate any other active tokens for the same user.
                other_active = PasswordResetToken.query.filter(
                    PasswordResetToken.user_id == user.id,
                    PasswordResetToken.used_at.is_(None),
                    PasswordResetToken.id != rec.id,
                ).all()
                for t in other_active:
                    t.used_at = now
                db.session.commit()
                flash("Your password has been reset. Please log in with your new password.", "success")
                return redirect(url_for("auth.login"))

    return render_template(
        "auth/reset_password.html",
        error=error,
        csrf_token=generate_csrf_token(),
        token=token,
    )


@auth_bp.route("/logout", methods=["GET"])
def logout_redirect():
    return redirect(url_for("dashboard") if current_user.is_authenticated else url_for("auth.login"))
