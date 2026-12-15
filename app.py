import os
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
import json

from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, send_file, session, abort
import io
import joblib
from flask_login import current_user, login_required
from sqlalchemy import func

from auth import auth_bp, generate_csrf_token, validate_csrf_token
from config import apply_config
from extensions import db, login_manager
from llm import OllamaError, explain_analysis, explain_url_analysis, chat_with_context
from models import (
    User,
    AnalysisRecord,
    CompanyRole,
    ResumeMatchRecord,
    CompanyVerification,
    JobUrlAnalysis,
)
from ocr_utils import extract_text_from_upload
from company_verifier import (
    FetchError,
    UnsafeURLError,
    VerificationError,
    build_location_reference,
    verify_company,
    _display_time,
)
from job_url_analyzer import (
    NOT_AVAILABLE,
    JobExtractionError,
    fetch_and_extract_job,
)
from resume_matcher import (
    extract_resume_text,
    fetch_official_page_text,
    extract_requirements_from_jd,
    compare_requirements,
    build_improved_resume_draft,
    generate_resume_pdf,
)


app = Flask(__name__)

apply_config(app)

app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024

db.init_app(app)
login_manager.init_app(app)
login_manager.login_view = "auth.login"
login_manager.login_message = "Please log in to continue."
login_manager.login_message_category = "info"

app.register_blueprint(auth_bp)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "pdf"}
ALLOWED_RESUME_EXTENSIONS = {"pdf", "docx"}

model = joblib.load("jobshield_model.pkl")
vectorizer = joblib.load("jobshield_vectorizer.pkl")


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def require_csrf():
    if not validate_csrf_token(request.form.get("csrf_token", "")):
        abort(400, description="Invalid CSRF token. Please refresh and try again.")


def allowed_resume_file(filename):
    return "." in (filename or "") and filename.rsplit(".", 1)[1].lower() in ALLOWED_RESUME_EXTENSIONS


# ML fraud analysis (shared by text, OCR and job-URL flows)
def run_ml_analysis(job_text):

    warnings = []
    checklist = []

    job_lower = (job_text or "").lower()

    text_vector = vectorizer.transform([job_text])

    prediction = model.predict(text_vector)[0]
    probabilities = model.predict_proba(text_vector)[0]

    score = round(probabilities[1] * 100, 2)

    if any(word in job_lower for word in [
        "registration fee", "processing fee",
        "pay to secure", "payment required",
        "pay upfront"
    ]):
        warnings.append("Possible upfront payment request detected.")

    if any(word in job_lower for word in [
        "$5000", "high salary",
        "unlimited income", "earn thousands"
    ]):
        warnings.append("Check whether the salary claim is realistic.")

    if any(word in job_lower for word in ["whatsapp", "telegram"]):
        warnings.append("Verify the recruiter through official company channels.")

    if any(word in job_lower for word in [
        "no experience", "no skills required"
    ]):
        warnings.append("Check whether job requirements are clearly explained.")

    result = (
        "Suspicious Indicators Detected"
        if prediction == 1
        else "No Strong Suspicious Pattern Detected"
    )

    checklist = [
        "Check the official company website.",
        "Verify the job on the official careers page.",
        "Check recruiter contact details independently.",
        "Do not pay money to secure a job.",
        "Avoid sharing sensitive personal information before verification."
    ]

    if "whatsapp" in job_lower or "telegram" in job_lower:
        checklist.append(
            "Verify whether the recruiter contact is officially listed."
        )

    if any(word in job_lower for word in [
        "registration fee", "processing fee",
        "pay to secure", "payment required", "pay upfront"
    ]):
        checklist.append("Investigate the payment request carefully.")

    if any(word in job_lower for word in [
        "$5000", "high salary",
        "unlimited income", "earn thousands"
    ]):
        checklist.append("Compare the salary with similar job postings.")

    return {
        "result": result,
        "warnings": warnings,
        "checklist": checklist,
        "score": score,
        "prediction": int(prediction),
        "job_text": job_text,
    }


# ML + Ollama Job Analysis
def analyze_job(job_text):

    data = run_ml_analysis(job_text)

    try:
        data["explanation"] = explain_analysis(
            job_text, data["result"], data["score"], data["warnings"]
        )
    except OllamaError as exc:
        data["explanation"] = str(exc)

    return data


def build_job_context(data):
    if not data or not data.get("result"):
        return ""
    parts = [
        f"Job advertisement:\n{data.get('job_text', '').strip()}",
        f"Model result: {data.get('result')}",
        f"Fraud-label score: {data.get('score')}%",
    ]
    warnings = data.get("warnings") or []
    if warnings:
        parts.append("Indicators: " + "; ".join(warnings))
    else:
        parts.append("Indicators: No basic warning rules matched.")
    return "\n\n".join(parts)


def _is_suspicious(result):
    return (result or "").strip().lower().startswith("suspicious")


def save_analysis_record(job_text, data, source="text"):
    if not current_user.is_authenticated or not data or not data.get("result"):
        return None
    rec = AnalysisRecord(
        user_id=current_user.id,
        source=source,
        job_text=(job_text or "")[:15000],
        result=data.get("result"),
        score=float(data.get("score") or 0),
        warnings_count=len(data.get("warnings") or []),
    )
    db.session.add(rec)
    db.session.commit()
    return rec


def get_user_dashboard_stats(user_id):
    q = AnalysisRecord.query.filter_by(user_id=user_id)
    total = q.count()
    suspicious = q.filter(AnalysisRecord.result.ilike("Suspicious%")) .count()
    safe = total - suspicious
    avg_score = db.session.query(func.avg(AnalysisRecord.score)).filter(AnalysisRecord.user_id == user_id).scalar() or 0
    recent = q.order_by(AnalysisRecord.created_at.desc()).limit(8).all()

    # last 7 days activity (including today)
    today = datetime.now(timezone.utc).date()
    labels = []
    counts = []
    for i in range(6, -1, -1):
        day = today - timedelta(days=i)
        labels.append(day.strftime("%a"))
        day_start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
        day_end = day_start + timedelta(days=1)
        c = AnalysisRecord.query.filter(
            AnalysisRecord.user_id == user_id,
            AnalysisRecord.created_at >= day_start,
            AnalysisRecord.created_at < day_end,
        ).count()
        counts.append(c)

    # risk distribution buckets
    buckets = {"0-20": 0, "21-40": 0, "41-60": 0, "61-80": 0, "81-100": 0}
    for (score,) in db.session.query(AnalysisRecord.score).filter(AnalysisRecord.user_id == user_id).all():
        s = float(score or 0)
        if s <= 20: buckets["0-20"] += 1
        elif s <= 40: buckets["21-40"] += 1
        elif s <= 60: buckets["41-60"] += 1
        elif s <= 80: buckets["61-80"] += 1
        else: buckets["81-100"] += 1

    return {
        "total": total,
        "suspicious": suspicious,
        "safe": safe,
        "avg_score": round(float(avg_score), 2),
        "recent": [r.to_dict() for r in recent],
        "activity_labels": labels,
        "activity_counts": counts,
        "risk_labels": list(buckets.keys()),
        "risk_counts": list(buckets.values()),
    }


@app.context_processor
def inject_auth_helpers():
    return {"csrf_token": generate_csrf_token}


# Dashboard
def show_dashboard(data=None, upload_error=None):

    if data is None:
        data = {
            "result": None,
            "warnings": [],
            "checklist": [],
            "score": None,
            "explanation": None,
            "job_text": ""
        }

    stats = get_user_dashboard_stats(current_user.id) if current_user.is_authenticated else {
        "total": 0, "suspicious": 0, "safe": 0, "avg_score": 0, "recent": [],
        "activity_labels": [], "activity_counts": [], "risk_labels": [], "risk_counts": []
    }

    return render_template(
        "index.html",
        result=data["result"],
        warnings=data["warnings"],
        checklist=data["checklist"],
        score=data["score"],
        explanation=data["explanation"],
        job_text=data["job_text"],
        job_context=build_job_context(data),
        upload_error=upload_error,
        stats=stats
    )


# Root
@app.route("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("auth.login"))


# Text Analysis / Dashboard
@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():

    if request.method == "POST":
        require_csrf()

        job_text = request.form.get("job_text", "").strip()

        if not job_text:
            return show_dashboard(
                upload_error="Please enter a job advertisement."
            )

        try:
            data = analyze_job(job_text)
            save_analysis_record(job_text, data, source="text")
            return show_dashboard(data)

        except Exception as exc:
            return show_dashboard(
                upload_error=f"Analysis error: {exc}"
            )

    return show_dashboard()


# OCR Upload
@app.route("/upload", methods=["POST"])
@login_required
def upload_job():
    require_csrf()

    uploaded_file = request.files.get("job_file")

    if not uploaded_file or uploaded_file.filename == "":
        return show_dashboard(
            upload_error="Please select an image or PDF file."
        )

    if not allowed_file(uploaded_file.filename):
        return show_dashboard(
            upload_error="Only PNG, JPG, JPEG and PDF files are supported."
        )

    try:
        extracted_text = extract_text_from_upload(uploaded_file)
        data = analyze_job(extracted_text)
        save_analysis_record(extracted_text, data, source="ocr")
        return show_dashboard(data)

    except Exception as exc:
        return show_dashboard(
            upload_error=f"OCR Upload Error: {exc}"
        )


# NEW: CONVERSATIONAL AI CHAT API
MAX_CHAT_MESSAGE_LENGTH = 2000
MAX_JOB_CONTEXT_LENGTH = 10000
MAX_CHAT_HISTORY_ITEMS = 20


@app.route("/chat", methods=["POST"])
@login_required
def ai_chat():

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request body."}), 400

    if not validate_csrf_token(data.get("csrf_token", "")):
        return jsonify({"error": "Invalid or missing CSRF token. Please refresh the page."}), 400

    user_message = data.get("message", "")
    if not isinstance(user_message, str):
        return jsonify({"error": "Message must be a string."}), 400

    user_message = user_message.strip()
    history = data.get("history", [])
    job_context = data.get("job_context", "")

    if not user_message:
        return jsonify({
            "error": "Please enter a message."
        }), 400

    if len(user_message) > MAX_CHAT_MESSAGE_LENGTH:
        return jsonify({"error": "Message is too long."}), 400

    if not isinstance(history, list):
        history = []
    else:
        history = history[-MAX_CHAT_HISTORY_ITEMS:]

    if not isinstance(job_context, str):
        return jsonify({"error": "Job context must be a string."}), 400

    if len(job_context) > MAX_JOB_CONTEXT_LENGTH:
        job_context = job_context[:MAX_JOB_CONTEXT_LENGTH]

    try:

        reply = chat_with_context(
            user_message=user_message,
            history=history,
            job_context=job_context
        )

        return jsonify({
            "reply": reply
        })

    except OllamaError as exc:
        # Log server-side for diagnosis; message is already sanitized (no secrets).
        app.logger.warning("POST /chat failed (Ollama/Gemini): %s", exc)

        return jsonify({
            "error": str(exc)
        }), 503

    except Exception:
        app.logger.exception("POST /chat unexpected error")

        return jsonify({
            "error": "Something went wrong. Please try again."
        }), 500


# File Size Error
@app.errorhandler(413)
def file_too_large(error):

    return show_dashboard(
        upload_error="File is too large. Maximum upload size is 8 MB."
    ), 413


# Admin dashboard
def _require_admin():
    if not current_user.is_authenticated:
        return redirect(url_for("auth.login"))
    if not getattr(current_user, "is_admin", False):
        flash("Admin access is required.", "error")
        return redirect(url_for("dashboard"))
    return None


@app.route("/admin")
@login_required
def admin_dashboard():
    guard = _require_admin()
    if guard:
        return guard

    total_users = User.query.count()
    total_analyses = AnalysisRecord.query.count()
    suspicious = AnalysisRecord.query.filter(AnalysisRecord.result.ilike("Suspicious%")) .count()
    safe = total_analyses - suspicious
    avg_score = db.session.query(func.avg(AnalysisRecord.score)).scalar() or 0

    # last 7 days platform activity
    today = datetime.now(timezone.utc).date()
    labels = []
    counts = []
    for i in range(6, -1, -1):
        day = today - timedelta(days=i)
        labels.append(day.strftime("%a"))
        day_start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
        day_end = day_start + timedelta(days=1)
        c = AnalysisRecord.query.filter(
            AnalysisRecord.created_at >= day_start,
            AnalysisRecord.created_at < day_end,
        ).count()
        counts.append(c)

    buckets = {"0-20": 0, "21-40": 0, "41-60": 0, "61-80": 0, "81-100": 0}
    for (score,) in db.session.query(AnalysisRecord.score).all():
        s = float(score or 0)
        if s <= 20: buckets["0-20"] += 1
        elif s <= 40: buckets["21-40"] += 1
        elif s <= 60: buckets["41-60"] += 1
        elif s <= 80: buckets["61-80"] += 1
        else: buckets["81-100"] += 1

    recent = AnalysisRecord.query.order_by(AnalysisRecord.created_at.desc()).limit(10).all()
    recent_rows = []
    for r in recent:
        u = db.session.get(User, r.user_id)
        username = u.username if u else "Unknown"
        # Identify known local smoke-test records for review (no DB mutation).
        is_test_record = username in {"smokeuser"} or (u and u.email in {"smoke@example.com", "admin@jobshield.local"})
        recent_rows.append({
            "username": username,
            "source": r.source,
            "result": r.result,
            "score": r.score,
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M") if r.created_at else "",
            "is_test_record": is_test_record,
        })

    admin_stats = {
        "total_users": total_users,
        "total_analyses": total_analyses,
        "suspicious": suspicious,
        "safe": safe,
        "avg_score": round(float(avg_score), 2),
        "activity_labels": labels,
        "activity_counts": counts,
        "risk_labels": list(buckets.keys()),
        "risk_counts": list(buckets.values()),
        "recent_rows": recent_rows,
    }
    return render_template("admin.html", stats=admin_stats)


def _ensure_schema():
    db.create_all()
    # lightweight SQLite migration for existing DBs
    try:
        cols = [row[1] for row in db.session.execute(db.text("PRAGMA table_info(users)")).fetchall()]
        if "is_admin" not in cols:
            db.session.execute(db.text("ALTER TABLE users ADD COLUMN is_admin BOOLEAN NOT NULL DEFAULT 0"))
            db.session.commit()
    except Exception:
        db.session.rollback()
    try:
        cols = [row[1] for row in db.session.execute(db.text("PRAGMA table_info(job_url_analyses)")).fetchall()]
        if cols and "source" not in cols:
            db.session.execute(db.text("ALTER TABLE job_url_analyses ADD COLUMN source VARCHAR(30) NOT NULL DEFAULT 'url'"))
            db.session.commit()
    except Exception:
        db.session.rollback()


@app.cli.command("promote-admin")
def promote_admin_command():
    """Promote an existing registered user to admin by email."""
    import click

    email = (click.prompt("Registered user email", type=str) or "").strip().lower()
    if not email:
        raise click.ClickException("Email is required.")

    user = User.query.filter(func.lower(User.email) == email).first()
    if not user:
        raise click.ClickException("No registered user found with that email.")

    if user.is_admin:
        click.echo(f"{user.email} is already an admin.")
        return

    user.is_admin = True
    db.session.commit()
    click.echo(f"Promoted {user.username} ({user.email}) to admin.")


@app.cli.command("revoke-admin")
def revoke_admin_command():
    """Revoke admin access from an existing user by email."""
    import click

    email = (click.prompt("Registered user email", type=str) or "").strip().lower()
    if not email:
        raise click.ClickException("Email is required.")

    user = User.query.filter(func.lower(User.email) == email).first()
    if not user:
        raise click.ClickException("No registered user found with that email.")

    if not user.is_admin:
        click.echo(f"{user.email} is not an admin.")
        return

    user.is_admin = False
    db.session.commit()
    click.echo(f"Revoked admin access from {user.username} ({user.email}).")


with app.app_context():
    _ensure_schema()


# --- Resume Analyzer / Company Skill Matching ---

def _safe_source_label(source_type, company_name, source_url=None):
    if source_type == "official_url":
        return "Company careers URL provided — domain not independently verified"
    return "User-provided job description — unverified"


def _store_role_from_source(*, company_name, role_title, source_type, source_url, jd_text):
    company_name = (company_name or "").strip()
    role_title = (role_title or "").strip()
    jd_text = (jd_text or "").strip()
    if not company_name or not role_title:
        raise ValueError("Company name and job role are required.")
    if len(jd_text) < 40:
        raise ValueError("Job description text is too short to extract requirements.")

    source_domain = None
    final_url = (source_url or "").strip() or None
    if source_type == "official_url":
        if not final_url:
            raise ValueError("Official careers page URL is required for official source.")
        # jd_text here is fetched text; caller handles fetch
        source_domain = final_url.split("//")[-1].split("/")[0].lower()
        source_label = _safe_source_label("official_url", company_name, final_url)
    elif source_type == "user_jd":
        source_label = _safe_source_label("user_jd", company_name)
        final_url = None
    else:
        raise ValueError("Invalid source type.")

    requirements = extract_requirements_from_jd(jd_text)
    # ensure no fabricated fields: if nothing extracted, keep empty lists but make it explicit
    role = CompanyRole(
        company_name=company_name[:200],
        role_title=role_title[:200],
        source_type=source_type,
        source_url=final_url[:500] if final_url else None,
        source_domain=source_domain[:255] if source_domain else None,
        source_label=source_label[:255],
        raw_jd_text=jd_text[:20000],
        requirements_json=json.dumps(requirements, ensure_ascii=False),
        created_by=current_user.id if current_user.is_authenticated else None,
    )
    db.session.add(role)
    db.session.commit()
    return role


@app.route("/resume-analyzer", methods=["GET"])
@login_required
def resume_analyzer():
    roles = CompanyRole.query.order_by(CompanyRole.created_at.desc()).limit(50).all()
    selected_role_id = request.args.get("role_id", type=int)
    selected_role = None
    if selected_role_id:
        selected_role = db.session.get(CompanyRole, selected_role_id)
        if not selected_role:
            flash("Selected role was not found. Please choose a saved role.", "error")
    if selected_role is None and roles:
        # Default to most recently saved role only when no explicit role was requested.
        selected_role = roles[0] if not selected_role_id else None
    last_match = None
    match_id = request.args.get("match_id", type=int)
    if match_id:
        rec = db.session.get(ResumeMatchRecord, match_id)
        if rec and rec.user_id == current_user.id:
            last_match = rec
            # Prevent stale results from a different role being displayed.
            if selected_role and rec.company_role_id != selected_role.id:
                last_match = None
    comparison = (last_match.comparison() if last_match else None)
    if comparison and selected_role and comparison.get("source", {}).get("company_name"):
        # Ensure displayed comparison source matches selected role.
        src = comparison.get("source", {})
        if str(src.get("role_title", "")).strip().lower() != selected_role.role_title.strip().lower() or str(src.get("company_name", "")).strip().lower() != selected_role.company_name.strip().lower():
            comparison = None
            last_match = None
    return render_template(
        "resume_analyzer.html",
        roles=roles,
        selected_role=selected_role,
        last_match=last_match,
        comparison=comparison,
    )


@app.route("/resume-analyzer/role", methods=["POST"])
@login_required
def create_company_role():
    require_csrf()
    company_name = request.form.get("company_name", "").strip()
    role_title = request.form.get("role_title", "").strip()
    source_type = request.form.get("source_type", "").strip()
    source_url = request.form.get("source_url", "").strip()
    jd_text = request.form.get("jd_text", "").strip()

    try:
        if source_type == "official_url":
            original_url = (source_url or "").strip()
            fetched = fetch_official_page_text(original_url)
            jd_text = fetched["text"]
            role = _store_role_from_source(
                company_name=company_name,
                role_title=role_title,
                source_type="official_url",
                source_url=fetched.get("url") or original_url,
                jd_text=jd_text,
            )
            flash(f"Role saved: {role.company_name} - {role.role_title}. Requirements extracted from the fetched company careers page (domain not independently verified).", "success")
        elif source_type == "user_jd":
            role = _store_role_from_source(
                company_name=company_name,
                role_title=role_title,
                source_type="user_jd",
                source_url=None,
                jd_text=jd_text,
            )
            flash(f"Role saved: {role.company_name} - {role.role_title}. Requirements extracted from the pasted job description (unverified source).", "success")
        else:
            flash("Please select a valid source type.", "error")
            return redirect(url_for("resume_analyzer"))

        # warn if extraction sparse
        req = role.requirements()
        total = len(req.get("technical_skills", [])) + len(req.get("soft_skills", [])) + len(req.get("qualifications", [])) + len(req.get("experience_requirements", []))
        if total == 0:
            flash("No structured requirements were confidently extracted. Please provide a clearer JD with skills/qualifications/experience sections.", "error")
        return redirect(url_for("resume_analyzer", role_id=role.id))
    except Exception as exc:
        db.session.rollback()
        flash(f"Could not save role source: {exc}", "error")
        return redirect(url_for("resume_analyzer"))


@app.route("/resume-analyzer/match", methods=["POST"])
@login_required
def match_resume():
    require_csrf()
    role_id = request.form.get("role_id", type=int)
    role = db.session.get(CompanyRole, role_id) if role_id else None
    if not role:
        flash("Select a saved company role first.", "error")
        return redirect(url_for("resume_analyzer"))

    uploaded = request.files.get("resume_file")
    if not uploaded or not uploaded.filename:
        flash("Please upload a resume (PDF or DOCX).", "error")
        return redirect(url_for("resume_analyzer", role_id=role.id))
    if not allowed_resume_file(uploaded.filename):
        flash("Only PDF and DOCX resumes are supported.", "error")
        return redirect(url_for("resume_analyzer", role_id=role.id))

    try:
        file_bytes = uploaded.read()
        if len(file_bytes) > 5 * 1024 * 1024:
            raise ValueError("Resume file is too large (max 5 MB).")
        resume_text = extract_resume_text(uploaded.filename, file_bytes)
        comparison = compare_requirements(role.requirements(), resume_text)
        # attach source metadata for display
        comparison["source"] = {
            "company_name": role.company_name,
            "role_title": role.role_title,
            "source_type": role.source_type,
            "source_url": role.source_url,
            "source_label": role.source_label,
        }
        comparison["requirements"] = role.requirements()
        rec = ResumeMatchRecord(
            user_id=current_user.id,
            company_role_id=role.id,
            resume_filename=uploaded.filename[:255],
            resume_text=resume_text[:20000],
            comparison_json=json.dumps(comparison, ensure_ascii=False),
            match_percent=float(comparison.get("overall_match_percent") or 0),
        )
        db.session.add(rec)
        db.session.commit()
        flash("Resume analyzed against the selected role requirements.", "success")
        return redirect(url_for("resume_analyzer", role_id=role.id, match_id=rec.id))
    except Exception as exc:
        db.session.rollback()
        flash(f"Resume analysis failed: {exc}", "error")
        return redirect(url_for("resume_analyzer", role_id=role.id))


@app.route("/resume-analyzer/download/<int:match_id>")
@login_required
def download_resume_draft(match_id):
    rec = db.session.get(ResumeMatchRecord, match_id)
    if not rec or rec.user_id != current_user.id:
        flash("Resume draft not found.", "error")
        return redirect(url_for("resume_analyzer"))
    role = db.session.get(CompanyRole, rec.company_role_id) if rec.company_role_id else None
    comparison = rec.comparison()
    requirements = (comparison.get("requirements") or (role.requirements() if role else {}))
    profile = (comparison.get("resume_profile") or {})
    company = role.company_name if role else "Unknown Company"
    role_title = role.role_title if role else "Unknown Role"
    source_label = (role.source_label if role else comparison.get("source", {}).get("source_label", "Unverified source"))
    draft = build_improved_resume_draft(profile, requirements, comparison, company=company, role=role_title, source_label=source_label)
    pdf_bytes = generate_resume_pdf(draft)
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name="JobShield_Improved_Resume_Draft.pdf",
    )


def _save_company_verification(result):
    if not current_user.is_authenticated or not result:
        return None
    record = CompanyVerification(
        user_id=current_user.id,
        company_name=(result.get("company_name") or "")[:200],
        submitted_url=(result.get("submitted_url") or "")[:500] or None,
        verification_status=(result.get("status") or "Unable to Verify")[:40],
        evidence_summary=(result.get("status_reason") or "")[:4000],
        source_urls=json.dumps(result.get("source_urls") or [], ensure_ascii=False),
        result_json=json.dumps(result, ensure_ascii=False),
    )
    db.session.add(record)
    db.session.commit()
    return record


def _verification_history(limit=25):
    return (
        CompanyVerification.query
        .filter_by(user_id=current_user.id)
        .order_by(CompanyVerification.created_at.desc())
        .limit(limit)
        .all()
    )


def _render_company_verification(result=None, form=None, error=None, viewing_record=None):
    if form is None:
        form = {"company_name": "", "official_url": "", "job_title": ""}
    return render_template(
        "company_verification.html",
        result=result,
        location=build_location_reference(result) if result else None,
        form=form,
        error=error,
        history=_verification_history(),
        viewing_record=viewing_record,
        ist_display=_display_time,
    )


@app.route("/company-verification", methods=["GET", "POST"])
@login_required
def company_verification():
    if request.method == "POST":
        require_csrf()
        company_name = request.form.get("company_name", "").strip()
        official_url = request.form.get("official_url", "").strip()
        job_title = request.form.get("job_title", "").strip()
        form = {
            "company_name": company_name,
            "official_url": official_url,
            "job_title": job_title,
        }

        if not company_name:
            return _render_company_verification(form=form, error="Please enter a company name.")
        if len(company_name) > 200:
            return _render_company_verification(form=form, error="Company name must be 200 characters or fewer.")
        if len(official_url) > 500:
            return _render_company_verification(form=form, error="Website URL must be 500 characters or fewer.")
        if len(job_title) > 200:
            return _render_company_verification(form=form, error="Job title must be 200 characters or fewer.")

        try:
            result = verify_company(
                company_name,
                website_url=official_url or None,
                job_title=job_title or None,
            )
        except Exception:
            app.logger.exception("Company verification failed")
            return _render_company_verification(
                form=form,
                error="The company verification could not be completed. Please try again.",
            )

        _save_company_verification(result)
        return _render_company_verification(result=result, form=form)

    return _render_company_verification()


@app.route("/company-verification/<int:record_id>", methods=["GET"])
@login_required
def company_verification_record(record_id):
    record = db.session.get(CompanyVerification, record_id)
    if not record or record.user_id != current_user.id:
        flash("Verification record not found.", "error")
        return redirect(url_for("company_verification"))
    result = record.result()
    form = {
        "company_name": record.company_name,
        "official_url": record.submitted_url or "",
        "job_title": "",
    }
    return _render_company_verification(result=result, form=form, viewing_record=record)


# --- Job URL Analyzer ---

MANUAL_JOB_TEXT_MAX = 20000
MANUAL_JOB_TEXT_MIN = 40


def _job_url_risk_category(score):
    try:
        value = float(score or 0)
    except (TypeError, ValueError):
        value = 0.0
    if value >= 70:
        return "High"
    if value >= 40:
        return "Moderate"
    return "Low"


def _job_url_positive_indicators(details, warnings, final_url):
    positives = []
    if details.get("job_title"):
        positives.append("A job title was clearly identified on the page.")
    if details.get("company_name"):
        positives.append("A company name was identified on the page.")
    if details.get("job_location"):
        positives.append("A job location is stated in the posting.")
    if details.get("salary"):
        positives.append("Salary information is stated in the posting.")
    if details.get("experience"):
        positives.append("Experience requirements are stated in the posting.")
    if (final_url or "").lower().startswith("https://"):
        positives.append("The page was accessed over a secure HTTPS connection.")
    if not warnings:
        positives.append("No common scam phrases from the basic warning rules were detected.")
    return positives


def _job_url_error_message(exc):
    if isinstance(exc, UnsafeURLError):
        return (
            "This URL was blocked for safety. Only public http/https job pages "
            "are allowed; local, private, and internal addresses are not."
        )
    if isinstance(exc, JobExtractionError):
        return str(exc)
    if isinstance(exc, FetchError):
        status = getattr(exc, "status_code", None)
        if status == 403:
            return (
                "Website denied automated access (HTTP 403). The job site blocked this request. "
                "Open the link in your browser, or paste the job description text instead."
            )
        if status == 404:
            return (
                "Job page not found (HTTP 404). The listing may have been removed or the URL may be incorrect. "
                "Check the link, or paste the job description text instead."
            )
        if status == 429:
            return (
                "Too many requests (HTTP 429). The job site is rate-limiting automated access. "
                "Please try again later, or paste the job description text instead."
            )
        return (
            "The job page could not be reached due to a network or access error. "
            "The site may be temporarily unavailable or may block automated access. "
            "Try the direct job page later, or paste the description text instead."
        )
    if isinstance(exc, VerificationError):
        return "Please enter a valid http/https job advertisement URL."
    return "The job page could not be analyzed. Please check the URL and try again."


def _job_url_history(limit=25):
    return (
        JobUrlAnalysis.query
        .filter_by(user_id=current_user.id)
        .order_by(JobUrlAnalysis.created_at.desc())
        .limit(limit)
        .all()
    )


def _render_job_url_analyzer(result=None, form=None, error=None, viewing_record=None, manual_error=None, manual_text=""):
    if form is None:
        form = {"job_url": ""}
    return render_template(
        "job_url_analyzer.html",
        result=result,
        form=form,
        error=error,
        manual_error=manual_error,
        manual_text=manual_text,
        history=_job_url_history(),
        viewing_record=viewing_record,
        not_available=NOT_AVAILABLE,
    )


def _save_job_url_analysis(job_url, details, data, category, warnings, positives, explanation, source="url"):
    if not current_user.is_authenticated:
        return None
    record = JobUrlAnalysis(
        user_id=current_user.id,
        job_url=(job_url or "")[:1000],
        final_url=((details.get("final_url") or "")[:1000] or None),
        job_title=((details.get("job_title") or "")[:300] or None),
        company_name=((details.get("company_name") or "")[:300] or None),
        job_location=((details.get("job_location") or "")[:300] or None),
        salary=((details.get("salary") or "")[:300] or None),
        experience=((details.get("experience") or "")[:300] or None),
        skills_json=json.dumps(details.get("skills") or [], ensure_ascii=False),
        application_info=((details.get("application_info") or "")[:2000] or None),
        description_text=(details.get("job_description") or "")[:20000],
        result=(data.get("result") or "")[:120],
        score=float(data.get("score") or 0),
        risk_category=(category or "")[:40],
        warnings_json=json.dumps(warnings or [], ensure_ascii=False),
        positives_json=json.dumps(positives or [], ensure_ascii=False),
        recommendations_json=json.dumps(data.get("checklist") or [], ensure_ascii=False),
        explanation=((explanation or "")[:8000] or None),
        source=(source or "url")[:30],
    )
    db.session.add(record)
    db.session.commit()
    return record


def _job_url_result_view(details, data, category, warnings, positives, explanation, record, source="url", manual_notice=None):
    return {
        "record_id": record.id if record else None,
        "job_url": details.get("job_url") or "",
        "final_url": details.get("final_url") or "",
        "source_domain": details.get("source_domain") or "",
        "job_title": details.get("job_title"),
        "company_name": details.get("company_name"),
        "job_location": details.get("job_location"),
        "salary": details.get("salary"),
        "experience": details.get("experience"),
        "skills": details.get("skills") or [],
        "application_info": details.get("application_info"),
        "job_description": details.get("job_description"),
        "result": data.get("result"),
        "score": data.get("score"),
        "prediction": data.get("prediction"),
        "risk_category": category,
        "warnings": warnings or [],
        "positives": positives or [],
        "recommendations": data.get("checklist") or [],
        "explanation": explanation,
        "fetched_at": details.get("fetched_at"),
        "truncated": bool(details.get("truncated")),
        "source": source or "url",
        "manual_notice": manual_notice,
        "viewing": False,
    }


def _handle_job_url_post():
    require_csrf()

    job_url = request.form.get("job_url", "").strip()
    form = {"job_url": job_url}

    if not job_url:
        return _render_job_url_analyzer(form=form, error="Please paste a job advertisement URL.")
    if len(job_url) > 2000:
        return _render_job_url_analyzer(
            form=form, error="The URL is too long. Please use a shorter (2000 characters or fewer) link."
        )

    try:
        details = fetch_and_extract_job(job_url)
    except (UnsafeURLError, FetchError, VerificationError, JobExtractionError) as exc:
        return _render_job_url_analyzer(form=form, error=_job_url_error_message(exc))
    except Exception:
        app.logger.exception("Job URL fetch failed")
        return _render_job_url_analyzer(
            form=form,
            error="The job page could not be analyzed. Please check the URL and try again.",
        )

    analysis_text = details.get("analysis_text") or ""
    data = run_ml_analysis(analysis_text)
    warnings = data.get("warnings") or []
    category = _job_url_risk_category(data.get("score"))
    positives = _job_url_positive_indicators(details, warnings, details.get("final_url"))

    try:
        explanation = explain_url_analysis(
            analysis_text, data.get("result"), data.get("score"), warnings, details
        )
    except OllamaError as exc:
        explanation = str(exc)
    except Exception:
        explanation = (
            "The AI explanation is currently unavailable. The score, indicators, "
            "and checklist above are still valid."
        )

    record = _save_job_url_analysis(
        job_url, details, data, category, warnings, positives, explanation, source="url"
    )
    result_view = _job_url_result_view(
        details, data, category, warnings, positives, explanation, record, source="url"
    )
    return _render_job_url_analyzer(result=result_view, form=form)


def _manual_positive_indicators(text, warnings):
    positives = []
    lower = (text or "").lower()
    if "salary" in lower or "pay" in lower or "$" in lower:
        positives.append("The provided text includes salary or pay information.")
    if "experience" in lower or "qualification" in lower or "degree" in lower:
        positives.append("The provided text includes experience or qualification details.")
    if "skill" in lower or "requirements" in lower:
        positives.append("The provided text includes skills or requirements.")
    if "company" in lower or "about us" in lower:
        positives.append("The provided text includes company-related information.")
    if not warnings:
        positives.append("No common scam phrases from the basic warning rules were detected.")
    return positives


def _handle_manual_job_post():
    require_csrf()

    job_text = (request.form.get("job_description_manual") or "").strip()
    form = {"job_url": (request.form.get("job_url") or "").strip()}

    if not job_text:
        return _render_job_url_analyzer(form=form, manual_error="Please paste the job description text before analyzing.", manual_text=job_text)
    if len(job_text) < MANUAL_JOB_TEXT_MIN:
        return _render_job_url_analyzer(
            form=form,
            manual_error=f"The job description is too short. Please provide at least {MANUAL_JOB_TEXT_MIN} characters of text.",
            manual_text=job_text,
        )
    if len(job_text) > MANUAL_JOB_TEXT_MAX:
        return _render_job_url_analyzer(
            form=form,
            manual_error=f"The job description is too long. Please limit it to {MANUAL_JOB_TEXT_MAX} characters.",
            manual_text=job_text,
        )

    from job_url_analyzer import extract_job_details_from_text
    details = extract_job_details_from_text(job_text)
    details["job_url"] = "(manual description)"
    details["final_url"] = ""
    details["source_domain"] = ""
    details.setdefault("job_description", job_text)
    details.setdefault("analysis_text", job_text)
    details["fetched_at"] = None
    details["truncated"] = False

    data = run_ml_analysis(details.get("analysis_text") or job_text)
    warnings = data.get("warnings") or []
    category = _job_url_risk_category(data.get("score"))
    positives = _manual_positive_indicators(job_text, warnings)

    try:
        explanation = explain_url_analysis(
            details.get("analysis_text") or job_text, data.get("result"), data.get("score"), warnings, details
        )
    except OllamaError as exc:
        explanation = str(exc)
    except Exception:
        explanation = (
            "The AI explanation is currently unavailable. The score, indicators, "
            "and checklist above are still valid."
        )

    record = _save_job_url_analysis(
        "(manual description)", details, data, category, warnings, positives, explanation, source="manual_fallback"
    )
    manual_notice = (
        "Information provided manually by the user ? original website not independently verified."
    )
    result_view = _job_url_result_view(
        details, data, category, warnings, positives, explanation, record,
        source="manual_fallback",
        manual_notice=manual_notice,
    )
    return _render_job_url_analyzer(result=result_view, form=form, manual_text="")


@app.route("/job-url", methods=["GET", "POST"])
@login_required
def job_url_analyzer():
    if request.method == "POST":
        action = (request.form.get("action") or "analyze_url").strip()
        if action == "analyze_manual":
            return _handle_manual_job_post()
        return _handle_job_url_post()
    return _render_job_url_analyzer()


@app.route("/job-url/<int:record_id>", methods=["GET"])
@login_required
def job_url_analysis_record(record_id):
    record = db.session.get(JobUrlAnalysis, record_id)
    if not record or record.user_id != current_user.id:
        flash("Job URL analysis not found.", "error")
        return redirect(url_for("job_url_analyzer"))

    source = (getattr(record, "source", None) or "url")
    manual_notice = None
    if source == "manual_fallback":
        manual_notice = (
            "Information provided manually by the user ? original website not independently verified."
        )
    result_view = {
        "record_id": record.id,
        "job_url": record.job_url,
        "final_url": record.final_url or record.job_url,
        "source_domain": urlparse(record.final_url or record.job_url).netloc.lower() if source != "manual_fallback" else "",
        "job_title": record.job_title,
        "company_name": record.company_name,
        "job_location": record.job_location,
        "salary": record.salary,
        "experience": record.experience,
        "skills": record.skills(),
        "application_info": record.application_info,
        "job_description": record.description_text,
        "result": record.result,
        "score": record.score,
        "prediction": None,
        "risk_category": record.risk_category,
        "warnings": record.warnings(),
        "positives": record.positives(),
        "recommendations": record.recommendations(),
        "explanation": record.explanation,
        "fetched_at": record.created_at.isoformat() if record.created_at else None,
        "truncated": False,
        "source": source,
        "manual_notice": manual_notice,
        "viewing": True,
    }
    return _render_job_url_analyzer(result=result_view, viewing_record=record)


if __name__ == "__main__":

    debug = os.environ.get("FLASK_DEBUG", "0") == "1"

    app.run(debug=debug)
