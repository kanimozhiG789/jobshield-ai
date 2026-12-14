"""Resume/JD extraction and matching utilities.
Evidence-based only: never invent skills/qualifications/experience.
"""
from __future__ import annotations

import io
import ipaddress
import json
import re
import socket
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import pymupdf
import requests
from bs4 import BeautifulSoup

# --- Security / source handling ---

ALLOWED_SCHEMES = {"http", "https"}
USER_AGENT = "JobShieldAI/1.0 (+resume-analyzer; contact=local-admin)"


def validate_public_url(url: str) -> str:
    url = (url or "").strip()
    parts = urlparse(url)
    if parts.scheme.lower() not in ALLOWED_SCHEMES or not parts.netloc:
        raise ValueError("Enter a valid http/https URL.")
    host = (parts.hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local"):
        raise ValueError("Local/private URLs are not allowed.")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError("Could not resolve the provided URL host.") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError("Private or local network URLs are not allowed.")
    return url


def fetch_official_page_text(url: str, timeout: int = 10) -> dict:
    safe_url = validate_public_url(url)
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml"}
    resp = requests.get(safe_url, headers=headers, timeout=timeout, allow_redirects=True, stream=True)
    try:
        resp.raise_for_status()
        content_type = (resp.headers.get("Content-Type") or "").lower()
        if "text/html" not in content_type and "application/xhtml+xml" not in content_type and "text/plain" not in content_type:
            raise ValueError("The URL did not return an HTML/text page.")
        raw = resp.content[:2_000_000]
    finally:
        resp.close()
    final_url = resp.url
    validate_public_url(final_url)  # re-check redirect target
    soup = BeautifulSoup(raw, "html.parser")
    for tag in soup(["script", "style", "noscript", "svg", "header", "footer", "nav"]):
        tag.decompose()
    title = (soup.title.get_text(" ", strip=True) if soup.title else "")
    # prefer main content
    main = soup.find("main") or soup.find("article") or soup.find(attrs={"role": "main"}) or soup.body or soup
    lines = []
    for el in main.find_all(["h1", "h2", "h3", "h4", "li", "p", "td"]):
        t = " ".join(el.get_text(" ", strip=True).split())
        if len(t) < 2:
            continue
        if el.name == "li":
            t = "- " + t
        lines.append(t)
    # dedupe while preserving order
    seen = set()
    cleaned = []
    for l in lines:
        k = l.lower()
        if k in seen:
            continue
        seen.add(k)
        cleaned.append(l)
    text = "\n".join(cleaned)[:20000]
    if len(text.strip()) < 80:
        raise ValueError("Could not extract enough readable job content from the URL.")
    return {
        "url": final_url,
        "title": title[:200],
        "text": text,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "domain": urlparse(final_url).netloc.lower(),
    }


# --- Resume text extraction ---

def extract_resume_text(filename: str, file_bytes: bytes) -> str:
    name = (filename or "").lower()
    if name.endswith(".pdf"):
        return _extract_pdf(file_bytes)
    if name.endswith(".docx"):
        return _extract_docx(file_bytes)
    raise ValueError("Only PDF and DOCX resumes are supported.")


def _extract_pdf(file_bytes: bytes) -> str:
    doc = pymupdf.open(stream=file_bytes, filetype="pdf")
    if len(doc) > 10:
        doc.close()
        raise ValueError("Resume PDF must be 10 pages or fewer.")
    parts = []
    for page in doc:
        t = page.get_text().strip()
        if t:
            parts.append(t)
    doc.close()
    text = "\n".join(parts).strip()
    if not text:
        raise ValueError("No readable text found in the PDF resume.")
    return text[:20000]


def _extract_docx(file_bytes: bytes) -> str:
    try:
        from docx import Document
    except Exception as exc:
        raise ValueError("DOCX support is unavailable (python-docx not installed).") from exc
    doc = Document(io.BytesIO(file_bytes))
    parts = []
    for p in doc.paragraphs:
        t = (p.text or "").strip()
        if t:
            parts.append(t)
    for table in doc.tables:
        for row in table.rows:
            row_text = " ".join((cell.text or "").strip() for cell in row.cells if (cell.text or "").strip())
            if row_text:
                parts.append(row_text)
    text = "\n".join(parts).strip()
    if not text:
        raise ValueError("No readable text found in the DOCX resume.")
    return text[:20000]
# --- Requirement / skill extraction (deterministic, evidence-based) ---

SECTION_ALIASES = {
    "technical_skills": ["technical skills", "required skills", "skills", "skill requirements", "technologies", "tech stack", "tools", "must have", "requirements"],
    "soft_skills": ["soft skills", "behavioral skills", "interpersonal skills", "competencies"],
    "qualifications": ["qualifications", "education", "educational qualification", "degree", "academic requirements"],
    "experience": ["experience", "work experience", "years of experience", "experience required"],
    "responsibilities": ["responsibilities", "what you will do", "role responsibilities", "job duties", "duties"],
}

# Canonical skill/keyword taxonomy (used only for matching/extraction; no invention)
SKILL_ALIASES = {
    "python": ["python"],
    "java": ["java"],
    "javascript": ["javascript", "js"],
    "typescript": ["typescript", "ts"],
    "c": [" c ", "c language"],
    "c++": ["c++", "cpp"],
    "c#": ["c#", "c sharp"],
    "sql": ["sql", "mysql", "postgresql", "postgres", "sqlite", "sql server"],
    "nosql": ["nosql", "mongodb", "dynamodb", "cassandra"],
    "html": ["html", "html5"],
    "css": ["css", "css3"],
    "react": ["react", "reactjs", "react.js"],
    "angular": ["angular", "angularjs"],
    "vue": ["vue", "vue.js", "vuejs"],
    "node.js": ["node.js", "nodejs", "node js"],
    "flask": ["flask"],
    "django": ["django"],
    "fastapi": ["fastapi"],
    "rest api": ["rest api", "restful api", "rest apis", "api development"],
    "git": ["git", "github", "gitlab", "version control"],
    "docker": ["docker"],
    "kubernetes": ["kubernetes", "k8s"],
    "aws": ["aws", "amazon web services"],
    "azure": ["azure"],
    "gcp": ["gcp", "google cloud"],
    "linux": ["linux", "unix"],
    "machine learning": ["machine learning", "ml"],
    "deep learning": ["deep learning"],
    "nlp": ["nlp", "natural language processing"],
    "data analysis": ["data analysis", "data analytics"],
    "pandas": ["pandas"],
    "numpy": ["numpy"],
    "scikit-learn": ["scikit-learn", "sklearn"],
    "tensorflow": ["tensorflow"],
    "pytorch": ["pytorch"],
    "excel": ["excel", "ms excel", "microsoft excel"],
    "power bi": ["power bi", "powerbi"],
    "tableau": ["tableau"],
    "testing": ["testing", "unit testing", "test cases", "qa"],
    "selenium": ["selenium"],
    "jira": ["jira"],
    "agile": ["agile", "scrum"],
    "communication": ["communication", "verbal communication", "written communication"],
    "teamwork": ["teamwork", "team work", "collaboration", "collaborative"],
    "problem solving": ["problem solving", "problem-solving", "analytical thinking"],
    "analytical skills": ["analytical skills", "analytical ability"],
    "time management": ["time management"],
    "leadership": ["leadership"],
    "adaptability": ["adaptability", "flexible"],
    "attention to detail": ["attention to detail", "detail-oriented", "detail oriented"],
    "documentation": ["documentation", "documenting"],
}

SOFT_SKILL_KEYS = {"communication","teamwork","problem solving","analytical skills","time management","leadership","adaptability","attention to detail"}

QUALIFICATION_PATTERNS = [
    r"bachelor(?:'s)?\s+(?:of\s+)?[a-zA-Z&.\s]{0,50}",
    r"master(?:'s)?\s+(?:of\s+)?[a-zA-Z&.\s]{0,50}",
    r"b\.?\s?e\.?\b", r"b\.?\s?tech\b", r"m\.?\s?tech\b", r"mca\b", r"bca\b", r"bsc\b", r"msc\b", r"mba\b", r"phd\b",
    r"high school diploma", r"associate degree", r"bachelor degree", r"master degree",
    r"degree in [a-zA-Z&.\s]{2,60}",
]

EXPERIENCE_PATTERNS = [
    r"\b(?:\d+\+?\s*(?:[\-–—]|to)\s*\d+\+?|\d+\+?)\s*(?:years?|yrs?)\s+(?:of\s+)?(?:relevant\s+)?(?:professional\s+)?(?:work\s+)?(?:experience|exp)(?:\s*[,.\-–—:]?\s*[a-zA-Z][^\n]{0,180})?",
    r"\b(?:minimum|min\.?|at least)\s+\d+\+?\s*(?:years?|yrs?)(?:\s+(?:of\s+)?(?:relevant\s+)?(?:professional\s+)?(?:work\s+)?experience)?(?:\s*[,.\-–—:]?\s*[a-zA-Z][^\n]{0,180})?",
    r"\b(?:entry[- ]level|fresher|freshers|internship|intern)\b",
    r"\bexperience\s*:\s*[^\n]{2,220}",
]


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "")).strip()


def _lower(text: str) -> str:
    return " " + _norm(text).lower() + " "


def find_skill_mentions(text: str) -> list[str]:
    low = _lower(text)
    found = []
    for canon, aliases in SKILL_ALIASES.items():
        for alias in aliases:
            needle = alias.lower()
            if not needle.startswith(" "):
                needle_padded = " " + needle + " "
            else:
                needle_padded = needle
            # word-boundary-ish match
            pattern = r"(?<![a-z0-9+#])" + re.escape(alias.strip().lower()) + r"(?![a-z0-9+#])"
            if re.search(pattern, low):
                found.append(canon)
                break
    # preserve order unique
    seen = set(); out = []
    for s in found:
        if s not in seen:
            seen.add(s); out.append(s)
    return out


def extract_qualifications(text: str) -> list[str]:
    low = _norm(text)
    found = []
    for pat in QUALIFICATION_PATTERNS:
        for m in re.finditer(pat, low, flags=re.IGNORECASE):
            val = _norm(m.group(0))
            if len(val) < 2: continue
            val = re.sub(r"\b(required|preferred|or related field|or equivalent)\b.*$", "", val, flags=re.IGNORECASE).strip(" .,:;-")
            lowv = val.lower()
            if lowv in {"degree in", "bachelor of", "master of", "bachelor s", "master s"}: continue
            if re.fullmatch(r"bachelor(?:'s)?(?:\s+of)?|master(?:'s)?(?:\s+of)?|degree in", lowv):
                continue
            if len(val) < 3: continue
            found.append(val)
    # dedupe case-insensitively, prefer longer/more specific
    seen=set(); out=[]
    for v in sorted(found, key=lambda x: (-len(x), x.lower())):
        k=v.lower()
        if k in seen: continue
        # skip if this is a substring of an already-kept item
        if any(k in s for s in seen): continue
        seen.add(k); out.append(v)
    # restore stable-ish order by appearance in text
    out.sort(key=lambda x: low.lower().find(x.lower()) if low.lower().find(x.lower()) >=0 else 9999)
    return out[:20]


def _clean_experience_phrase(value: str) -> str:
    val = _norm(value).strip(" .,:;|-")
    # Trim trailing section headers or unrelated glued text.
    cut_markers = [
        r"\btechnical skills\b", r"\bsoft skills\b", r"\bqualifications\b",
        r"\bresponsibilities\b", r"\brequirements\b", r"\bmust have\b",
        r"\bnice to have\b", r"\bbenefits\b", r"\babout\b",
    ]
    lower = val.lower()
    cut_at = len(val)
    for pat in cut_markers:
        m = re.search(pat, lower)
        if m and m.start() > 20:
            cut_at = min(cut_at, m.start())
    val = val[:cut_at].strip(" .,:;|-")
    # Avoid obviously broken truncation endings from malformed extraction.
    if re.search(r"\b(listi|specifi|requir|experienc)$", val.lower()):
        # keep as-is; caller may replace with a fuller source line
        pass
    return val


def extract_experience(text: str) -> list[str]:
    found = []
    lines = [ _norm(l.lstrip("-*• \t")) for l in (text or "").replace("\r", "\n").split("\n") ]
    for pat in EXPERIENCE_PATTERNS:
        for m in re.finditer(pat, text or "", flags=re.IGNORECASE):
            val = _clean_experience_phrase(m.group(0))
            if not val:
                continue
            # If regex-captured value looks truncated, prefer the full source line containing it.
            if len(val) < 120:
                for line in lines:
                    ll = line.lower()
                    if val.lower()[:40] and val.lower()[:40] in ll and len(line) > len(val):
                        # use the line when it appears to be the same requirement sentence
                        if re.search(r"\b(experience|fresher|intern|years?|yrs?)\b", ll):
                            candidate = _clean_experience_phrase(line)
                            if len(candidate) >= len(val):
                                val = candidate
                                break
            found.append(val)
    # Also capture explicit "Experience:" lines that may not match numeric patterns cleanly.
    for line in lines:
        if re.match(r"^experience\s*:\s*\S+", line, flags=re.IGNORECASE):
            found.append(_clean_experience_phrase(line))
    # de-dupe, prefer longer/more complete variants
    dedup = []
    for v in found:
        if len(v) < 4:
            continue
        vl = v.lower()
        replaced = False
        for i, existing in enumerate(dedup):
            el = existing.lower()
            if vl == el:
                replaced = True
                break
            if vl in el:
                replaced = True
                break
            if el in vl:
                dedup[i] = v
                replaced = True
                break
        if not replaced:
            dedup.append(v)
    return dedup[:15]


def split_sections(text: str) -> dict[str, str]:
    lines = [l.rstrip() for l in (text or "").replace("\r", "\n").split("\n")]
    sections = {"general": []}
    current = "general"

    def detect_section(line: str):
        raw = line.strip()
        if raw.startswith(("-", "*", "•")):
            return None, None
        l = raw.lower().strip(":#*- ")
        l = re.sub(r"\s+", " ", l)
        for key, aliases in SECTION_ALIASES.items():
            for a in aliases:
                if l == a:
                    return key, None
                if l.startswith(a + ":"):
                    inline = raw.split(":", 1)[1].strip() if ":" in raw else ""
                    return key, inline
                if l.startswith(a + " ") and len(l) <= len(a) + 12:
                    # short header-like line (e.g. "technical skills required")
                    return key, None
        return None, None

    for line in lines:
        s, inline = detect_section(line)
        if s:
            current = s
            sections.setdefault(current, [])
            if inline:
                sections[current].append(inline)
            continue
        sections.setdefault(current, []).append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items() if "\n".join(v).strip()}


def extract_requirements_from_jd(text: str) -> dict:
    sections = split_sections(text)
    technical = []
    soft = []
    # scan requirement-focused sections for required skills; avoid treating responsibility-only mentions as hard requirements
    tech_source_keys = ["technical_skills", "requirements", "qualifications", "experience", "general"]
    tech_text = "\n".join(sections.get(k, "") for k in tech_source_keys if sections.get(k))
    if not tech_text.strip():
        tech_text = text or ""
    soft_text = "\n".join(sections.get(k, "") for k in ["soft_skills", "requirements", "technical_skills", "general"] if sections.get(k))
    for s in find_skill_mentions(tech_text):
        (soft if s in SOFT_SKILL_KEYS else technical).append(s)
    # also catch soft skills explicitly mentioned in soft section
    for s in find_skill_mentions(soft_text):
        if s in SOFT_SKILL_KEYS and s not in soft:
            soft.append(s)
    # fallback: if no skills were found in sectioned scan (e.g. unstructured JD), scan full text
    if not technical and not soft:
        for s in find_skill_mentions(text or ""):
            (soft if s in SOFT_SKILL_KEYS else technical).append(s)
    quals = extract_qualifications(text)
    exp = extract_experience(text)
    responsibilities = []
    resp_text = sections.get("responsibilities", "")
    if resp_text:
        for line in resp_text.split("\n"):
            line = _norm(line.lstrip("-*• \t"))
            if 8 <= len(line) <= 180:
                responsibilities.append(line)
        responsibilities = responsibilities[:10]
    return {
        "technical_skills": technical,
        "soft_skills": soft,
        "qualifications": quals,
        "experience_requirements": exp,
        "responsibilities": responsibilities,
        "extracted_evidence": {
            "sections_detected": list(sections.keys()),
        },
    }
def extract_resume_profile(text: str) -> dict:
    req = extract_requirements_from_jd(text)  # reuse extractors
    # Also look for project/education/experience sections for evidence
    sections = split_sections(text)
    projects = []
    for line in sections.get("responsibilities", "").split("\n"):
        pass
    # grab project lines heuristically
    for line in (text or "").splitlines():
        l = _norm(line.lstrip("-*• \t"))
        if len(l) < 10: continue
        if re.search(r"\b(project|built|developed|implemented|designed|created)\b", l, re.IGNORECASE):
            projects.append(l[:180])
    seen=set(); proj=[]
    for p in projects:
        k=p.lower();
        if k not in seen: seen.add(k); proj.append(p)
    return {
        "technical_skills": req["technical_skills"],
        "soft_skills": req["soft_skills"],
        "qualifications": req["qualifications"],
        "experience_mentions": req["experience_requirements"],
        "project_evidence": proj[:12],
        "sections_detected": list(sections.keys()),
    }


def _evidence_for_skill(skill: str, resume_text: str) -> list[str]:
    lines = []
    pattern = r"(?<![a-z0-9+#])" + re.escape(skill.lower()) + r"(?![a-z0-9+#])"
    for raw in (resume_text or "").splitlines():
        line = _norm(raw.lstrip("-*• \t"))
        if len(line) < 4:
            continue
        if re.search(pattern, line.lower()):
            lines.append(line[:160])
        if len(lines) >= 2:
            break
    return lines


_MONTHS = {
    "jan": 1, "january": 1, "feb": 2, "february": 2, "mar": 3, "march": 3,
    "apr": 4, "april": 4, "may": 5, "jun": 6, "june": 6, "jul": 7, "july": 7,
    "aug": 8, "august": 8, "sep": 9, "sept": 9, "september": 9, "oct": 10,
    "october": 10, "nov": 11, "november": 11, "dec": 12, "december": 12,
}


def _month_year_to_index(month: int, year: int) -> int:
    return year * 12 + month


def _parse_month_year(token: str, *, default_month: int | None = None):
    t = _norm(token).lower().replace(".", "")
    m = re.match(r"([a-z]{3,9})\s+(\d{4})$", t)
    if m and m.group(1) in _MONTHS:
        return _month_year_to_index(_MONTHS[m.group(1)], int(m.group(2)))
    m = re.match(r"(\d{1,2})[/-](\d{4})$", t)
    if m:
        month = int(m.group(1))
        if 1 <= month <= 12:
            return _month_year_to_index(month, int(m.group(2)))
    m = re.match(r"(\d{4})$", t)
    if m and default_month is not None:
        return _month_year_to_index(default_month, int(m.group(1)))
    return None


def _extract_resume_date_experience(resume_text: str) -> dict:
    """Extract explicit date ranges from resume text. Conservative; no invention."""
    text = (resume_text or "").replace("\u2013", "-").replace("\u2014", "-")
    now = datetime.now(timezone.utc)
    now_idx = _month_year_to_index(now.month, now.year)
    ranges = []
    evidence = []

    # Month Year - Month Year / Present
    month_pat = r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+\d{4}|\d{1,2}/\d{4}"
    range_re = re.compile(rf"(?P<start>{month_pat})\s*(?:-|to)\s*(?P<end>{month_pat}|Present|Current|Now)", re.IGNORECASE)
    for m in range_re.finditer(text):
        start = _parse_month_year(m.group("start"), default_month=1)
        end_token = m.group("end")
        end = now_idx if end_token.lower() in {"present", "current", "now"} else _parse_month_year(end_token, default_month=12)
        if start is None or end is None or end < start:
            continue
        ranges.append((start, end))
        snippet = _norm(m.group(0))
        if snippet not in evidence:
            evidence.append(snippet)

    # Year - Year / Present
    year_re = re.compile(r"(?<!\d)(?P<start>(?:19|20)\d{2})\s*(?:-|to)\s*(?P<end>(?:19|20)\d{2}|Present|Current|Now)(?!\d)", re.IGNORECASE)
    for m in year_re.finditer(text):
        start = _parse_month_year(m.group("start"), default_month=1)
        end_token = m.group("end")
        end = now_idx if end_token.lower() in {"present", "current", "now"} else _parse_month_year(end_token, default_month=12)
        if start is None or end is None or end < start:
            continue
        span = (start, end)
        if span not in ranges:
            ranges.append(span)
            snippet = _norm(m.group(0))
            if snippet not in evidence:
                evidence.append(snippet)

    # Merge overlapping ranges to avoid double-counting.
    ranges.sort()
    merged = []
    for s, e in ranges:
        if not merged or s > merged[-1][1] + 1:
            merged.append([s, e])
        else:
            merged[-1][1] = max(merged[-1][1], e)

    total_months = sum((e - s + 1) for s, e in merged)
    years = round(total_months / 12.0, 2) if total_months > 0 else 0.0
    return {
        "total_months": total_months,
        "years": years,
        "ranges": merged,
        "evidence": evidence[:6],
    }


def compare_requirements(requirements: dict, resume_text: str) -> dict:
    profile = extract_resume_profile(resume_text)
    resume_skills = set(profile["technical_skills"] + profile["soft_skills"])
    req_tech = requirements.get("technical_skills", []) or []
    req_soft = requirements.get("soft_skills", []) or []
    req_quals = requirements.get("qualifications", []) or []
    req_exp = requirements.get("experience_requirements", []) or []

    def classify(req_list, skill_type="technical"):
        matched=[]; missing=[]; partial=[]
        for item in req_list:
            key = item.lower()
            evidence = _evidence_for_skill(key, resume_text)
            if key in resume_skills or evidence:
                matched.append({"item": item, "evidence": evidence[:1], "type": skill_type})
            else:
                # partial: related alias family / substring token overlap (simple)
                partial_hit = None
                aliases = SKILL_ALIASES.get(key, [key])
                for alias in aliases:
                    stem = alias.strip().lower()[:4]
                    if len(stem) >= 4 and re.search(r"(?<![a-z0-9])" + re.escape(stem) + r"[a-z0-9+.#-]*", resume_text.lower()):
                        # avoid false generic stems
                        if stem not in {"comm","team","prob","anal","time","lead","adap","atte","docu"}:
                            partial_hit = f"Mention related to '{alias.strip()}' found, but exact skill not clearly stated."
                            break
                if partial_hit:
                    partial.append({"item": item, "evidence": partial_hit, "type": skill_type})
                else:
                    missing.append({"item": item, "evidence": "Not found in resume text.", "type": skill_type})
        return matched, missing, partial

    m_tech, miss_tech, p_tech = classify(req_tech, "technical")
    m_soft, miss_soft, p_soft = classify(req_soft, "soft")

    # qualifications comparison (string containment / token overlap)
    matched_quals=[]; missing_quals=[]; partial_quals=[]
    resume_low = resume_text.lower()
    for q in req_quals:
        ql = q.lower()
        # normalize common degree tokens
        tokens = [t for t in re.findall(r"[a-z0-9]+", ql) if len(t) > 2]
        hit_count = sum(1 for t in tokens if t in resume_low)
        if ql in resume_low or (tokens and hit_count >= max(1, min(2, len(tokens)))):
            matched_quals.append({"item": q, "evidence": "Matching qualification mention found in resume."})
        elif hit_count > 0:
            partial_quals.append({"item": q, "evidence": "Related education keyword found, but full qualification match unclear."})
        else:
            missing_quals.append({"item": q, "evidence": "Not found in resume text."})

    # experience comparison (best-effort, evidence-based)
    matched_exp=[]; missing_exp=[]; partial_exp=[]
    date_exp = _extract_resume_date_experience(resume_text)
    resume_years_from_dates = float(date_exp.get("years") or 0.0)
    explicit_year_mentions = [int(n) for n in re.findall(r"(?<!\d)(\d{1,2})\+?\s*(?:years?|yrs?)\s+(?:of\s+)?(?:experience|exp)\b", resume_text.lower())]
    explicit_years = max(explicit_year_mentions + [0])
    resume_years = max(resume_years_from_dates, float(explicit_years))
    has_exp_section = bool(re.search(r"\b(work experience|professional experience|employment history|experience)\b", resume_low))
    has_role_evidence = bool(re.search(r"\b(intern|internship|worked|developed|built|designed|implemented|engineer|developer|analyst|project)\b", resume_low))

    for e in req_exp:
        el = e.lower()
        nums = [int(n) for n in re.findall(r"(?<!\d)(\d{1,2})\+?(?=\s*(?:-|to)\s*\d|\s*(?:years?|yrs?)|\+?\b)", el)]
        req_min = min(nums) if nums else None
        req_max = max(nums) if len(nums) > 1 else None
        if "fresher" in el or "entry" in el or "intern" in el:
            if explicit_years > 0 or resume_years_from_dates > 0:
                matched_exp.append({"item": e, "evidence": f"Resume shows professional/dated experience evidence ({resume_years:.1f} year(s) estimated from dates/text)." if resume_years > 0 else "Resume includes experience evidence."})
            elif re.search(r"\b(intern|internship|project|academic project)\b", resume_low):
                matched_exp.append({"item": e, "evidence": "Entry-level evidence found (internship/project mention in resume)."})
            else:
                partial_exp.append({"item": e, "evidence": "Entry-level requirement; no explicit internship/work dates found. Confirm eligibility with projects or training."})
        elif req_min is not None:
            if resume_years >= req_min:
                ev = []
                if date_exp.get("evidence"):
                    ev.append("date ranges: " + ", ".join(date_exp["evidence"][:2]))
                if explicit_years > 0:
                    ev.append(f"explicit mention: {explicit_years} year(s)")
                evidence = f"Estimated {resume_years:.1f} year(s) from resume evidence ({'; '.join(ev)})."
                matched_exp.append({"item": e, "evidence": evidence})
            elif resume_years > 0:
                ev = []
                if date_exp.get("evidence"):
                    ev.append("date ranges: " + ", ".join(date_exp["evidence"][:2]))
                if explicit_years > 0:
                    ev.append(f"explicit mention: {explicit_years} year(s)")
                missing_exp.append({"item": e, "evidence": f"Only {resume_years:.1f} year(s) evidenced from resume ({'; '.join(ev) if ev else 'limited evidence'}); requirement asks for {req_min}+ year(s)."})
            else:
                missing_exp.append({"item": e, "evidence": "No explicit work-experience dates or years-of-experience evidence found in resume text."})
        else:
            if date_exp.get("evidence"):
                partial_exp.append({"item": e, "evidence": f"Experience dates found ({', '.join(date_exp['evidence'][:2])}), but the requirement could not be fully verified automatically."})
            elif has_exp_section and has_role_evidence:
                partial_exp.append({"item": e, "evidence": "Experience-related content found, but no explicit dates/duration were detected to verify this requirement."})
            else:
                missing_exp.append({"item": e, "evidence": "No clear experience evidence found in resume text."})

    # scoring (weighted, transparent): only categories with extracted requirements count.
    def score_part(matched, partial, missing, weight):
        total = len(matched) + len(partial) + len(missing)
        if total == 0:
            return 0.0, 0.0, 0  # excluded
        earned = (len(matched) + 0.5 * len(partial)) / total * weight
        return earned, weight, total

    raw = [
        ("technical",) + score_part(m_tech, p_tech, miss_tech, 50),
        ("soft",) + score_part(m_soft, p_soft, miss_soft, 15),
        ("qualifications",) + score_part(matched_quals, partial_quals, missing_quals, 15),
        ("experience",) + score_part(matched_exp, partial_exp, missing_exp, 20),
    ]
    active = [(name, earned, weight, total) for name, earned, weight, total in raw if total > 0]
    total_w = sum(weight for _, _, weight, _ in active)
    overall = round(sum(earned for _, earned, _, _ in active) / total_w * 100, 2) if total_w else None
    category_status = {name: ("scored" if total > 0 else "excluded_no_requirements_extracted") for name, _, _, total in raw}
    score_reliable = len(active) >= 2 and sum(total for _, _, _, total in active) >= 3

    suggestions = []
    for x in miss_tech[:6]:
        suggestions.append(f"Add evidence for '{x['item']}' if you genuinely have it (project, coursework, or work experience).")
    for x in miss_soft[:3]:
        suggestions.append(f"Demonstrate '{x['item']}' with a concrete example in your resume (no generic claims).")
    for x in missing_quals[:3]:
        suggestions.append(f"Make your qualification '{x['item']}' explicit in the Education section if applicable.")
    for x in missing_exp[:2]:
        suggestions.append(f"Clarify experience related to '{x['item']}' with dates/role details if you have it.")
    if not suggestions:
        suggestions.append("Your resume covers the extracted requirements well. Tailor the summary to the role and keep evidence specific.")

    return {
        "overall_match_percent": overall,
        "score_available": overall is not None,
        "score_reliable": score_reliable,
        "score_breakdown": {
            "technical": round(next((e for n,e,w,t in raw if n=="technical"),0.0),2),
            "soft": round(next((e for n,e,w,t in raw if n=="soft"),0.0),2),
            "qualifications": round(next((e for n,e,w,t in raw if n=="qualifications"),0.0),2),
            "experience": round(next((e for n,e,w,t in raw if n=="experience"),0.0),2),
        },
        "category_status": category_status,
        "active_categories": [n for n,_,_,_ in active],
        "matched": {"technical_skills": m_tech, "soft_skills": m_soft, "qualifications": matched_quals, "experience": matched_exp},
        "partial": {"technical_skills": p_tech, "soft_skills": p_soft, "qualifications": partial_quals, "experience": partial_exp},
        "missing": {"technical_skills": miss_tech, "soft_skills": miss_soft, "qualifications": missing_quals, "experience": missing_exp},
        "resume_profile": profile,
        "suggestions": suggestions[:12],
        "disclaimer": "Comparison is based only on extracted resume/JD text. It does not prove suitability or hiring outcome. Categories with no extracted requirements are excluded from scoring.",
    }
def build_improved_resume_draft(profile: dict, requirements: dict, comparison: dict, *, company: str, role: str, source_label: str) -> str:
    """Build a draft using ONLY information present in resume profile / extracted evidence. No invented facts."""
    name_line = "[Your Name]"
    contact = "[Email | Phone | Location | LinkedIn]"
    tech = profile.get("technical_skills", [])
    soft = profile.get("soft_skills", [])
    quals = profile.get("qualifications", [])
    exp = profile.get("experience_mentions", [])
    projects = profile.get("project_evidence", [])
    matched = []
    for k in ["technical_skills","soft_skills","qualifications","experience"]:
        for item in comparison.get("matched", {}).get(k, []):
            matched.append(item.get("item"))
    # unique preserve order
    seen=set(); matched_u=[]
    for m in matched:
        ml=m.lower();
        if ml not in seen: seen.add(ml); matched_u.append(m)

    missing = []
    for k in ["technical_skills","soft_skills","qualifications","experience"]:
        for item in comparison.get("missing", {}).get(k, []):
            missing.append(item.get("item"))
    seen=set(); missing_u=[]
    for m in missing:
        ml=m.lower();
        if ml not in seen: seen.add(ml); missing_u.append(m)

    lines = []
    lines.append(name_line)
    lines.append(contact)
    lines.append("")
    lines.append(f"TARGET ROLE (user-selected): {role} at {company}")
    lines.append(f"REQUIREMENT SOURCE: {source_label}")
    lines.append("")
    lines.append("PROFESSIONAL SUMMARY (edit before use)")
    summary_bits = []
    if matched_u:
        summary_bits.append("Candidate with resume-evidenced skills including " + ", ".join(matched_u[:6]) + ".")
    else:
        summary_bits.append("Candidate seeking the target role; tailor this summary using only verified experience.")
    summary_bits.append("Customize this section with factual achievements from your own experience.")
    lines.append(" ".join(summary_bits))
    lines.append("")
    lines.append("SKILLS (from your resume)")
    if tech:
        lines.append("- Technical: " + ", ".join(tech))
    else:
        lines.append("- Technical: [Add only skills you actually have]")
    if soft:
        lines.append("- Soft skills: " + ", ".join(soft))
    if not tech and not soft:
        lines.append("- [No skills confidently extracted; review and add your real skills]")
    lines.append("")
    lines.append("EDUCATION / QUALIFICATIONS (from your resume)")
    if quals:
        for q in quals: lines.append(f"- {q}")
    else:
        lines.append("- [Add your verified education/qualification details]")
    lines.append("")
    lines.append("EXPERIENCE (from your resume)")
    if exp:
        for e in exp: lines.append(f"- {e}")
    else:
        lines.append("- [Add verified work/internship experience with dates and responsibilities]")
    lines.append("")
    lines.append("PROJECT / EVIDENCE (from your resume)")
    if projects:
        for p in projects[:8]: lines.append(f"- {p}")
    else:
        lines.append("- [Add factual projects/achievements already completed by you]")
    lines.append("")
    lines.append("GAPS TO REVIEW (do NOT claim these unless true)")
    if missing_u:
        for m in missing_u[:10]: lines.append(f"- {m}: missing or not clearly evidenced in uploaded resume")
    else:
        lines.append("- No major gaps detected from extracted requirements.")
    lines.append("")
    lines.append("IMPORTANT")
    lines.append("- This draft is generated from extracted resume content and selected job requirements.")
    if not comparison.get("score_available"):
        lines.append("- Match score: N/A (insufficient extracted requirements).")
    elif not comparison.get("score_reliable"):
        lines.append("- Match score is based on limited extracted requirements; review manually.")
    lines.append("- Do not add skills, qualifications, projects, or experience you do not have.")
    lines.append("- Verify company details from the official company careers domain before applying (source URL domain is not independently verified).")
    return "\n".join(lines)


def generate_resume_pdf(draft_text: str) -> bytes:
    doc = pymupdf.open()
    lines = (draft_text or "").splitlines() or [""]
    page = doc.new_page()
    y = 40
    line_h = 13
    max_y = 800
    for line in lines:
        wrapped = [line[i:i+95] for i in range(0, max(1, len(line)), 95)] if line else [""]
        for wl in wrapped:
            if y > max_y:
                page = doc.new_page()
                y = 40
            page.insert_text((36, y), wl, fontsize=10, fontname="helv")
            y += line_h
    out = doc.tobytes()
    doc.close()
    return out
