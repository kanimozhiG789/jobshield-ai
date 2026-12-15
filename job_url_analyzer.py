"""Job URL fetching and job-detail extraction for JobShield AI.

This module reuses the SSRF-safe fetch pipeline in :mod:`company_verifier`
(public-URL validation, redirect re-validation, port/credential blocking,
timeouts and response-size limits) and the evidence-based text extractors in
:mod:`resume_matcher`. It never invents job details: missing fields are simply
left as ``None`` so the UI can show "Not available".
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from company_verifier import (  # noqa: F401 - re-exported for callers/tests
    FetchError,
    UnsafeURLError,
    VerificationError,
    _format_postal_address,
    _walk_jsonld,
    fetch_page,
    normalize_url,
    validate_public_url,
)
from resume_matcher import extract_experience, extract_requirements_from_jd

NOT_AVAILABLE = "Not available"
MIN_ANALYSIS_TEXT = 40
MAX_DESCRIPTION_CHARS = 20000
MAX_SKILLS = 25


class JobExtractionError(Exception):
    """Raised when a fetched page does not contain enough readable job content."""


def _clean(value):
    return re.sub(r"\s+", " ", (value or "")).strip()


def _normalize_location(value):
    text = _clean(value)
    if not text:
        return None
    # normalize common all-caps country names when they appear as the last token/segment
    replacements = {
        "INDIA": "India",
        "USA": "USA",
        "UAE": "UAE",
        "UK": "UK",
    }
    parts = [p.strip() for p in re.split(r",\s*", text) if p.strip()]
    if parts:
        last = parts[-1]
        upper = last.upper()
        if upper in replacements and last != replacements[upper]:
            parts[-1] = replacements[upper]
        text = ", ".join(parts)
    return text or None


def _as_text(value):
    if isinstance(value, str):
        return _clean(value)
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _first(*values):
    for value in values:
        text = _as_text(value)
        if text:
            return text
    return None


def _html_to_text(value):
    if not isinstance(value, str) or not value.strip():
        return ""
    soup = BeautifulSoup(value, "html.parser")
    return _clean(soup.get_text(" ", strip=True))


def _html_to_description(value):
    """Convert description HTML to readable text while preserving bullets/paragraphs."""
    if not isinstance(value, str) or not value.strip():
        return ""
    soup = BeautifulSoup(value, "html.parser")
    for br in soup.find_all("br"):
        br.replace_with("\n")
    lines = []
    for el in soup.find_all(["h1", "h2", "h3", "h4", "h5", "h6", "p", "li"]):
        text = _clean(el.get_text(" ", strip=True))
        if not text:
            continue
        if el.name == "li":
            lines.append(f"- {text}")
        elif el.name in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            lines.append(text)
        else:
            lines.append(text)
    if lines:
        # dedupe adjacent duplicates
        out = []
        for line in lines:
            if not out or out[-1].lower() != line.lower():
                out.append(line)
        return "\n".join(out).strip()
    return _clean(soup.get_text(" ", strip=True))


def _strip_title_suffix(value):
    text = _clean(value)
    if not text:
        return ""
    # LinkedIn/Indeed style: "Company hiring Job Title in Location | LinkedIn"
    m = re.search(r"\bhiring\s+(.+?)\s+(?:in|at)\s+.+$", text, re.I)
    if m:
        candidate = _clean(m.group(1))
        if candidate:
            return candidate
    for separator in (" | ", " - ", " – ", " — ", " :: "):
        if separator in text:
            head, _, tail = text.rpartition(separator)
            if head and len(tail) <= 60:
                # avoid dropping real title when separator is part of title only
                return head.strip()
    return text


def _location_from_title_text(value):
    # Evidence-based only: parse common board title pattern.
    text = _clean(value)
    if not text:
        return None
    m = re.search(r"\bhiring\s+.+?\s+in\s+(.+?)(?:\s*[|\-–—]|$)", text, re.I)
    if m:
        loc = _clean(m.group(1))
        if 2 <= len(loc) <= 120:
            return loc
    return None


def _salary_from_node(value):
    if isinstance(value, str):
        return _clean(value) or None
    if not isinstance(value, dict):
        return None

    amount = value.get("value")
    currency = value.get("currency")
    unit = value.get("unitText")
    if isinstance(amount, dict):
        low = amount.get("minValue")
        high = amount.get("maxValue")
        single = amount.get("value")
        currency = currency or amount.get("currency")
        unit = unit or amount.get("unitText")
        if low is not None and high is not None:
            number = f"{low} - {high}"
        elif single is not None:
            number = str(single)
        elif low is not None:
            number = f"from {low}"
        elif high is not None:
            number = f"up to {high}"
        else:
            number = ""
    elif amount is not None:
        number = str(amount)
    else:
        number = ""

    parts = []
    if number:
        parts.append(number)
    if currency:
        parts.append(str(currency))
    if unit:
        parts.append(f"per {str(unit).lower()}")
    return _clean(" ".join(parts)) or None


def _experience_from_node(node):
    value = node.get("experienceRequirements") or node.get("experienceRequirement")
    if isinstance(value, str):
        return _clean(value) or None
    if isinstance(value, dict):
        months = value.get("monthsOfExperience")
        try:
            if months is not None:
                years = round(float(months) / 12, 1)
                return f"{years:g}+ years of experience"
        except (TypeError, ValueError):
            pass
        return _first(value.get("description"), value.get("name"))
    return None


def _location_from_node(job_location):
    if not job_location:
        return None
    items = job_location if isinstance(job_location, list) else [job_location]
    found = []
    for item in items:
        if isinstance(item, str):
            value = _clean(item)
        elif isinstance(item, dict):
            address = item.get("address")
            value = _format_postal_address(address) if address else ""
            if not value:
                value = _clean(item.get("name") or "")
        else:
            value = ""
        if value:
            found.append(value)

    seen = set()
    unique = []
    for value in found:
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(value)
    return ", ".join(unique) or None


def _company_from_node(node):
    organization = node.get("hiringOrganization") or node.get("organization")
    if isinstance(organization, str):
        return _clean(organization) or None
    if isinstance(organization, dict):
        return _first(organization.get("name"), organization.get("legalName"))
    if isinstance(organization, list):
        for item in organization:
            if isinstance(item, str) and _clean(item):
                return _clean(item)
            if isinstance(item, dict):
                name = _first(item.get("name"), item.get("legalName"))
                if name:
                    return name
    return None


def _application_from_node(node):
    application = node.get("application")
    if isinstance(application, dict):
        instructions = application.get("applicationInstructions") or application.get("instructions")
        if isinstance(instructions, str) and _clean(instructions):
            return _clean(instructions)
        for key in ("url", "applicationUrl"):
            value = application.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    if isinstance(application, str) and application.strip():
        return _clean(application)
    for key in ("applicationUrl", "url"):
        value = node.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


_SKILL_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+.#/\- ]{0,48}[A-Za-z0-9+.#]$")


def _normalize_skill_token(value):
    text = _clean(value).strip("-•*|: ")
    if not text:
        return ""
    # split obvious run-ons like "Java Python SQL Docker AWS Kubernetes"
    if " " in text and not any(ch in text for ch in ",;/") and len(text.split()) > 4:
        # keep as-is here; caller may split
        return text
    # trim trailing punctuation
    text = re.sub(r"[\s,;:]+$", "", text).strip()
    return text


def _split_list(value):
    items = []
    if isinstance(value, list):
        raw = value
    elif isinstance(value, str):
        raw = [value]
    else:
        raw = []
    for entry in raw:
        if not isinstance(entry, str):
            text = _as_text(entry)
            if text:
                items.append(text)
            continue
        # split by common separators and bullets/newlines
        parts = re.split(r"[,;\n|/•]+", entry)
        for part in parts:
            part = _normalize_skill_token(part)
            if not part:
                continue
            # if a "skill" is actually a long sentence, keep only when short
            if len(part.split()) > 6:
                # allow common multiword skills like "machine learning", "project management"
                if len(part) > 40:
                    continue
            items.append(part)
    # second pass: split space-run-on tokens (e.g. "Java Python SQL Docker")
    expanded = []
    for item in items:
        words = item.split()
        if len(words) > 4 and all(_SKILL_TOKEN_RE.match(w) for w in words) and not any(w.lower() in {"and", "or", "with", "to"} for w in words):
            expanded.extend(words)
        else:
            expanded.append(item)
    # filter junk
    cleaned = []
    junk = {"requirements", "responsibilities", "skills", "skill", "required skills"}
    for item in expanded:
        v = _normalize_skill_token(item)
        if not v:
            continue
        if v.lower() in junk:
            continue
        if len(v) < 2 or len(v) > 50:
            continue
        cleaned.append(v)
    return cleaned


def _dedupe(values, limit=MAX_SKILLS):
    seen = set()
    out = []
    for value in values:
        clean = _clean(value)
        if not clean:
            continue
        key = clean.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(clean)
        if limit and len(out) >= limit:
            break
    return out


def _job_posting_nodes(soup):
    nodes = []
    for script in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        payload = script.string or script.get_text() or ""
        try:
            data = json.loads(payload)
        except (TypeError, ValueError):
            continue
        try:
            walker = _walk_jsonld(data)
        except Exception:
            continue
        for node in walker:
            node_type = node.get("@type")
            types = node_type if isinstance(node_type, list) else [node_type]
            type_text = " ".join(str(item) for item in types if item).lower()
            if "jobposting" in type_text:
                nodes.append(node)
    return nodes


def _meta(soup, **attrs):
    tag = soup.find("meta", attrs=attrs)
    if tag and tag.get("content"):
        return _clean(tag.get("content"))
    return ""


def _meta_any(soup, names):
    for name in names:
        value = _meta(soup, property=name) or _meta(soup, name=name)
        if value:
            return value
    return ""


def _label_value_from_lines(lines, labels):
    # Evidence-based: only return value when a known label is present.
    label_re = re.compile(
        r"^(?:" + "|".join(re.escape(label) for label in labels) + r")\s*[:\-]\s*(.+)$",
        re.I,
    )
    for line in lines:
        clean = _clean(line.lstrip("- ").strip())
        m = label_re.match(clean)
        if m:
            value = _clean(m.group(1))
            if value:
                return value
    return None


def _find_labeled_block(lines, labels, max_items=12):
    # Captures short list after a heading/label line like "Skills" / "Requirements:"
    label_set = {label.lower() for label in labels}
    section_headings = {
        "responsibilities", "qualifications", "benefits", "about", "description",
        "job description", "how to apply", "apply now", "requirements", "skills",
        "required skills", "key skills", "what you'll do", "what you will do",
    }
    out = []
    capture = False
    for line in lines:
        clean = _clean(line.lstrip("- ").strip())
        lower = clean.lower().rstrip(":")
        if lower in label_set:
            capture = True
            continue
        if capture:
            if not clean:
                if out:
                    break
                continue
            # stop when we hit another obvious section heading
            if lower in section_headings and lower not in label_set:
                break
            if len(clean) > 160:
                # paragraph: only keep if nothing collected yet
                if not out:
                    out.append(clean)
                break
            out.append(clean)
            if len(out) >= max_items:
                break
    return out


def extract_job_details(html, base_url):
    """Extract publicly visible job fields from an HTML page.

    Structured data (schema.org JobPosting) is preferred, with visible-page
    fallbacks. Returns ``None`` for any field that could not be determined.
    """
    soup = BeautifulSoup(html or b"", "html.parser")

    # Capture apply links before removing navigation/structural elements.
    apply_url = None
    for anchor in soup.find_all("a", href=True):
        href = (anchor.get("href") or "").strip()
        text = (anchor.get_text(" ", strip=True) or "").lower()
        if href and ("apply" in text or "apply" in href.lower()):
            apply_url = urljoin(base_url, href)
            break

    nodes = _job_posting_nodes(soup)
    node = nodes[0] if nodes else {}

    job_title = _first(node.get("title"), node.get("name"))
    company_name = _company_from_node(node)
    job_location = _location_from_node(node.get("jobLocation"))
    salary = _salary_from_node(node.get("baseSalary") or node.get("estimatedSalary"))
    experience = _experience_from_node(node)
    application_info = _application_from_node(node)
    description = _html_to_description(node.get("description"))

    structured_skills = []
    for key in ("skills", "qualifications", "responsibilities"):
        structured_skills.extend(_split_list(node.get(key)))

    # Visible-page fallbacks.
    og_title = _meta_any(soup, ("og:title", "twitter:title"))
    og_site = _meta(soup, property="og:site_name")
    og_description = _meta_any(soup, ("og:description", "twitter:description", "description"))
    meta_location = _meta_any(soup, ("job:location", "location", "geo.placename"))
    document_title = ""
    if soup.title and soup.title.get_text(strip=True):
        document_title = _clean(soup.title.get_text(" ", strip=True))

    for tag in soup(["script", "style", "noscript", "svg", "template", "header", "footer", "nav"]):
        tag.decompose()

    h1_texts = []
    for tag in soup.find_all(["h1", "h2"]):
        text = _clean(tag.get_text(" ", strip=True))
        if text and len(text) <= 200:
            h1_texts.append(text)
    h1_texts = _dedupe(h1_texts, 8)

    main = soup.find("main") or soup.find("article") or soup.body or soup
    lines = []
    for element in main.find_all(["h1", "h2", "h3", "h4", "li", "p", "td", "div", "span"]):
        text = _clean(element.get_text(" ", strip=True))
        if len(text) < 2 or len(text) > 500:
            continue
        if element.name == "li":
            text = "- " + text
        lines.append(text)
    seen = set()
    cleaned_lines = []
    for line in lines:
        key = line.lower()
        if key in seen:
            continue
        seen.add(key)
        cleaned_lines.append(line)
    page_text = "\n".join(cleaned_lines)[:MAX_DESCRIPTION_CHARS]

    if not job_title:
        job_title = _first(
            _strip_title_suffix(og_title),
            h1_texts[0] if h1_texts else "",
            _strip_title_suffix(document_title),
        )
    labeled_company = _label_value_from_lines(
        cleaned_lines, ["company", "company name", "employer", "hiring organization", "hiring company"]
    )
    if not company_name:
        company_name = labeled_company or _first(og_site)
    elif labeled_company and _clean(company_name).lower() in {"indeed", "linkedin", "naukri", "naukri.com", "glassdoor"}:
        company_name = labeled_company

    # Guard against bad extraction where title and company are identical.
    if company_name and job_title and _clean(company_name).lower() == _clean(job_title).lower():
        company_name = labeled_company or _first(og_site) or None
        if company_name and _clean(company_name).lower() == _clean(job_title).lower():
            company_name = None

    # Heuristic for common boards/careers pages: a short line near top after title that looks like company.
    if (not company_name or _clean(company_name).lower() in {"indeed", "linkedin", "naukri", "naukri.com", "glassdoor"}) and job_title:
        title_lower = _clean(job_title).lower()
        for line in cleaned_lines[:20]:
            candidate = _clean(line.lstrip("- ").strip())
            lower = candidate.lower()
            if not candidate or lower == title_lower:
                continue
            if lower in {"home", "jobs", "careers", "apply now", "apply", "key skills", "skills", "requirements", "responsibilities", "job description"}:
                continue
            if any(lower.startswith(p) for p in ("location:", "salary:", "experience:", "job description:", "skills:", "company:", "company name:", "key skills")):
                continue
            # company-like short line (not a sentence)
            if 2 <= len(candidate) <= 80 and "." not in candidate and len(candidate.split()) <= 8:
                # avoid location-like lines with country/city commas by preferring lines without digits
                if any(ch.isdigit() for ch in candidate):
                    continue
                # skip if looks like location-only common pattern
                if "," in candidate and len(candidate.split(",")) >= 2:
                    continue
                company_name = candidate
                break

    # Last-resort: infer company from Greenhouse/ATS URL host when visible.
    if not company_name:
        host = (urlparse(base_url).netloc or "").lower()
        if host.endswith("greenhouse.io"):
            parts = [p for p in (urlparse(base_url).path or "").split("/") if p]
            if parts:
                slug = parts[0].replace("-", " ").strip()
                if slug and slug.lower() not in {"jobs", "job", "embed"}:
                    company_name = slug.title()

    if not job_location:
        job_location = _label_value_from_lines(cleaned_lines, ["location", "job location", "work location", "city", "place", "office", "primary location"])
    if not job_location:
        job_location = _location_from_title_text(og_title) or _location_from_title_text(document_title)
    if not job_location:
        job_location = meta_location
    if not job_location:
        # Greenhouse/common visible pattern: a short "City, COUNTRY/State" line near title.
        title_lower = _clean(job_title).lower() if job_title else ""
        company_lower = _clean(company_name).lower() if company_name else ""
        for line in cleaned_lines[:40]:
            candidate = _clean(line.lstrip("- ").strip())
            lower = candidate.lower()
            if not candidate or lower == title_lower or lower == company_lower:
                continue
            if any(lower.startswith(p) for p in ("location:", "salary:", "experience:", "company:", "apply", "job description")):
                continue
            if len(candidate) > 80 or len(candidate.split()) > 8:
                continue
            # looks like a place: has comma, mostly letters/spaces, no sentence punctuation
            if "," in candidate and not re.search(r"[.!?:;]", candidate) and not re.search(r"\d", candidate):
                job_location = candidate
                break
    job_location = _normalize_location(job_location)

    if not salary:
        salary = _label_value_from_lines(cleaned_lines, ["salary", "pay", "compensation", "ctc", "stipend", "remuneration"])

    # Prefer the fullest readable description (JSON-LD or visible body), not a short meta fragment.
    structured_desc = description
    visible_desc = page_text
    meta_desc = _html_to_description(og_description) if og_description else ""
    candidates = []
    for val in (structured_desc, visible_desc):
        cleaned = _clean(val)
        if len(cleaned) >= 120:
            candidates.append(val)
    if candidates:
        # pick the richest/longest
        description = max(candidates, key=lambda v: len(_clean(v)))
    else:
        description = structured_desc or visible_desc or meta_desc or ""

    # Evidence-based skill / experience extraction from the visible text.
    source_text = "\n".join(part for part in (description, page_text) if part)
    requirements = extract_requirements_from_jd(source_text) if source_text else {}
    labeled_skills_raw = _find_labeled_block(cleaned_lines, ["skills", "required skills", "skill requirements", "key skills", "technical skills"])
    labeled_skills = []
    for item in labeled_skills_raw:
        labeled_skills.extend(_split_list(item))
    skills = _dedupe(
        list(requirements.get("technical_skills", []))
        + list(requirements.get("soft_skills", []))
        + _split_list(structured_skills)
        + labeled_skills
    )
    if not experience:
        experience = _label_value_from_lines(cleaned_lines, ["experience", "experience required", "experience requirement", "years of experience"])
    if not experience:
        experience_matches = extract_experience(source_text) if source_text else []
        if experience_matches:
            experience = "; ".join(experience_matches[:3])
    if not application_info:
        application_info = _label_value_from_lines(cleaned_lines, ["how to apply", "apply", "application", "apply at", "apply link", "apply url"])
    if not application_info:
        application_info = apply_url

    analysis_parts = []
    if job_title:
        analysis_parts.append(f"Job title: {job_title}")
    if company_name:
        analysis_parts.append(f"Company: {company_name}")
    if job_location:
        analysis_parts.append(f"Location: {job_location}")
    if salary:
        analysis_parts.append(f"Salary: {salary}")
    if experience:
        analysis_parts.append(f"Experience: {experience}")
    if skills:
        analysis_parts.append("Skills: " + ", ".join(skills))
    if description:
        analysis_parts.append(description)
    analysis_text = "\n\n".join(analysis_parts).strip()

    meaningful = " ".join(
        part for part in (description or "", page_text or "", job_title or "", company_name or "") if part
    )
    if len(_clean(meaningful)) < MIN_ANALYSIS_TEXT:
        raise JobExtractionError(
            "No readable job information found on that page. "
            "We could not read enough job details to analyze. "
            "Open the direct job posting in your browser, or paste the job description text instead."
        )

    return {
        "job_url": base_url,
        "final_url": base_url,
        "source_domain": urlparse(base_url).netloc.lower(),
        "job_title": job_title or None,
        "company_name": company_name or None,
        "job_location": job_location or None,
        "salary": salary or None,
        "experience": experience or None,
        "skills": skills,
        "application_info": application_info or None,
        "job_description": description or None,
        "analysis_text": analysis_text,
    }


def _extract_manual_label(text, labels):
    # Label-based extraction for manually pasted text (evidence-based only).
    # Prefer same-line "Label: value"; only use next line when it's clearly a value.
    lines = str(text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    label_set = {l.lower() for l in labels}
    for i, line in enumerate(lines):
        raw = line.strip()
        m = re.match(r"^([A-Za-z][A-Za-z /()]{1,40})\s*[:\-]\s*(.*)$", raw)
        if not m:
            continue
        label = m.group(1).strip().lower()
        if label not in label_set:
            continue
        value = _clean(m.group(2)).strip(" -:\t")
        if value:
            if 1 <= len(value) <= 220:
                return value
            continue
        # value on next non-empty line
        for j in range(i + 1, min(i + 3, len(lines))):
            nxt = _clean(lines[j]).strip(" -:\t")
            if not nxt:
                continue
            if re.match(r"^[A-Za-z][A-Za-z /()]{1,40}\s*[:\-]", lines[j].strip()):
                break
            if len(nxt) <= 220:
                return nxt
            break
    # conservative inline fallback (single line)
    for label in labels:
        m = re.search(rf"(?im)^\s*{re.escape(label)}\s*[:\-]\s*([^\n\r]{{1,160}})\s*$", text or "")
        if m:
            value = _clean(m.group(1)).strip(" -:\t")
            if value:
                return value
    return None


def extract_job_details_from_text(text):
    """Extract job fields from manually pasted text.

    Evidence-based only: returns None for fields not clearly present.
    Never invents missing details.
    """
    raw = str(text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not raw:
        return {
            "job_url": "(manual description)",
            "final_url": "",
            "source_domain": "",
            "job_title": None,
            "company_name": None,
            "job_location": None,
            "salary": None,
            "experience": None,
            "skills": [],
            "application_info": None,
            "job_description": "",
            "analysis_text": "",
        }

    cleaned_lines = [ln.strip() for ln in raw.split("\n") if ln.strip()]

    job_title = _extract_manual_label(raw, ["job title", "position", "role", "title"])
    company_name = _extract_manual_label(raw, ["company", "company name", "employer", "organization", "organisation"])
    job_location = _extract_manual_label(raw, ["location", "job location", "work location", "city", "place", "office"])
    salary = _extract_manual_label(raw, ["salary", "pay", "compensation", "ctc", "stipend", "remuneration", "package"])
    experience = _extract_manual_label(raw, ["experience", "experience required", "years of experience", "experience level"])
    application_info = _extract_manual_label(raw, ["how to apply", "application details", "apply", "application", "apply at", "apply link", "apply url", "contact email", "contact", "email"])

    if not job_title and cleaned_lines:
        first = _clean(cleaned_lines[0]).lstrip("-#* ").strip()
        if 2 <= len(first) <= 100 and len(first.split()) <= 12 and not first.lower().startswith(("we are", "job description", "about")):
            if ":" not in first.lower() or first.lower().split(":", 1)[0] not in {"company", "location", "salary", "experience"}:
                job_title = first
    if not company_name:
        m = re.search(r"\b(?:at|with|for)\s+([A-Z][A-Za-z0-9&.,'()\- ]{2,80}?)(?:\s+in\s+|\s+located\s+in\s+|[\n\r]|$)", raw)
        if m:
            cand = _clean(m.group(1)).strip(" -,.")
            if cand and cand.lower() not in {"a", "an", "the"} and len(cand.split()) <= 8:
                company_name = cand

    if not job_location:
        m = re.search(r"\b(Remote(?:\s*[-/]\s*[A-Za-z ]+)?|Hybrid(?:\s*[-/]\s*[A-Za-z ]+)?|On[- ]site(?:\s*[-/]\s*[A-Za-z ]+)?|[A-Z][A-Za-z.\-]+(?:\s+[A-Z][A-Za-z.\-]+){0,3},\s*[A-Z][A-Za-z.\-]+(?:\s+[A-Z][A-Za-z.\-]+){0,3})\b", raw)
        if m:
            job_location = _normalize_location(m.group(1))
    job_location = _normalize_location(job_location)

    source_text = raw
    requirements = extract_requirements_from_jd(source_text) if source_text else {}
    labeled_skills_raw = _find_labeled_block(cleaned_lines, ["skills", "required skills", "skill requirements", "key skills", "technical skills"])
    labeled_skills = []
    for item in labeled_skills_raw:
        labeled_skills.extend(_split_list(item))
    skills_label_value = _extract_manual_label(raw, ["skills", "required skills", "skill requirements", "key skills", "technical skills"])
    if skills_label_value:
        labeled_skills.extend(_split_list(skills_label_value))
    skills = _dedupe(
        list(requirements.get("technical_skills", []))
        + list(requirements.get("soft_skills", []))
        + labeled_skills
    )

    if not experience:
        experience_matches = extract_experience(source_text) if source_text else []
        if experience_matches:
            experience = "; ".join(experience_matches[:3])

    if not salary:
        m = re.search(r"((?:Rs\.?|INR|USD|EUR|GBP|\$|₹|€|£)\s*\d[\d,]*(?:\.\d+)?(?:\s*(?:-|to|–)\s*(?:Rs\.?|INR|USD|EUR|GBP|\$|₹|€|£)?\s*\d[\d,]*(?:\.\d+)?)?(?:\s*(?:per|/)\s*(?:year|yr|month|mo|hour|hr|annum|pa))?(?:\s*(?:LPA|CTC))?)", raw, re.I)
        if m:
            salary = _clean(m.group(1))

    if not application_info:
        m = re.search(r"(https?://[^\s)]+)", raw, re.I)
        if m:
            application_info = m.group(1).rstrip('.,;')
        else:
            m = re.search(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", raw, re.I)
            if m:
                application_info = m.group(0)

    description = raw
    analysis_parts = []
    if job_title:
        analysis_parts.append(f"Job title: {job_title}")
    if company_name:
        analysis_parts.append(f"Company: {company_name}")
    if job_location:
        analysis_parts.append(f"Location: {job_location}")
    if salary:
        analysis_parts.append(f"Salary: {salary}")
    if experience:
        analysis_parts.append(f"Experience: {experience}")
    if skills:
        analysis_parts.append("Skills: " + ", ".join(skills[:MAX_SKILLS]))
    if application_info:
        analysis_parts.append(f"Application: {application_info}")
    analysis_parts.append(description)
    analysis_text = "\n\n".join([p for p in analysis_parts if p]).strip()

    return {
        "job_url": "(manual description)",
        "final_url": "",
        "source_domain": "",
        "job_title": job_title or None,
        "company_name": company_name or None,
        "job_location": _normalize_location(job_location) or None,
        "salary": salary or None,
        "experience": experience or None,
        "skills": skills[:MAX_SKILLS],
        "application_info": application_info or None,
        "job_description": description or None,
        "analysis_text": analysis_text or raw,
    }


def fetch_and_extract_job(url):
    """Fetch a public job URL safely and extract its job details.

    Network access and redirect handling are delegated to the hardened
    :func:`company_verifier.fetch_page` pipeline.
    """
    page = fetch_page(url)
    details = extract_job_details(page.get("html", b""), page.get("url") or url)
    details["final_url"] = page.get("url") or url
    details["source_domain"] = urlparse(details["final_url"]).netloc.lower()
    details["status_code"] = page.get("status_code")
    details["truncated"] = bool(page.get("truncated"))
    details["fetched_at"] = page.get("checked_at")
    return details
