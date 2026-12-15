import ipaddress
import json
import os
import re
import socket
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit, quote, urlencode
import requests
from bs4 import BeautifulSoup
STATUS_VERIFIED = "Verified"
STATUS_PARTIALLY = "Partially Verified"
STATUS_UNVERIFIED = "Unverified"
STATUS_UNABLE = "Unable to Verify"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
REQUEST_TIMEOUT = (5, 12)
MAX_REDIRECTS = 5
class VerificationError(Exception):
    pass
class UnsafeURLError(VerificationError):
    pass
class FetchError(VerificationError):
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code
def normalize_url(url):
    if not isinstance(url, str) or not url.strip():
        raise UnsafeURLError("A valid website URL is required.")
    url = url.strip()
    if any(ch.isspace() for ch in url):
        raise UnsafeURLError("Invalid website URL.")
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(//)?", url)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        has_slashes = bool(scheme_match.group(2))
        if scheme in ("http", "https"):
            pass
        elif has_slashes or scheme in (
            "file", "javascript", "data", "mailto", "ftp", "ftps", "ws", "wss", "blob"
        ):
            raise UnsafeURLError("Only HTTP and HTTPS URLs are allowed.")
        else:
            url = "https://" + url
    else:
        url = "https://" + url
    try:
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https"):
            raise UnsafeURLError("Only HTTP and HTTPS URLs are allowed.")
        if not parts.hostname or parts.username or parts.password:
            raise UnsafeURLError("Invalid URL or embedded credentials.")
        if parts.port not in (None, 80, 443):
            raise UnsafeURLError("Non-standard ports are not allowed.")
        host = parts.hostname.lower().rstrip(".")
        if not host or any(ch.isspace() for ch in host):
            raise UnsafeURLError("Invalid website URL.")
        if not re.fullmatch(r"[a-z0-9.-]+|\[[0-9a-f:]+\]", host):
            raise UnsafeURLError("Invalid website URL.")
        if "." not in host and ":" not in host and host != "localhost":
            raise UnsafeURLError("Invalid website URL.")
        return urlunsplit((
            parts.scheme.lower(),
            host if ":" not in host else f"[{host}]",
            parts.path or "/",
            parts.query,
            ""
        ))
    except (ValueError, UnicodeError) as exc:
        if isinstance(exc, UnsafeURLError):
            raise
        raise UnsafeURLError("Invalid website URL.") from exc
def _check_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise UnsafeURLError("Invalid IP address.")
    if isinstance(ip, ipaddress.IPv6Address):
        nat64 = ipaddress.IPv6Network("64:ff9b::/96")
        if ip in nat64:
            embedded = ipaddress.IPv4Address(int(ip) & 0xffffffff)
            if not embedded.is_global:
                raise UnsafeURLError("Private or reserved destination blocked.")
    if not ip.is_global:
        raise UnsafeURLError("Private or reserved destination blocked.")
    return True
def validate_public_url(url):
    url = normalize_url(url)
    parts = urlsplit(url)
    host = parts.hostname.lower().rstrip(".")
    if host in ("localhost",) or host.endswith(
        (".localhost", ".local", ".internal", ".test", ".invalid")
    ):
        raise UnsafeURLError("Local or internal destinations are blocked.")
    try:
        ipaddress.ip_address(host)
        _check_ip(host)
    except ValueError:
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            raise UnsafeURLError("Invalid IP address.")
    return url
def _raw_get(url):
    url = validate_public_url(url)
    try:
        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT,
            stream=True,
            allow_redirects=False,
            headers={"User-Agent": "JobShieldAI/1.0"}
        )
        return response
    except requests.RequestException as exc:
        raise FetchError(f"Website request failed: {exc}") from exc
def fetch_page(url):
    current = validate_public_url(normalize_url(url))
    for redirect_count in range(MAX_REDIRECTS + 1):
        try:
            response = _raw_get(current)
        except requests.RequestException as exc:
            raise FetchError(f"Website request failed: {exc}") from exc
        try:
            status = response.status_code
            if status in (301, 302, 303, 307, 308):
                location = response.headers.get("Location")
                if not location:
                    raise FetchError("Redirect has no destination.", status)
                if redirect_count >= MAX_REDIRECTS:
                    raise FetchError("Too many redirects.", status)
                next_url = validate_public_url(urljoin(current, location))
                current = next_url
                continue
            if status >= 400:
                raise FetchError(
                    f"Website returned HTTP {status}.", status
                )
            chunks = []
            total = 0
            for chunk in response.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_RESPONSE_BYTES:
                    raise FetchError("Website response is too large.")
                chunks.append(chunk)
            body = b"".join(chunks)
            content_type = response.headers.get("Content-Type", "")
            return {
                "url": getattr(response, "url", "") or current,
                "status_code": status,
                "html": body,
                "truncated": False,
                "content_type": content_type,
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        finally:
            response.close()
    raise FetchError("Unable to complete website request.")
def _check_hostname_dns(host):
    try:
        addresses = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise FetchError(f"DNS lookup failed: {exc}") from exc

    for item in addresses:
        address = item[4][0]
        _check_ip(address)


def _walk_jsonld(data):
    results = []

    if isinstance(data, list):
        for item in data:
            results.extend(_walk_jsonld(item))

    elif isinstance(data, dict):
        results.append(data)

        graph = data.get("@graph")
        if graph:
            results.extend(_walk_jsonld(graph))

        for key in ("mainEntity", "itemListElement"):
            if key in data:
                results.extend(_walk_jsonld(data[key]))

    return results


def _format_postal_address(address):
    if isinstance(address, str):
        return address.strip() or None

    if not isinstance(address, dict):
        return None

    fields = [
        address.get("streetAddress"),
        address.get("addressLocality"),
        address.get("addressRegion"),
        address.get("postalCode"),
        address.get("addressCountry"),
    ]

    result = ", ".join(
        str(value).strip()
        for value in fields
        if value and str(value).strip()
    )

    return result or None


def _extract_jsonld(soup):
    results = []

    for script in soup.find_all(
        "script", type="application/ld+json"
    ):
        try:
            data = json.loads(script.string or script.get_text())
            results.extend(_walk_jsonld(data))
        except (ValueError, TypeError):
            continue

    return results


def _is_placeholder_phone(phone):
    if not phone:
        return True

    raw = str(phone).strip()
    digits = re.sub(r"\D", "", raw)

    # Reject too-short/too-long digit sequences (not a plausible public phone number).
    if len(digits) < 7 or len(digits) > 15:
        return True

    # Common placeholder/test numbers.
    if re.fullmatch(r"1?\d{3}555\d{4}", digits):
        return True
    if len(set(digits)) == 1:
        return True

    # Reject malformed separators/patterns like "3479349-7421" (single long block split oddly)
    # or numbers with too few separator groups for their length.
    if re.search(r"[A-Za-z]", raw):
        return True
    # Disallow runs that look like IDs: 7+ digits, separator, 4 digits with no area grouping.
    if re.fullmatch(r"\d{6,8}[-.\s]\d{3,5}", raw):
        # Could be a local extension-like fragment; only accept if formatted as a normal grouped number.
        parts = re.split(r"[-.\s]+", raw)
        if len(parts) == 2 and len(parts[0]) >= 6 and len(parts[1]) <= 4:
            return True
    # Require at least one plausible grouping cue for long numbers (space, parens, dash, or leading +).
    if len(digits) >= 10 and not (raw.startswith("+") or "(" in raw or re.search(r"[\s.\-]", raw)):
        return True
    # Reject strings containing long digit runs broken into an implausible pattern.
    groups = [g for g in re.split(r"\D+", raw) if g]
    if len(groups) == 1 and len(digits) > 10:
        return True
    if any(len(g) > 5 for g in groups[:-1]) and len(groups) <= 2 and len(digits) >= 10:
        # e.g. 3479349-7421
        return True
    return False


def _is_plausible_public_phone(phone, context=""):
    if _is_placeholder_phone(phone):
        return False
    raw = str(phone).strip()
    digits = re.sub(r"\D", "", raw)
    ctx = str(context or "").lower()

    # Must have realistic length.
    if len(digits) < 10 or len(digits) > 15:
        return False

    # If context suggests it's not a contact number, reject.
    bad_context = ("fax", "invoice", "order", "tracking", "sku", "item", "id ", " ref", "reference", "account", "zip")
    if any(marker in ctx for marker in bad_context):
        # allow explicit phone/fax labels? fax is not a company contact number we should present as phone.
        if "fax" in ctx or not any(k in ctx for k in ("phone", "tel", "call", "contact", "support")):
            return False

    # Prefer numbers with country code or standard grouping.
    has_plus = raw.startswith("+")
    groups = [g for g in re.split(r"\D+", raw) if g]
    looks_grouped = has_plus or "(" in raw or len(groups) >= 3 or (len(groups) == 2 and 2 <= len(groups[-1]) <= 4 and 3 <= len(groups[0]) <= 4)
    if not looks_grouped:
        # allow plain 10/11 digit NANP-like with spaces/dashes already filtered above
        return False

    # Avoid obvious year/ID-like values in context.
    if re.search(r"\b(19|20)\d{2}\b", raw):
        return False
    return True


def _domain_matches_name(domain, company_name):
    tokens = company_core_tokens(company_name)
    host = registrable_domain(domain)

    return bool(tokens) and any(
        token in host.split(".")[0].lower()
        for token in tokens
    )


def company_core_tokens(name):
    ignored = {
        "the", "inc", "incorporated", "corp", "corporation",
        "company", "co", "limited", "ltd", "pvt", "private",
        "llc", "plc", "group"
    }

    words = re.findall(r"[a-z0-9]+", str(name).lower())

    return [
        word for word in words
        if word not in ignored
    ]


def registrable_domain(url):
    host = urlsplit(
        url if "://" in str(url) else "https://" + str(url)
    ).hostname or str(url)

    host = host.lower().strip(".")

    parts = host.split(".")

    if len(parts) >= 3 and parts[-2] in {
        "co", "com", "org", "gov", "net"
    } and len(parts[-1]) == 2:
        return ".".join(parts[-3:])

    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _domain_identity(company_name, website_url):
    domain = registrable_domain(website_url)
    aligned = _domain_matches_name(domain, company_name)

    return {
        "domain": domain,
        "name_alignment": "aligned" if aligned else "not_aligned",
        "detail": (
            "Domain name alignment is a signal only; "
            "it is not proof and does not independently confirm company ownership."
        )
    }


def _is_safe_source_url(url):
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        return validate_public_url(normalize_url(url))
    except (UnsafeURLError, VerificationError, ValueError):
        return None


def _is_placeholder_address(value):
    if value is None:
        return True
    if not isinstance(value, str):
        value = str(value)
    value = value.strip()
    if not value:
        return True
    if value.lower() in {"n/a", "na", "unknown", "none", "null", "not available"}:
        return True
    compact = re.sub(r"\s+", "", value)
    if re.fullmatch(r"\d{1,3}", compact):
        return True
    return False


def _is_safe_google_maps_url(url):
    if not isinstance(url, str) or not url.strip():
        return False
    try:
        parts = urlsplit(url)
    except (ValueError, UnicodeError):
        return False
    if parts.scheme.lower() != "https":
        return False
    host = (parts.hostname or "").lower().rstrip(".")
    if host != "www.google.com":
        return False
    if parts.username or parts.password or parts.port not in (None, 443):
        return False
    path = parts.path or ""
    if path == "/maps/search/":
        return True
    if path == "/maps" and "output=embed" in (parts.query or ""):
        return True
    return False


def build_google_maps_search_url(address):
    if _is_placeholder_address(address):
        return None
    query = " ".join(str(address).strip().split())
    url = "https://www.google.com/maps/search/?" + urlencode([("api", "1"), ("query", query)])
    return url if _is_safe_google_maps_url(url) else None


def build_google_maps_preview_url(address):
    if _is_placeholder_address(address):
        return None
    query = " ".join(str(address).strip().split())
    url = "https://www.google.com/maps?" + urlencode({"q": query, "output": "embed"})
    return url if _is_safe_google_maps_url(url) else None


def _extract_office_type(text, address=None):
    hay = f"{text or ''} {address or ''}".lower()
    if "registered office" in hay:
        return "Registered Office"
    if "corporate office" in hay:
        return "Corporate Office"
    if "corporate headquarters" in hay or "headquarters" in hay:
        return "Corporate Headquarters"
    if "head office" in hay:
        return "Head Office"
    if "principal office" in hay:
        return "Principal Office"
    return "Office"


def _is_pdf_source(url=None, content_type=None):
    ct = str(content_type or "").lower()
    if "application/pdf" in ct:
        return True
    try:
        path = (urlsplit(str(url or "")).path or "").lower()
    except Exception:
        path = str(url or "").lower()
    return path.endswith(".pdf")


def _classify_source_type(url, title=None, content_type=None):
    try:
        parts = urlsplit(normalize_url(url))
    except Exception:
        return "unknown_public_source"
    host = (parts.hostname or "").lower()
    path = (parts.path or "/").lower()
    hay = f"{host} {path} {(title or '').lower()}"
    is_pdf = _is_pdf_source(url=url, content_type=content_type)
    if "annual" in hay and ("report" in hay or "return" in hay or "10-k" in hay or "20-f" in hay):
        return "official_pdf_document" if is_pdf else "annual_report"
    if any(x in hay for x in ("/investor", "investor-relations", "investors." , "ir.")):
        return "official_pdf_document" if is_pdf else "investor_relations"
    if any(x in hay for x in ("sec.gov", "/filing", "companies house", "registrar", "mca.gov", "regulatory", "exchange")):
        return "regulatory_filing"
    if "/contact" in hay:
        return "official_pdf_document" if is_pdf else "contact_page"
    if "/about" in hay:
        return "official_pdf_document" if is_pdf else "about_page"
    if host.endswith(('.gov', '.gov.uk', '.gov.in')):
        return "regulatory_filing"
    if is_pdf:
        return "official_pdf_document"
    return "public_web_source"


def _collect_location_items(result):
    result = result or {}
    items = []
    contact_details = result.get("contact_details") or {}
    for item in contact_details.get("addresses") or []:
        if not isinstance(item, dict):
            continue
        value = item.get("value")
        if _is_placeholder_address(value):
            continue
        sources = item.get("sources") or []
        safe_source = None
        for src in sources:
            safe_source = _is_safe_source_url(src)
            if safe_source:
                break
        origin = str(item.get("origin") or "").lower()
        evidence_text = str(item.get("evidence_text") or item.get("context") or "")
        items.append({
            "value": " ".join(str(value).strip().split()),
            "source": safe_source,
            "structured": "structured" in origin,
            "has_source": safe_source is not None,
            "office_type": item.get("office_type") or _extract_office_type(evidence_text, value),
            "evidence_text": (str(evidence_text).strip()[:300] if evidence_text else None),
            "evidence_origin": item.get("origin"),
            "verification": item.get("verification", "unverified"),
        })

    # Legacy fallback: only when supported by address evidence in checks.
    check_source = None
    for check in result.get("checks") or []:
        if not isinstance(check, dict):
            continue
        if check.get("label") == "Company address" and check.get("result") == "found":
            check_source = _is_safe_source_url(check.get("source"))
            if check_source:
                break
    if check_source:
        contact_info = result.get("contact_info") or {}
        for addr in contact_info.get("addresses") or []:
            if _is_placeholder_address(addr):
                continue
            val = " ".join(str(addr).strip().split())
            items.append({
                "value": val,
                "source": check_source,
                "structured": False,
                "has_source": True,
                "office_type": _extract_office_type("", val),
            })
    # keep only evidence-backed items (contact_details entries are evidence; legacy requires check_source)
    items = [i for i in items if not _is_placeholder_address(i.get("value"))]
    # dedupe by address
    seen = set()
    out = []
    for item in items:
        key = item["value"].lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    # prefer structured then registered office
    out.sort(key=lambda i: (0 if i.get("structured") else 1, 0 if "registered" in str(i.get("office_type","")).lower() else 1))
    return out


def build_location_reference(result):
    result = result or {}
    note = (
        "Google Maps link is provided for convenience only and is not "
        "independent proof of the company's identity or address."
    )
    unavailable = {
        "available": False,
        "address": None,
        "source": None,
        "display": "Company location not available",
        "maps_url": None,
        "preview_url": None,
        "note": note,
        "status_detail": "Company location could not be confirmed from accessible evidence.",
        "locations": [],
    }

    items = _collect_location_items(result)
    if not items:
        return unavailable

    locations = []
    for item in items:
        maps_url = build_google_maps_search_url(item["value"])
        preview_url = build_google_maps_preview_url(item["value"])
        location = {
            "address": item["value"],
            "source": item["source"],
            "office_type": item.get("office_type") or "Office",
            "maps_url": maps_url,
            "preview_url": preview_url,
            "evidence_backed": True,
            "verification": item.get("verification", "unverified"),
        }
        if item.get("evidence_text"):
            location["evidence_text"] = item.get("evidence_text")
        if item.get("evidence_origin"):
            location["evidence_origin"] = item.get("evidence_origin")
        locations.append(location)

    primary = locations[0]
    return {
        "available": True,
        "address": primary["address"],
        "source": primary["source"],
        "display": primary["address"],
        "maps_url": primary["maps_url"],
        "preview_url": primary["preview_url"],
        "note": note,
        "status_detail": "Address shown only from evidence-backed official/company-page sources.",
        "locations": locations,
    }


def parse_page(page_data_or_html, source_url=None):
    if isinstance(page_data_or_html, dict):
        page_data = page_data_or_html
        html = page_data.get("html", b"")
        source_url = page_data.get("url")
    else:
        html = page_data_or_html

    if isinstance(html, bytes):
        html = html.decode("utf-8", errors="replace")

    soup = BeautifulSoup(html, "html.parser")

    title = (
        soup.title.get_text(" ", strip=True)
        if soup.title else None
    )

    description_tag = soup.find(
        "meta",
        attrs={"name": re.compile("^description$", re.I)}
    )

    description = (
        description_tag.get("content", "").strip()
        if description_tag else None
    )

    text = soup.get_text(" ", strip=True)

    emails = list(dict.fromkeys(
        re.findall(
            r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}",
            html,
            re.I
        )
    ))

    # Extract phones with nearby context; reject malformed/ID-like numbers and avoid
    # treating careers-page fragments as official corporate contact numbers.
    phones_raw = []
    for m in re.finditer(r"(?<!\w)(\+?[\d][\d\s().-]{7,}\d)(?!\w)", text):
        candidate = m.group(1).strip()
        start = max(0, m.start() - 40)
        end = min(len(text), m.end() + 40)
        context = text[start:end]
        if _is_plausible_public_phone(candidate, context=context):
            phones_raw.append(candidate)
    phones = list(dict.fromkeys(phones_raw))

    source_is_careers = _looks_like_careers(source_url or "")
    # Careers pages are not treated as official corporate contact sources automatically.
    # Keep only explicitly labeled contact numbers if any were found there.
    if source_is_careers:
        filtered = []
        for m in re.finditer(r"(?<!\w)(\+?[\d][\d\s().-]{7,}\d)(?!\w)", text):
            candidate = m.group(1).strip()
            if candidate not in phones:
                continue
            start = max(0, m.start() - 80)
            end = min(len(text), m.end() + 80)
            context = text[start:end].lower()
            label_match = re.search(r"\b(phone|tel|telephone|contact|support|call us)\b\s*[:\-]?", context)
            if label_match:
                filtered.append(candidate)
        phones = list(dict.fromkeys(filtered))

    jsonld = _extract_jsonld(soup)

    addresses = []

    for item in jsonld:
        address = _format_postal_address(
            item.get("address")
        )

        if address:
            addresses.append({
                "value": address,
                "source": source_url,
                "origin": "structured_data"
            })

    for tag in soup.find_all("address"):
        value = tag.get_text(" ", strip=True)
        if value and not _is_placeholder_address(value):
            addresses.append({
                "value": value,
                "source": source_url,
                "origin": "address element"
            })

    # Extract labeled office addresses from visible text (same-page evidence only).
    text_lines = [ln.strip() for ln in re.split(r"[\n\r]+", soup.get_text("\n", strip=True)) if ln.strip()]
    for line in text_lines:
        m = re.search(r"\b(Registered Office|Corporate Office|Corporate Headquarters|Head Office|Headquarters)\b\s*[:\-]\s*(.+)", line, re.I)
        if not m:
            continue
        addr = m.group(2).strip()
        addr = re.sub(r"\s+", " ", addr)
        if not addr or _is_placeholder_address(addr) or len(addr) < 10:
            continue
        addresses.append({
            "value": addr,
            "source": source_url,
            "origin": "official_page_text",
            "office_type": m.group(1).strip().title(),
            "evidence_text": line[:300],
        })

    # dedupe addresses by normalized value
    seen_addr = set()
    deduped_addresses = []
    for item in addresses:
        key = " ".join(str(item.get("value") or "").split()).lower()
        if not key or key in seen_addr:
            continue
        seen_addr.add(key)
        deduped_addresses.append(item)
    addresses = deduped_addresses

    contact_details = {
        "emails": [
            {
                "value": email,
                "sources": [source_url] if source_url else [],
                "verification": "unverified",
            }
            for email in emails
        ],
        "phones": [
            {
                "value": phone,
                "sources": [source_url] if source_url else [],
                "verification": "unverified",
                **({"note": "Careers page number; not treated as official corporate contact."} if _looks_like_careers(source_url or "") else {}),
            }
            for phone in phones
        ],
        "addresses": [
            {
                **{
                    "value": item.get("value"),
                    "sources": [item.get("source")] if item.get("source") else ([source_url] if source_url else []),
                    "origin": item.get("origin"),
                    "verification": "unverified",
                },
                **({"office_type": item.get("office_type")} if item.get("office_type") else {}),
                **({"evidence_text": item.get("evidence_text")} if item.get("evidence_text") else {}),
            }
            for item in addresses
            if isinstance(item, dict) and item.get("value")
        ],
    }

    headings = [
        tag.get_text(" ", strip=True)
        for tag in soup.find_all(["h1", "h2"])
        if tag.get_text(" ", strip=True)
    ]

    return {
        "title": title,
        "headings": headings,
        "description": description,
        "text": text,
        "emails": emails,
        "phones": phones,
        "addresses": addresses,
        "jsonld": jsonld,
        "source_url": source_url,
        "contact_details": contact_details,
    }


def _looks_like_careers(url):
    parts = urlsplit(url)
    host = parts.hostname or ""
    path = parts.path.lower()

    return (
        host.startswith(("careers.", "jobs."))
        or any(
            word in path
            for word in (
                "career",
                "careers",
                "jobs",
                "job-openings"
            )
        )
    )


def find_careers_links(page_data_or_links, base_url=None):
    if isinstance(page_data_or_links, dict):
        page_data = page_data_or_links
        html = page_data.get("html", b"")

        if isinstance(html, bytes):
            html = html.decode("utf-8", errors="replace")

        soup = BeautifulSoup(html, "html.parser")
        base_url = page_data.get("url", "")
        candidates = []

        for anchor in soup.find_all("a", href=True):
            href = urljoin(base_url, anchor["href"])
            label = anchor.get_text(" ", strip=True).lower()

            if not (
                _looks_like_careers(href)
                or any(
                    word in label
                    for word in (
                        "career",
                        "careers",
                        "job openings",
                        "open positions"
                    )
                )
            ):
                continue

            candidates.append(href)
    else:
        links = page_data_or_links or []
        base = base_url or ""
        candidates = []

        for link in links:
            href_value = None
            label = ""

            if isinstance(link, str):
                href_value = link
            elif isinstance(link, dict):
                href_value = link.get("href") or link.get("url")
                label = str(
                    link.get("text")
                    or link.get("label")
                    or ""
                ).strip().lower()

            if not isinstance(href_value, str) or not href_value.strip():
                continue

            href = urljoin(base, href_value)
            host = (urlsplit(href).hostname or "").lower()
            known_ats = any(
                ats in host
                for ats in (
                    "jobs.lever.co",
                    "boards.greenhouse.io",
                    "jobs.ashbyhq.com",
                )
            )

            if (
                _looks_like_careers(href)
                or known_ats
                or any(
                    word in label
                    for word in (
                        "career",
                        "careers",
                        "job openings",
                        "open positions"
                    )
                )
            ):
                candidates.append(href)

    base_domain = registrable_domain(base_url or "")
    same_site_links = []
    ats_links = []

    for href in candidates:
        try:
            href = validate_public_url(href)
        except UnsafeURLError:
            continue

        host = urlsplit(href).hostname or ""
        same_site = registrable_domain(host) == base_domain

        known_ats = any(
            ats in host
            for ats in (
                "jobs.lever.co",
                "boards.greenhouse.io",
                "jobs.ashbyhq.com",
            )
        )

        if same_site:
            same_site_links.append(href)
        elif known_ats:
            ats_links.append(href)

    return list(dict.fromkeys(same_site_links + ats_links))


def _careers_fallback_urls(url):
    parts = urlsplit(normalize_url(url))
    domain = registrable_domain(url)

    return [
        f"{parts.scheme}://careers.{domain}/",
        f"{parts.scheme}://jobs.{domain}/",
        f"{parts.scheme}://{domain}/careers",
    ]


def _trusted_address_source_urls(base_url, page_data=None, independent_evidence=None, limit=6):
    # Return safe same-domain trusted URLs for address discovery (investor/contact/about/annual report).
    try:
        base = validate_public_url(normalize_url(base_url))
    except Exception:
        return []
    parts = urlsplit(base)
    domain = registrable_domain(base)
    scheme = parts.scheme or "https"
    candidates = [
        f"{scheme}://{parts.hostname}/contact",
        f"{scheme}://{parts.hostname}/contact-us",
        f"{scheme}://{parts.hostname}/about",
        f"{scheme}://{parts.hostname}/about-us",
        f"{scheme}://{parts.hostname}/investors",
        f"{scheme}://{parts.hostname}/investor-relations",
        f"{scheme}://{parts.hostname}/investors/faqs",
        f"{scheme}://{parts.hostname}/investors/faq",
        f"{scheme}://{domain}/contact",
        f"{scheme}://{domain}/investors",
    ]

    def _is_trusted_address_path(url):
        try:
            p = urlsplit(url)
        except Exception:
            return False
        host = (p.hostname or "").lower()
        path = (p.path or "/").lower()
        if registrable_domain(host) != domain:
            return False
        trusted_markers = (
            "/investor", "/annual-report", "/annual_report", "/annualreport",
            "/financial", "/corporate-governance", "/governance",
            "/contact", "/about", "/faq",
        )
        return any(m in path for m in trusted_markers) or path in ("", "/")

    # Discover links from an already-fetched page (same-domain only).
    if isinstance(page_data, dict):
        html = page_data.get("html", b"")
        if isinstance(html, bytes):
            html = html.decode("utf-8", errors="replace")
        try:
            soup = BeautifulSoup(html, "html.parser")
            base_page_url = page_data.get("url") or base
            for a in soup.find_all("a", href=True):
                href = urljoin(base_page_url, a.get("href", ""))
                label = (a.get_text(" ", strip=True) or "").lower()
                href_lower = href.lower()
                if any(k in href_lower for k in ("investor", "annual-report", "annual_report", "contact", "about", "faq", "governance")) \
                   or any(k in label for k in ("investor", "annual report", "contact", "about", "faq", "governance")):
                    candidates.append(href)
        except Exception:
            pass

    # Use grounding metadata source URLs only when they are same-domain trusted pages.
    if isinstance(independent_evidence, dict):
        for chunk in ((independent_evidence.get("grounding_metadata") or {}).get("grounding_chunks") or []):
            uri = chunk.get("uri") if isinstance(chunk, dict) else None
            if isinstance(uri, str) and uri.strip():
                candidates.append(uri)
        for m in independent_evidence.get("matches") or []:
            if not isinstance(m, dict):
                continue
            uri = m.get("url")
            origin = ((m.get("source_metadata") or {}).get("origin") if isinstance(m.get("source_metadata"), dict) else None)
            # Only accept actual grounding chunk sources, not AI summary text.
            if origin == "google_search_grounding_chunk" and isinstance(uri, str) and uri.strip():
                candidates.append(uri)

    out = []
    seen = set()
    for url in candidates:
        try:
            safe = validate_public_url(normalize_url(url))
        except Exception:
            continue
        if not _is_trusted_address_path(safe):
            continue
        key = safe.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(safe)
        if len(out) >= limit:
            break
    return out


def _company_identity_confidence(company_name, url, info, title=None):
    matched, matched_names, conflicts = _identity_match(company_name, url, info or {})
    title = title or ((info or {}).get("title") or "")
    title_norm = _normalize_name(title)
    company_norm = _normalize_name(company_name)
    strong_title = bool(company_norm and title_norm and (company_norm in title_norm or title_norm in company_norm))
    if matched and (strong_title or len(matched_names) >= 1):
        conf = "medium"
        if strong_title:
            conf = "high"
        return True, conf, matched_names, conflicts
    if matched:
        return True, "medium", matched_names, conflicts
    if conflicts and not matched:
        return False, "low", matched_names, conflicts
    return False, "low", matched_names, conflicts


def _is_trusted_external_address_source(url, title=None):
    try:
        safe = validate_public_url(normalize_url(url))
    except Exception:
        return False
    parts = urlsplit(safe)
    host = (parts.hostname or "").lower()
    path = (parts.path or "/").lower()
    hay = f"{host} {path} {(title or '').lower()}"
    # Trusted public document/source patterns (not anti-bot bypass; normal fetch only).
    if host.endswith(('.gov', '.gov.uk', '.gov.in')):
        return True
    trusted_hosts = ("sec.gov", "data.sec.gov", "www.sec.gov", "companieshouse.gov.uk", "find-and-update.company-information.service.gov.uk")
    if host in trusted_hosts or any(host.endswith('.' + h) for h in trusted_hosts):
        return True
    markers = (
        "annual-report", "annual_report", "annualreport", "annual-return", "annual_return",
        "investor", "financial", "regulatory", "filing", "governance", "contact",
        "form-10-k", "10-k", "20-f", "about", "faq",
    )
    if any(m in hay for m in markers):
        return True
    # Allow source types that are document-like/official-report references when the URL itself is safe;
    # actual use still requires real fetch + company-identity match + labeled address evidence.
    st = _classify_source_type(safe, title=title)
    return st in {"annual_report", "investor_relations", "regulatory_filing", "contact_page", "about_page", "official_pdf_document"}


def _discover_address_evidence(company_name, base_url, fetch_func, timeout=None, existing_page_data=None, independent_evidence=None, max_pages=4):
    # Fetch trusted same-domain public pages for address evidence. Returns (contact_details, sources).
    found_details = {"emails": [], "phones": [], "addresses": []}
    found_sources = []
    source_urls = []
    checked = 0
    for url in _trusted_address_source_urls(base_url, page_data=existing_page_data, independent_evidence=independent_evidence, limit=max_pages + 2):
        if checked >= max_pages:
            break
        page, err = _safe_fetch(fetch_func, url, timeout=timeout)
        checked += 1
        if err is not None or not isinstance(page, dict):
            continue
        info = parse_page(page)
        if page.get("status_code") == 200 and _is_blocked_or_challenge_page(info, page):
            continue
        page_url = page.get("url") or url
        # Only accept same-domain evidence.
        try:
            if registrable_domain(page_url) != registrable_domain(base_url):
                continue
        except Exception:
            continue
        matched, _names, conflicts = _identity_match(company_name, page_url, info)
        page_addresses = (info.get("contact_details") or {}).get("addresses") or []
        has_address = any(not _is_placeholder_address(a.get("value")) for a in page_addresses if isinstance(a, dict))
        # Require some company-name support or clearly labeled office address on same-domain trusted page.
        if not (has_address and (matched or not conflicts)):
            # still allow labeled office addresses from same-domain trusted page with no name conflict
            labeled = [a for a in page_addresses if isinstance(a, dict) and a.get("office_type")]
            if not (labeled and not conflicts):
                continue
        # annotate addresses with source type / identity confidence for evidence records
        is_match, conf, matched_names, _conflicts = _company_identity_confidence(company_name, page_url, info, title=info.get("title"))
        enriched = {"emails": (info.get("contact_details") or {}).get("emails") or [], "phones": (info.get("contact_details") or {}).get("phones") or [], "addresses": []}
        for a in page_addresses:
            if not isinstance(a, dict):
                continue
            aa = dict(a)
            aa.setdefault("source_type", _classify_source_type(page_url, title=info.get("title")))
            aa.setdefault("company_identity_match", bool(is_match))
            aa.setdefault("company_identity_confidence", conf if is_match else "low")
            aa.setdefault("verification", "unverified")
            if matched_names:
                aa.setdefault("matched_company_names", matched_names[:3])
            enriched["addresses"].append(aa)
        _merge_contact_details(found_details, enriched)
        _add_source(found_sources, source_urls, _classify_source_url(page_url, content_type=page.get('content_type'), official_url=base_url), page_url, accessible=True, note="Trusted public page used for address evidence.", origin=('official_domain' if _is_official_domain_url(page_url, base_url) else 'website'))
    return found_details, found_sources


def _external_address_candidates_from_grounding(independent_evidence):
    # Collect candidate URLs from actual source URLs only (grounding chunks or configured provider matches), not AI text/snippets.
    out = []
    seen = set()
    if not isinstance(independent_evidence, dict):
        return out
    chunks = ((independent_evidence.get("grounding_metadata") or {}).get("grounding_chunks") or [])
    for chunk in chunks:
        if not isinstance(chunk, dict):
            continue
        uri = chunk.get("uri")
        title = chunk.get("title")
        if not isinstance(uri, str) or not uri.strip():
            continue
        safe = _is_safe_source_url(uri)
        if not safe or safe in seen:
            continue
        if not _is_trusted_external_address_source(safe, title=title):
            continue
        seen.add(safe)
        out.append({"url": safe, "title": title or "", "origin": "google_grounding_chunk"})
    for m in independent_evidence.get("matches") or []:
        if not isinstance(m, dict):
            continue
        origin = ((m.get("source_metadata") or {}).get("origin") if isinstance(m.get("source_metadata"), dict) else None)
        uri = m.get("url")
        if not isinstance(uri, str) or not uri.strip():
            continue
        # Validate before trusting/fetching. Unsafe URLs are ignored (SSRF-safe).
        try:
            safe = validate_public_url(normalize_url(uri))
        except Exception:
            continue
        if safe in seen:
            continue
        # Accept real grounding chunks or explicit provider source URLs; never use AI summary/snippet as evidence.
        provider = independent_evidence.get("provider")
        is_provider_source = (
            origin == "google_search_grounding_chunk"
            or (origin == "tavily_search_result" and m.get("evidence_category") == "third_party_reference" and provider == "tavily")
            or (origin in (None, "provider_source_url") and m.get("evidence_category") == "third_party_reference" and provider in ("generic_json", "tavily"))
        )
        if is_provider_source and _is_trusted_external_address_source(safe, title=m.get("title")):
            seen.add(safe)
            out.append({"url": safe, "title": m.get("title") or "", "origin": origin or "provider_source_url", "trusted": True})
    # Prefer trusted sources first; keep others as lower-priority validated references.
    out.sort(key=lambda x: (0 if x.get("trusted") else 1))
    return out


def _discover_external_address_evidence(company_name, submitted_url, fetch_func, timeout=None, independent_evidence=None, max_pages=3):
    # Fetch trusted external public sources for address evidence when main site is inaccessible.
    # Uses only real fetched pages; no LLM-inferred addresses.
    found_details = {"emails": [], "phones": [], "addresses": []}
    found_sources = []
    source_urls = []
    checked = 0
    submitted_domain = None
    if submitted_url:
        try:
            submitted_domain = registrable_domain(submitted_url)
        except Exception:
            submitted_domain = None
    for cand in _external_address_candidates_from_grounding(independent_evidence):
        if checked >= max_pages:
            break
        url = cand.get("url")
        # SSRF/URL safety before fetch.
        try:
            safe_fetch_url = validate_public_url(normalize_url(url))
        except Exception:
            continue
        trusted = bool(cand.get("trusted")) or _is_trusted_external_address_source(safe_fetch_url)
        page, err = _safe_fetch(fetch_func, safe_fetch_url, timeout=timeout)
        checked += 1
        if err is not None or not isinstance(page, dict):
            continue
        info = parse_page(page)
        if page.get("status_code") == 200 and _is_blocked_or_challenge_page(info, page):
            continue
        page_url = page.get("url") or safe_fetch_url
        safe_page_url = _is_safe_source_url(page_url)
        if not safe_page_url:
            continue
        # External-only for this path (same-domain is handled by existing fallback).
        same_domain = False
        try:
            same_domain = bool(submitted_domain and registrable_domain(safe_page_url) == submitted_domain)
        except Exception:
            same_domain = False
        if same_domain:
            continue
        # Enforce URL safety again at fetch boundary (defense in depth / SSRF).
        try:
            safe_page_url = validate_public_url(safe_page_url)
        except Exception:
            continue
        matched, confidence, matched_names, conflicts = _company_identity_confidence(company_name, safe_page_url, info, title=info.get("title") or cand.get("title"))
        if not matched or confidence not in ("medium", "high") or conflicts:
            continue
        page_addresses = (info.get("contact_details") or {}).get("addresses") or []
        accepted = []
        for item in page_addresses:
            if not isinstance(item, dict):
                continue
            value = item.get("value")
            if _is_placeholder_address(value):
                continue
            office_type = item.get("office_type") or _extract_office_type(item.get("evidence_text") or "", value)
            evidence_text = str(item.get("evidence_text") or "").strip()
            labeled = office_type in ("Registered Office", "Corporate Office", "Corporate Headquarters", "Head Office", "Principal Office")
            # Address evidence must come from an actual fetched page with a clear office label/context.
            if not (labeled or (trusted and evidence_text)):
                continue
            # Untrusted/low-signal sources require explicit office labeling.
            if not trusted and not labeled:
                continue
            accepted.append({
                "value": " ".join(str(value).strip().split()),
                "sources": [safe_page_url],
                "origin": f"trusted_external_{_classify_source_type(safe_page_url, title=info.get('title'))}" if trusted else f"external_{_classify_source_type(safe_page_url, title=info.get('title'))}",
                "office_type": office_type,
                "evidence_text": (evidence_text[:300] if evidence_text else (info.get("title") or "")[:300]),
                "verification": "unverified",
                "source_type": _classify_source_type(safe_page_url, title=info.get('title')),
                "company_identity_match": True,
                "company_identity_confidence": confidence,
                "matched_company_names": matched_names[:3],
                "conflicts": conflicts[:2],
            })
        if not accepted:
            continue
        _merge_contact_details(found_details, {"addresses": accepted, "emails": [], "phones": []})
        _add_source(found_sources, source_urls, f"{'Trusted external' if trusted else 'External'} source ({_classify_source_type(safe_page_url, title=info.get('title'), content_type=page.get('content_type'))})", safe_page_url, accessible=True, note="Fetched external public source used for address evidence; unverified and not proof of legitimacy.", origin=('official_domain' if _is_official_domain_url(safe_page_url, submitted_url) else 'external_public_source'))
    return found_details, found_sources


def _is_official_domain_url(url, official_url=None):
    if not url or not official_url:
        return False
    try:
        return registrable_domain(url) == registrable_domain(official_url)
    except Exception:
        return False


def _is_official_domain_or_subdomain(url, official_url=None):
    if not _is_official_domain_url(url, official_url):
        return False
    try:
        host = (urlsplit(normalize_url(url)).hostname or "").lower()
        official_host = (urlsplit(normalize_url(official_url)).hostname or "").lower()
    except Exception:
        return True
    return host == official_host or host.endswith('.' + official_host) or registrable_domain(host) == registrable_domain(official_host)


def _classify_source_url(url, fallback=False, content_type=None, official_url=None):
    try:
        parts = urlsplit(normalize_url(url))
    except Exception:
        return "Same-domain fallback page" if fallback else "Official website page"
    host = (parts.hostname or "").lower()
    path = (parts.path or "/").lower()
    is_pdf = _is_pdf_source(url=url, content_type=content_type)
    official = _is_official_domain_url(url, official_url) if official_url else False

    is_careers = (
        host.startswith(("careers.", "jobs."))
        or "/career" in path
        or "/jobs" in path
        or "/job-openings" in path
    )
    is_investor = ("/investor" in path) or host.startswith(("investors.", "ir."))
    is_contact = "/contact" in path
    is_faq = "/faq" in path
    is_about = "/about" in path

    if is_pdf:
        if is_investor:
            base = "Official investor PDF document" if official else "Investor PDF document"
        elif is_careers:
            base = "Official careers PDF document" if official else "Careers PDF document"
        elif is_contact:
            base = "Official contact PDF document" if official else "Contact PDF document"
        elif is_about:
            base = "Official about PDF document" if official else "About PDF document"
        else:
            base = "Official PDF document" if official else "PDF document"
        return base if not fallback else f"{base} (fallback)"

    if is_investor and is_careers:
        base = "Investor relations page"
    elif is_investor:
        base = "Investor relations page"
    elif is_careers:
        base = "Careers page"
    elif is_contact:
        base = "Contact page"
    elif is_faq:
        base = "FAQ page"
    elif is_about:
        base = "About page"
    elif path in ("", "/"):
        base = "Company homepage"
    else:
        base = "Official website page"

    if official:
        if base == "Official website page":
            base = "Official company page"
        elif base == "Company homepage":
            base = "Official company homepage"
        elif base == "FAQ page":
            base = "Official FAQ page"
        else:
            base = f"Official {base.lower()}" if not base.lower().startswith("official ") else base
            # normalize case for common labels
            label_map = {
                "official contact page": "Official contact page",
                "official about page": "Official about page",
                "official investor relations page": "Official investor relations page",
                "official careers page": "Official careers page",
                "official company homepage": "Official company homepage",
                "official company page": "Official company page",
                "official faq page": "Official FAQ page",
            }
            base = label_map.get(base.lower(), base)

    if not fallback:
        return base

    if base.lower().endswith("careers page"):
        return "Careers-domain fallback"
    if "investor relations" in base.lower() or "faq" in base.lower():
        return "Investor relations fallback page"
    if "homepage" in base.lower():
        return "Homepage fallback page"
    if base.lower().endswith("company page") or base.lower().endswith("website page"):
        return "Same-domain fallback page"
    return f"{base} fallback"


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _display_time(value):
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            dt = datetime.fromisoformat(text)
        except ValueError:
            return value
    elif isinstance(value, datetime):
        dt = value
    else:
        return str(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        from zoneinfo import ZoneInfo
        dt = dt.astimezone(ZoneInfo("Asia/Kolkata"))
        label = "IST"
    except Exception:
        dt = dt.astimezone(timezone.utc)
        label = "UTC"
    return dt.strftime(f"%Y-%m-%d %H:%M {label}")


def _normalize_name(value):
    return " ".join(re.findall(r"[a-z0-9]+", str(value or "").lower()))


def _is_generic_branding_phrase(name, company_name=None):
    norm = _normalize_name(name)
    if not norm:
        return True
    generic_phrases = {
        "careers", "career", "jobs", "job openings", "open roles", "open positions",
        "life at", "about us", "about", "home", "homepage", "welcome", "index", "default", "untitled",
        "contact us", "contact", "news", "blog", "search jobs", "find jobs",
        "privacy policy", "terms", "cookie policy", "login", "sign in"
    }
    if norm in generic_phrases:
        return True
    company_norm = _normalize_name(company_name) if company_name else ""
    # Strip company name tokens and see if only branding words remain.
    tokens = norm.split()
    company_tokens = set(company_norm.split()) if company_norm else set()
    leftover = [t for t in tokens if t not in company_tokens]
    branding_words = {"life", "at", "careers", "career", "jobs", "job", "team", "teams", "work", "working", "join", "us", "about", "home", "welcome", "official", "site", "website", "global"}
    if leftover and all(t in branding_words for t in leftover):
        return True
    if not leftover and company_norm:
        # exact company name is not generic branding
        return False
    return False


def _is_navigation_or_marketing_noise(name, company_name=None):
    norm = _normalize_name(name)
    if not norm:
        return True
    tokens = norm.split()
    company_tokens = set(_normalize_name(company_name).split()) if company_name else set()
    leftover = [t for t in tokens if t not in company_tokens]
    # Pure marketing/nav/article-like phrases are not company identity names.
    nav_marketing = {
        "products", "product", "platform", "platforms", "solutions", "solution", "services", "service",
        "pricing", "plans", "features", "feature", "customers", "customer", "resources", "resource",
        "learn", "support", "help", "docs", "documentation", "blog", "news", "press", "media",
        "events", "webinar", "webinars", "insights", "stories", "story", "article", "articles",
        "overview", "demo", "request", "trial", "free", "login", "sign", "signin", "signup",
        "home", "homepage", "welcome", "menu", "navigation", "search", "shop", "store",
        "careers", "career", "jobs", "job", "about", "contact", "privacy", "terms", "cookie",
        "life", "at", "join", "us", "team", "teams", "global", "official", "site", "website",
        "ai", "cloud", "apps", "app", "software", "digital", "transformation", "innovation",
    }
    if leftover and all(t in nav_marketing for t in leftover):
        return True
    # Long headline-like strings with many non-company words are likely marketing/article titles.
    if len(tokens) >= 7 and len(leftover) >= 5 and not any(x in norm for x in ("inc", "ltd", "llc", "corp", "corporation", "limited", "plc", "company")):
        return True
    return False


def _clean_identity_candidate(name, company_name=None):
    if not isinstance(name, str):
        return None
    text = " ".join(name.strip().split())
    if not text:
        return None
    # Remove common site suffix separators but keep the named entity part.
    # Split on strong separators used in titles/nav crumbs.
    parts = [p.strip() for p in re.split(r"\s[\|\-??:??]\s|\s{2,}", text) if p and p.strip()]
    if not parts:
        parts = [text]
    # Prefer parts that mention the submitted company; otherwise keep short entity-like parts.
    company_tokens = set(company_core_tokens(company_name)) if company_name else set()
    candidates = []
    for part in parts:
        norm = _normalize_name(part)
        if not norm:
            continue
        if _is_generic_branding_phrase(part, company_name=company_name) and not (company_tokens and company_tokens.intersection(set(company_core_tokens(part)))):
            continue
        if _is_navigation_or_marketing_noise(part, company_name=company_name) and not (company_tokens and company_tokens.intersection(set(company_core_tokens(part)))):
            continue
        candidates.append(part.strip())
    if not candidates:
        # Fall back to original only when it looks entity-like.
        candidates = [text]
    # Return unique candidates in order
    out = []
    seen = set()
    for c in candidates:
        k = _normalize_name(c)
        if not k or k in seen:
            continue
        seen.add(k)
        out.append(c)
    return out


def _is_navigation_or_marketing_noise(name, company_name=None):
    norm = _normalize_name(name)
    if not norm:
        return True
    tokens = norm.split()
    company_tokens = set(company_core_tokens(company_name)) if company_name else set()
    leftover = [t for t in tokens if t not in company_tokens]
    nav_marketing = {
        "products","product","platform","platforms","solutions","solution","services","service","pricing","plans","features","feature",
        "customers","customer","resources","resource","learn","support","help","docs","documentation","blog","news","press","media",
        "events","webinar","webinars","insights","stories","story","article","articles","overview","demo","request","trial","free",
        "login","sign","signin","signup","home","homepage","welcome","menu","navigation","search","shop","store","careers","career",
        "jobs","job","about","contact","privacy","terms","cookie","life","at","join","us","team","teams","global","official","site",
        "website","ai","cloud","apps","app","software","digital","transformation","innovation","enterprise","business","businesses",
        "suite","manage","powered","for","the","and","crm","books","mail","desk","analytics","creator","people","payroll","hr","it",
        "service","management","finance","plus","one","platform"
    }
    if leftover and all(t in nav_marketing for t in leftover):
        return True
    # Product-name pattern like "Zoho CRM" / "Wipro Holmes" (company token + product-ish token) should not be treated as conflicting identity.
    if company_tokens and len(tokens) <= 5 and any(t in company_tokens for t in tokens) and leftover:
        if not any(x in norm for x in ("inc", "ltd", "llc", "corp", "corporation", "limited", "plc", "company", "group", "foundation", "bank", "university", "technologies", "systems")):
            return True
    # Long headline-like marketing/article strings.
    if len(tokens) >= 7 and len(leftover) >= 5 and not any(x in norm for x in ("inc","ltd","llc","corp","corporation","limited","plc","company","group")):
        return True
    return False


def _clean_identity_candidate(name, company_name=None):
    if not isinstance(name, str):
        return []
    text = " ".join(name.strip().split())
    if not text:
        return []
    parts = [p.strip() for p in re.split(r"\s[\|\-\u2013\u2014:\u00b7\u00bb]\s|\s{2,}", text) if p and p.strip()]
    if not parts:
        parts = [text]
    company_tokens = set(company_core_tokens(company_name)) if company_name else set()
    candidates = []
    for part in parts:
        norm = _normalize_name(part)
        if not norm:
            continue
        if _is_generic_branding_phrase(part, company_name=company_name) and not (company_tokens and company_tokens.intersection(set(company_core_tokens(part)))):
            continue
        if _is_navigation_or_marketing_noise(part, company_name=company_name) and not (company_tokens and company_tokens.intersection(set(company_core_tokens(part)))):
            continue
        candidates.append(part.strip())
    if not candidates:
        candidates = [text]
    out = []
    seen = set()
    for c in candidates:
        k = _normalize_name(c)
        if not k or k in seen:
            continue
        seen.add(k)
        out.append(c)
    return out


def _extract_identity_names(info, company_name=None):
    names = []
    title = (info or {}).get("title")
    generic_titles = {"home", "homepage", "welcome", "index", "default", "untitled"}
    if title:
        parts = [p.strip() for p in re.split(r"\s[\|\-\u2013\u2014:\u00b7\u00bb]\s|\s+[\|:]\s+", str(title)) if p and p.strip()]
        if not parts:
            parts = [str(title).strip()]
        if not any(_normalize_name(part) in generic_titles for part in parts):
            names.extend(parts)
            if len(parts) == 1:
                names.append(str(title))
    for heading in (info or {}).get("headings") or []:
        if isinstance(heading, str) and heading.strip():
            names.append(heading.strip())
    # Intentionally do not use meta description as identity evidence (often marketing copy).
    for item in (info or {}).get("jsonld") or []:
        if not isinstance(item, dict):
            continue
        item_type = item.get("@type") or item.get("type")
        types = [item_type] if isinstance(item_type, str) else (item_type if isinstance(item_type, list) else [])
        type_norm = {str(t).lower() for t in types if isinstance(t, str)}
        org_like = not type_norm or bool(type_norm.intersection({"organization","corporation","localbusiness","brand","company","ngo","governmentorganization","onlinebusiness"}))
        if not org_like:
            continue
        for key in ("name", "legalName", "alternateName"):
            value = item.get(key)
            if isinstance(value, str) and value.strip():
                names.append(value.strip())
        publisher = item.get("publisher")
        if isinstance(publisher, dict):
            pname = publisher.get("name")
            ptype = publisher.get("@type") or publisher.get("type")
            ptypes = [ptype] if isinstance(ptype, str) else (ptype if isinstance(ptype, list) else [])
            ptype_norm = {str(t).lower() for t in ptypes if isinstance(t, str)}
            if isinstance(pname, str) and pname.strip() and (not ptype_norm or bool(ptype_norm.intersection({"organization","corporation","brand","company"}))):
                names.append(pname.strip())
    out = []
    seen = set()
    company_tokens = set(company_core_tokens(company_name)) if company_name else set()
    for raw in names:
        for name in (_clean_identity_candidate(raw, company_name=company_name) or []):
            norm = _normalize_name(name)
            if not norm or norm in generic_titles or norm in seen:
                continue
            if _is_generic_branding_phrase(name, company_name=company_name):
                if company_tokens and company_tokens.intersection(set(company_core_tokens(name))):
                    pass
                else:
                    continue
            if _is_navigation_or_marketing_noise(name, company_name=company_name):
                if company_tokens and company_tokens.intersection(set(company_core_tokens(name))):
                    pass
                else:
                    continue
            seen.add(norm)
            out.append(name.strip())
    return out

def _identity_match(company_name, website_url, info):
    tokens = company_core_tokens(company_name)
    if not tokens:
        return False, [], []
    domain = registrable_domain(website_url)
    domain_label = domain.split(".")[0]
    names = _extract_identity_names(info, company_name=company_name)
    matched = []
    conflicts = []
    company_norm = _normalize_name(company_name)
    company_token_set = set(tokens)
    for name in names:
        norm = _normalize_name(name)
        name_tokens = company_core_tokens(name)
        if not name_tokens:
            continue
        if _is_generic_branding_phrase(name, company_name=company_name):
            # Branding/title phrases like "Life at Microsoft" or "Careers" are not identity conflicts.
            if any(t in company_token_set for t in name_tokens) or (company_norm and company_norm in norm):
                matched.append(name)
            continue
        token_hit = any(t in company_token_set for t in name_tokens) or (company_norm and (company_norm in norm or norm in company_norm))
        domain_hit = any(t in domain_label for t in tokens)
        exactish = company_norm and (
            company_norm == norm or company_norm in norm or norm in company_norm
        )
        if token_hit or exactish:
            matched.append(name)
        elif domain_hit and not token_hit:
            # Same-domain page with a different but non-generic org-like name can be conflicting.
            # Require meaningful contradictory identity evidence (org-like name), not slogans/titles/products.
            if _is_navigation_or_marketing_noise(name, company_name=company_name) or _is_generic_branding_phrase(name, company_name=company_name):
                continue
            has_org_signal = any(x in norm for x in ("inc", "llc", "ltd", "corp", "corporation", "company", "limited", "plc", "group", "technologies", "systems", "solutions"))
            looks_like_different_brand = len(name_tokens) >= 2 or has_org_signal
            if looks_like_different_brand:
                conflicts.append(name)
        elif not token_hit and len(name_tokens) >= 1 and len(norm) >= 4:
            # Only treat as conflict when it looks like a real organization/entity name, not a slogan/branding/product.
            if _is_navigation_or_marketing_noise(name, company_name=company_name) or _is_generic_branding_phrase(name, company_name=company_name):
                continue
            has_org_signal = any(x in norm for x in ("inc", "llc", "ltd", "corp", "corporation", "company", "limited", "plc", "group", "bank", "university", "institute", "foundation", "technologies", "solutions", "systems", "software"))
            generic_words = {"careers", "career", "jobs", "job", "life", "about", "contact", "home", "welcome", "team", "blog", "news", "search", "find", "join", "login", "signin", "privacy", "terms", "cookie"}
            non_generic_tokens = [t for t in name_tokens if t not in generic_words]
            looks_like_org_name = has_org_signal or (len(non_generic_tokens) >= 2 and len(norm) >= 6)
            if looks_like_org_name and non_generic_tokens:
                conflicts.append(name)
    # Domain alignment alone is not company identity evidence.
    if matched:
        conflicts = [
            c for c in conflicts
            if _normalize_name(c) not in {_normalize_name(m) for m in matched}
            and not _is_generic_branding_phrase(c, company_name=company_name)
        ]
    # Deduplicate while preserving order
    def _dedupe(items):
        out = []
        seen = set()
        for it in items:
            k = _normalize_name(it)
            if k and k not in seen:
                seen.add(k)
                out.append(it)
        return out
    return bool(matched), _dedupe(matched)[:5], _dedupe(conflicts)[:5]

def _contact_info_from_details(contact_details):
    details = contact_details or {}
    return {
        "emails": [item.get("value") for item in details.get("emails", []) if isinstance(item, dict) and item.get("value")],
        "phones": [item.get("value") for item in details.get("phones", []) if isinstance(item, dict) and item.get("value")],
        "addresses": [item.get("value") for item in details.get("addresses", []) if isinstance(item, dict) and item.get("value")],
    }


def _merge_contact_detail_items(existing, new_items):
    index = {}
    for item in existing:
        if not isinstance(item, dict):
            continue
        key = str(item.get("value") or "").strip().lower()
        if not key:
            continue
        index[key] = item
    for item in new_items or []:
        if not isinstance(item, dict):
            continue
        value = str(item.get("value") or "").strip()
        if not value:
            continue
        key = value.lower()
        if key not in index:
            index[key] = {
                "value": value,
                "sources": [],
                "verification": item.get("verification", "unverified"),
            }
            for meta_key in ("origin", "office_type", "evidence_text", "source_type", "company_identity_match", "company_identity_confidence", "matched_company_names", "conflicts"):
                if item.get(meta_key) is not None and item.get(meta_key) != "":
                    index[key][meta_key] = item.get(meta_key)
            existing.append(index[key])
        target = index[key]
        for src in item.get("sources") or []:
            safe = _is_safe_source_url(src)
            if safe and safe not in target.setdefault("sources", []):
                target["sources"].append(safe)
        for meta_key in ("origin", "office_type", "evidence_text", "source_type", "company_identity_match", "company_identity_confidence", "matched_company_names", "conflicts"):
            if item.get(meta_key) is not None and item.get(meta_key) != "" and not target.get(meta_key):
                target[meta_key] = item.get(meta_key)
    return existing


def _merge_contact_details(target, source):
    target = target or {"emails": [], "phones": [], "addresses": []}
    source = source or {}
    for key in ("emails", "phones", "addresses"):
        _merge_contact_detail_items(target.setdefault(key, []), source.get(key) or [])
    return target


def _add_source(sources, source_urls, label, url, accessible=None, note=None, origin="website"):
    safe = _is_safe_source_url(url)
    if not safe:
        return
    entry = {"label": label, "url": safe, "origin": origin}
    if accessible is not None:
        entry["accessible"] = bool(accessible)
    if note:
        entry["note"] = note
    # Dedupe by source URL+label; avoid counting the same page multiple times.
    for existing in sources:
        if existing.get("url") == safe and existing.get("label") == label:
            if existing.get("accessible") is None and accessible is not None:
                existing["accessible"] = bool(accessible)
            if note and not existing.get("note"):
                existing["note"] = note
            if safe not in source_urls:
                source_urls.append(safe)
            return
    sources.append(entry)
    if safe not in source_urls:
        source_urls.append(safe)


def _add_check(checks, label, result, detail, source=None):
    checks.append({
        "label": label,
        "result": result,
        "detail": detail,
        "source": _is_safe_source_url(source) if source else source,
    })


def _is_blocked_or_challenge_page(info, page_data=None):
    info = info if isinstance(info, dict) else {}
    page_data = page_data if isinstance(page_data, dict) else {}
    title = str(info.get("title") or "").lower()
    description = str(info.get("description") or "").lower()
    visible_text = str(info.get("text") or "").lower()
    html = page_data.get("html", "")
    if isinstance(html, bytes):
        html = html.decode("utf-8", errors="ignore")
    html = str(html).lower()
    content = " ".join((title, description, visible_text, html[:30000]))
    title_description = " ".join((title, description))
    strong_markers = (
        "your request has been blocked",
        "access to this site has been denied",
        "you have been blocked",
        "sorry, you have been blocked",
        "verify you are human",
        "verify that you are human",
        "checking your browser",
        "complete the security check",
        "cloudflare ray id",
        "automated requests",
        "unusual traffic detected",
        "security challenge",
        "enable javascript and cookies to continue",
    )
    if any(marker in content for marker in strong_markers):
        return True
    if "access denied" in title_description:
        return True
    captcha_signals = (
        "verify",
        "security check",
        "challenge",
        "robot",
        "automated",
    )
    if "captcha" in content and any(signal in content for signal in captcha_signals):
        return True
    return False
def _candidate_urls(company_name, website_url=None):
    candidates = []
    if website_url:
        try:
            candidates.append(("Submitted website", normalize_url(website_url)))
        except UnsafeURLError:
            pass
    else:
        slug = "".join(company_core_tokens(company_name))
        if slug:
            for domain in (f"{slug}.com", f"{slug}.org", f"{slug}.io", f"{slug}.co"):
                candidates.append(("Candidate website", f"https://{domain}/"))
    # dedupe by URL
    out = []
    seen = set()
    for label, url in candidates:
        try:
            safe = normalize_url(url)
        except UnsafeURLError:
            continue
        key = safe.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append({"label": label, "url": safe})
    return out


def _same_site(url, base_url):
    try:
        return registrable_domain(url) == registrable_domain(base_url)
    except Exception:
        return False


def _extract_job_listing_links(page_info, base_url):
    html = ""
    # page_info may not have raw html; reconstruct from text not possible. use source_url only for careers text match.
    # We need anchor links; parse_page doesn't keep them, so caller should pass soup-derived links.
    return []


def _find_job_links_from_html(page_data, base_url, job_title):
    html = page_data.get("html", b"")
    if isinstance(html, bytes):
        html = html.decode("utf-8", errors="replace")
    soup = BeautifulSoup(html, "html.parser")
    title_norm = _normalize_name(job_title)
    links = []
    for a in soup.find_all("a", href=True):
        text = a.get_text(" ", strip=True)
        if _normalize_name(text) != title_norm:
            continue
        href = urljoin(base_url or page_data.get("url", ""), a["href"])
        try:
            href = validate_public_url(href)
        except UnsafeURLError:
            continue
        if _same_site(href, base_url or page_data.get("url", "")) or any(ats in (urlsplit(href).hostname or "") for ats in ("jobs.lever.co", "boards.greenhouse.io", "jobs.ashbyhq.com")):
            links.append(href)
    # preserve order, dedupe
    return list(dict.fromkeys(links))


def _page_mentions_job_title(info, job_title):
    title_norm = _normalize_name(job_title)
    if not title_norm:
        return False
    haystacks = []
    for key in ("title", "description", "text"):
        val = (info or {}).get(key)
        if isinstance(val, str):
            haystacks.append(_normalize_name(val))
    hay = " ".join(haystacks)
    # exact title token sequence match
    return f" {title_norm} " in f" {hay} "


def _listing_has_exact_title(info, job_title):
    title_norm = _normalize_name(job_title)
    if not title_norm:
        return False
    candidates = []
    if (info or {}).get("title"):
        candidates.append((info.get("title") or ""))
    # also check prominent text start
    text = (info or {}).get("text") or ""
    candidates.append(text[:500])
    for cand in candidates:
        norm = _normalize_name(cand)
        if f" {title_norm} " in f" {norm} ":
            # reject cases where it's only part of a longer title like Senior Software Engineer
            # by ensuring "senior software engineer" is not the matched form when looking for software engineer
            # We do exact sequence match; "senior software engineer" contains "software engineer" sequence - bad.
            # So require that the surrounding tokens don't extend the title.
            # Simple guard: disallow immediate preceding token "senior", "junior", "lead", "principal", "staff".
            tokens = norm.split()
            target = title_norm.split()
            for i in range(len(tokens) - len(target) + 1):
                if tokens[i:i+len(target)] == target:
                    before = tokens[i-1] if i > 0 else None
                    after = tokens[i+len(target)] if i+len(target) < len(tokens) else None
                    modifiers = {"senior", "sr", "junior", "jr", "lead", "principal", "staff", "associate", "intern"}
                    if before in modifiers:
                        continue
                    if after in modifiers:
                        continue
                    return True
    return False


def _make_job_check(result, detail, source=None, listing_url=None):
    out = {"result": result, "detail": detail}
    if source:
        out["source"] = _is_safe_source_url(source) or source
    if listing_url:
        out["listing_url"] = _is_safe_source_url(listing_url) or listing_url
    return out


def _empty_result(company_name=None, submitted_url=None, status=STATUS_UNABLE, reason="", checked_at=None, domain_identity=None, technical_issue=None, website_identity=None):
    checked_at = checked_at or _now_iso()
    recognized_domain = (website_identity or {}).get("recognized_domain")
    if not recognized_domain and domain_identity:
        recognized_domain = domain_identity.get("domain")
    if not recognized_domain and submitted_url:
        try:
            recognized_domain = urlsplit(normalize_url(submitted_url)).hostname or registrable_domain(submitted_url)
        except Exception:
            recognized_domain = None
    result = {
        "company_name": company_name,
        "submitted_url": submitted_url,
        "status": status,
        "status_reason": reason,
        "checked_at": checked_at,
        "official_website": None,
        "official_website_confirmed": False,
        "domain": (domain_identity or {}).get("domain") or recognized_domain,
        "careers_page": None,
        "contact_info": {"emails": [], "phones": [], "addresses": []},
        "contact_details": {"emails": [], "phones": [], "addresses": []},
        "checks": [],
        "passed_checks": [],
        "failed_checks": [],
        "matching": [],
        "conflicts": [],
        "sources": [],
        "source_urls": [],
        "evidence_summary": [],
        "job_check": _make_job_check("not_requested", "No job title was provided for verification."),
        "candidates": [],
        "primary_access_denied": False,
        "fallback_attempted": False,
        "fallback_used": False,
        "website_identity": website_identity or {"recognized_domain": recognized_domain, "access_status": "unknown"},
        "technical_checks": [],
        "limitations": [],
        "independent_evidence": {"status": "not_configured", "matches": [], "configured": False},
        "unavailable_checks": [],
    }
    if domain_identity:
        result["domain_identity"] = domain_identity
    if technical_issue:
        result["technical_issue"] = technical_issue
        result["primary_access_denied"] = technical_issue.get("kind") == "access_denied"
    if recognized_domain or domain_identity:
        result["checks"].append({
            "label": "Domain recognition",
            "result": "recognized" if recognized_domain else "not_available",
            "detail": f"Submitted domain identified ({recognized_domain}); domain recognition does not independently confirm company ownership." if recognized_domain else "No submitted domain was available.",
            "source": submitted_url,
        })
    return result


def _call_fetch(fetch_func, url, timeout=None):
    try:
        return fetch_func(url, timeout=timeout)
    except TypeError:
        return fetch_func(url)


def _safe_fetch(fetch_func, url, timeout=None):
    try:
        page = _call_fetch(fetch_func, url, timeout=timeout)
        return page, None
    except FetchError as exc:
        return None, exc
    except UnsafeURLError as exc:
        return None, exc
    except requests.RequestException as exc:
        return None, FetchError(f"Website request failed: {exc}")


def _status_from_evidence(*, has_identity_match, has_conflict, has_contact, has_careers, used_candidate, access_denied_only):
    if has_conflict and not has_identity_match:
        return STATUS_UNVERIFIED
    if has_identity_match and has_contact and has_careers and not used_candidate:
        return STATUS_VERIFIED
    if has_identity_match or (access_denied_only and (has_contact or has_careers or used_candidate)):
        return STATUS_PARTIALLY
    if access_denied_only:
        return STATUS_UNABLE
    return STATUS_UNVERIFIED


def _technical_issue_from_error(err):
    if not isinstance(err, FetchError):
        return {"kind": "error", "detail": str(err), "status_code": None}
    status = getattr(err, "status_code", None)
    detail = str(err)
    low = detail.lower()
    if status == 403 or "403" in low or "access denied" in low:
        return {"kind": "access_denied", "detail": detail, "status_code": status or 403}
    if "dns" in low or "resolve" in low:
        return {"kind": "dns_failure", "detail": detail, "status_code": status}
    if "timeout" in low or "timed out" in low:
        return {"kind": "timeout", "detail": detail, "status_code": status}
    return {"kind": "error", "detail": detail, "status_code": status}


def _is_technical_fetch_error(err):
    return isinstance(err, FetchError)


def _independent_search_config():
    provider = str(os.environ.get("COMPANY_VERIFY_SEARCH_PROVIDER", "") or "").strip().lower()
    endpoint = str(os.environ.get("COMPANY_VERIFY_SEARCH_ENDPOINT", "") or "").strip()
    api_key = str(os.environ.get("COMPANY_VERIFY_SEARCH_API_KEY", "") or "").strip()
    gemini_key = str(os.environ.get("GEMINI_API_KEY", "") or "").strip()
    gemini_model = str(
        os.environ.get("GEMINI_GROUNDING_MODEL", "") or os.environ.get("GEMINI_MODEL", "") or "gemini-2.0-flash"
    ).strip()
    tavily_api_key = str(os.environ.get("TAVILY_API_KEY", "") or "").strip()
    return {
        "provider": provider,
        "endpoint": endpoint,
        "api_key": api_key,
        "gemini_api_key": gemini_key,
        "gemini_model": gemini_model,
        "tavily_api_key": tavily_api_key,
    }


def _normalize_independent_matches(payload):
    items = []
    if isinstance(payload, dict):
        for key in ("results", "items", "matches"):
            if isinstance(payload.get(key), list):
                items = payload.get(key)
                break
    elif isinstance(payload, list):
        items = payload
    matches = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or item.get("name") or "").strip()
        url = str(item.get("url") or item.get("link") or "").strip()
        # SearXNG uses "content"; generic providers may use snippet/description.
        snippet = str(item.get("snippet") or item.get("description") or item.get("content") or "").strip()
        if not (title or url or snippet):
            continue
        safe_url = _is_safe_source_url(url) if url else None
        default_note = "Third-party search reference only; unverified and not proof of company identity or location."
        note = item.get("note") if isinstance(item.get("note"), str) and item.get("note").strip() else default_note
        # Safety: never allow a match to claim verification.
        lowered = note.lower()
        if "not proof" not in lowered and "unverified" not in lowered:
            note = default_note
        evidence_category = item.get("evidence_category") if isinstance(item.get("evidence_category"), str) else "third_party_reference"
        if evidence_category not in ("third_party_reference", "ai_grounded_summary"):
            evidence_category = "third_party_reference"
        confidence = item.get("confidence") if isinstance(item.get("confidence"), str) else "low"
        if confidence not in ("low", "very_low"):
            confidence = "low"
        match = {
            "title": title or None,
            "url": safe_url,
            "snippet": snippet or None,
            "confidence": confidence,
            "evidence_category": evidence_category,
            "note": note,
        }
        # Preserve discovery/validation metadata, but never upgrade to verified.
        if isinstance(item.get("evidence_type"), str):
            match["evidence_type"] = item.get("evidence_type")
        if isinstance(item.get("identity_validation"), str):
            match["identity_validation"] = item.get("identity_validation")
        # Preserve any provider grounding metadata attached to the item.
        for meta_key in ("grounding", "source_metadata", "search_metadata"):
            if item.get(meta_key) is not None:
                match[meta_key] = item.get(meta_key)
        matches.append(match)
    return matches


def _lookup_tavily_evidence(company_name, website_url=None, cfg=None):
    """Use Tavily Search API as a third-party reference fallback (never verified proof)."""
    cfg = cfg or _independent_search_config()
    api_key = (cfg.get("tavily_api_key") or os.environ.get("TAVILY_API_KEY", "") or "").strip()
    if not api_key:
        return {
            "provider": "tavily",
            "configured": False,
            "status": "not_configured",
            "matches": [],
            "note": "Tavily API key not configured; no independent results were fabricated.",
            "grounding_metadata": {},
        }

    endpoint = "https://api.tavily.com/search"
    try:
        safe_endpoint = validate_public_url(normalize_url(endpoint))
    except Exception:
        return {
            "provider": "tavily",
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "Tavily endpoint was invalid or unsafe; no independent evidence was used.",
            "grounding_metadata": {},
        }

    query = f'"{company_name}" official website headquarters registered office address'
    if website_url:
        query = f'"{company_name}" {website_url} official company address registered office headquarters'
    payload = {
        "query": query[:400],
        "search_depth": "basic",
        "max_results": 5,
        "include_answer": False,
        "include_raw_content": False,
        "include_images": False,
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "User-Agent": "JobShieldAI/1.0",
    }

    try:
        resp = requests.post(safe_endpoint, json=payload, headers=headers, timeout=REQUEST_TIMEOUT, allow_redirects=False)
    except requests.RequestException:
        return {
            "provider": "tavily",
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "Tavily search request failed; no independent evidence was used.",
            "grounding_metadata": {},
        }

    status = getattr(resp, "status_code", 0)
    if status in (401, 403, 429) or status >= 400:
        if status in (401, 403):
            note = "Tavily search was unavailable (authentication/permission error); no independent evidence was used."
        elif status == 429:
            note = "Tavily search was unavailable due to quota/rate limits; no independent evidence was used."
        else:
            note = f"Tavily search provider returned HTTP {status}; no independent evidence was used."
        return {
            "provider": "tavily",
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": note,
            "grounding_metadata": {},
            "error_type": "http_error",
        }

    try:
        data = resp.json()
    except Exception:
        return {
            "provider": "tavily",
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "Tavily search response was invalid JSON; no independent evidence was used.",
            "grounding_metadata": {},
        }

    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        return {
            "provider": "tavily",
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "Tavily search response format was invalid; no independent evidence was used.",
            "grounding_metadata": {},
        }

    candidates = []
    company_tokens = set(company_core_tokens(company_name))
    submitted_domain = None
    if website_url:
        try:
            submitted_domain = registrable_domain(website_url)
        except Exception:
            submitted_domain = None
    for item in results[:5]:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        url = str(item.get("url") or "").strip()
        content = str(item.get("content") or "").strip()
        if not (title or url or content):
            continue
        safe_url = _is_safe_source_url(url) if url else None
        if not (safe_url or title or content):
            continue
        # Relevance/identity guard: require company-name token overlap or submitted-domain relation.
        hay = " ".join([title.lower(), content.lower(), (safe_url or "").lower()])
        domain_match = False
        if safe_url and submitted_domain:
            try:
                domain_match = registrable_domain(safe_url) == submitted_domain
            except Exception:
                domain_match = False
        name_match = any(t in hay for t in company_tokens) if company_tokens else False
        if not (name_match or domain_match):
            continue
        # Classify as search discovery / third-party reference only. Not verified identity evidence.
        source_type = _classify_source_type(safe_url, title=title) if safe_url else "public_web_source"
        candidates.append({
            "title": title or None,
            "url": safe_url,
            "snippet": content[:1000] if content else None,
            "confidence": "low",
            "evidence_category": "third_party_reference",
            "evidence_type": "search_discovery",
            "identity_validation": "unvalidated_third_party_reference",
            "note": "Tavily search discovery reference only; unverified and not proof of company identity or address.",
            "source_metadata": {"origin": "tavily_search_result", "source_type": source_type, "name_match": name_match, "domain_match": domain_match},
        })

    matches = _normalize_independent_matches(candidates)
    status_out = "found" if matches else "unavailable"
    return {
        "provider": "tavily",
        "configured": True,
        "status": status_out,
        "matches": matches,
        "note": (
            "Tavily returned public search references (discovery only). These were not treated as verified company identity or address evidence."
            if status_out == "found"
            else "Tavily search returned no relevant/usable public references."
        ),
        "grounding_metadata": {},
    }


def _extract_grounding_metadata(response):
    # Extract serializable grounding metadata from a google-genai response.
    metadata = {}
    try:
        candidates = getattr(response, "candidates", None) or []
        if not candidates:
            return metadata
        gm = getattr(candidates[0], "grounding_metadata", None)
        if gm is None:
            return metadata
        # web search queries
        queries = getattr(gm, "web_search_queries", None) or getattr(gm, "webSearchQueries", None)
        if queries:
            metadata["web_search_queries"] = [str(q) for q in queries if str(q).strip()]
        # grounding chunks (source URLs/titles)
        chunks = getattr(gm, "grounding_chunks", None) or getattr(gm, "groundingChunks", None) or []
        norm_chunks = []
        for chunk in chunks:
            web = getattr(chunk, "web", None)
            if web is None and isinstance(chunk, dict):
                web = chunk.get("web")
            if web is None:
                continue
            uri = getattr(web, "uri", None) if not isinstance(web, dict) else web.get("uri")
            title = getattr(web, "title", None) if not isinstance(web, dict) else web.get("title")
            safe_uri = _is_safe_source_url(uri) if uri else None
            if safe_uri or title:
                norm_chunks.append({"uri": safe_uri, "title": str(title).strip() if title else None})
        if norm_chunks:
            metadata["grounding_chunks"] = norm_chunks
        # grounding supports (segment -> chunk indexes) - keep lightweight
        supports = getattr(gm, "grounding_supports", None) or getattr(gm, "groundingSupports", None) or []
        norm_supports = []
        for s in supports[:20]:
            seg = getattr(s, "segment", None)
            seg_text = getattr(seg, "text", None) if seg is not None else None
            if seg_text is None and isinstance(s, dict):
                seg_text = ((s.get("segment") or {}).get("text"))
            indexes = getattr(s, "grounding_chunk_indices", None) or getattr(s, "groundingChunkIndices", None)
            if indexes is None and isinstance(s, dict):
                indexes = s.get("groundingChunkIndices") or s.get("grounding_chunk_indices")
            if seg_text or indexes:
                norm_supports.append({
                    "segment_text": str(seg_text)[:300] if seg_text else None,
                    "grounding_chunk_indices": list(indexes) if indexes else [],
                })
        if norm_supports:
            metadata["grounding_supports"] = norm_supports
        # search entry point (rendered content) may be present; keep only existence/size hint, not raw HTML
        sep = getattr(gm, "search_entry_point", None) or getattr(gm, "searchEntryPoint", None)
        if sep is not None:
            rendered = getattr(sep, "rendered_content", None) if not isinstance(sep, dict) else sep.get("renderedContent")
            if rendered:
                metadata["search_entry_point"] = {"has_rendered_content": True}
    except Exception:
        return metadata if isinstance(metadata, dict) else {}
    return metadata


def _gemini_grounding_lookup(company_name, website_url=None, cfg=None):
    """Use Gemini with Google Search grounding to gather public references.

    Returns third-party reference matches only. NEVER marks identity/address as verified.
    """
    cfg = cfg or _independent_search_config()
    api_key = cfg.get("gemini_api_key") or os.environ.get("GEMINI_API_KEY", "")
    model_name = cfg.get("gemini_model") or "gemini-2.0-flash"
    if not api_key:
        return {
            "provider": "gemini_grounding",
            "configured": False,
            "status": "not_configured",
            "matches": [],
            "note": "Gemini API key not configured; no independent results were fabricated.",
            "grounding_metadata": {},
        }
    try:
        from google import genai
        from google.genai import types
    except Exception:
        return {
            "provider": "gemini_grounding",
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "google-genai package is unavailable; no independent evidence was used.",
            "grounding_metadata": {},
        }

    query_target = f"Company name: {company_name}"
    if website_url:
        query_target += f"\nSubmitted website: {website_url}"
    prompt = (
        "Find public web references about this company. "
        "Return factual findings only from public sources. "
        "Focus on: official website URL, company name as shown publicly, "
        "public office/address/location references, and careers page URL if visible. "
        "Do not guess. Do not claim verification. If unknown, say unknown.\n\n"
        f"{query_target}\n\n"
        "Respond in plain text with short labeled lines: "
        "Official website: ...; Address/location reference: ...; Careers page: ...; Notes: ..."
    )

    try:
        # Avoid repeated retries (important for 429 quota exhaustion) while keeping integration intact.
        http_options = None
        try:
            http_options = types.HttpOptions(retry_options=types.HttpRetryOptions(attempts=1))
        except Exception:
            http_options = None
        client = genai.Client(api_key=api_key, http_options=http_options) if http_options else genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                tools=[types.Tool(google_search=types.GoogleSearch())],
                temperature=0.1,
            ),
        )
    except Exception as exc:
        msg = str(exc) or ""
        low = msg.lower()
        status_code = getattr(exc, "status_code", None) or getattr(exc, "code", None)
        is_quota = (
            status_code == 429
            or "resource_exhausted" in low
            or "quota" in low
            or "rate-limit" in low
            or "rate limit" in low
            or "429" in low
        )
        if is_quota:
            note = (
                "Google Search Grounding is unavailable because Gemini API quota/billing is not available right now. "
                "Independent web references were not used. Existing website checks still apply."
            )
        else:
            note = "Google Search Grounding is unavailable right now; independent web references were not used."
        return {
            "provider": "gemini_grounding",
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": note,
            "grounding_metadata": {},
            "model": model_name,
            "error_type": type(exc).__name__,
        }

    grounding_metadata = _extract_grounding_metadata(response)
    text = ""
    try:
        text = (getattr(response, "text", None) or "").strip()
    except Exception:
        text = ""

    matches = []
    seen_urls = set()
    # Primary evidence: grounding chunk source URLs (actual web sources returned by grounding).
    for chunk in (grounding_metadata.get("grounding_chunks") or []):
        uri = chunk.get("uri")
        safe_uri = _is_safe_source_url(uri) if uri else None
        if not safe_uri or safe_uri in seen_urls:
            continue
        seen_urls.add(safe_uri)
        matches.append({
            "title": chunk.get("title") or None,
            "url": safe_uri,
            "snippet": None,
            "confidence": "low",
            "evidence_category": "third_party_reference",
            "note": "Source returned by Google Search grounding; third-party reference only, unverified and not verified company identity or address.",
            "source_metadata": {"origin": "google_search_grounding_chunk"},
        })

    # Include the model's text as an unverified AI summary only when we have grounded sources.
    # This preserves useful context but never acts as proof.
    if text:
        matches.append({
            "title": f"Gemini grounded summary ({company_name})",
            "url": None,
            "snippet": text[:1000],
            "confidence": "low",
            "evidence_category": "ai_grounded_summary",
            "note": "AI-generated summary based on grounded search results; unverified and not proof of company identity or address.",
            "source_metadata": {"origin": "gemini_model_summary", "model": model_name},
        })

    status = "found" if (grounding_metadata.get("grounding_chunks") or text) else "unavailable"
    note = (
        "Google Search grounding returned public references. These are third-party/AI-assisted references only and were not treated as verified company identity or address."
        if status == "found"
        else "Gemini grounding returned no usable public references."
    )
    return {
        "provider": "gemini_grounding",
        "configured": True,
        "status": status,
        "matches": matches,
        "note": note,
        "grounding_metadata": grounding_metadata,
        "model": model_name,
    }


def _lookup_generic_json_evidence(company_name, website_url=None, cfg=None):
    cfg = cfg or _independent_search_config()
    provider = (cfg.get("provider") or "generic_json").strip().lower() or "generic_json"
    endpoint = cfg.get("endpoint")
    api_key = cfg.get("api_key")
    if not endpoint:
        return {
            "provider": provider,
            "configured": False,
            "status": "not_configured",
            "matches": [],
            "note": "Independent search provider not configured; no independent results were fabricated.",
            "grounding_metadata": {},
        }
    try:
        # endpoint safety: allow only public http(s) endpoints
        safe_endpoint = validate_public_url(normalize_url(endpoint))
    except Exception:
        return {
            "provider": provider,
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "Independent search endpoint was invalid or unsafe.",
            "grounding_metadata": {},
        }
    headers = {"User-Agent": "JobShieldAI/1.0"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    params = {"q": company_name, "company": company_name}
    # SearXNG JSON API requires format=json (public instances may return 403 otherwise).
    if provider in ("searxng", "searxng_json"):
        params["format"] = "json"
    if website_url:
        params["url"] = website_url
    try:
        resp = requests.get(safe_endpoint, params=params, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.RequestException:
        return {
            "provider": provider,
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "Independent search request failed; no independent evidence was used.",
            "grounding_metadata": {},
        }
    status = getattr(resp, "status_code", 0)
    if status != 200:
        return {
            "provider": provider,
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": f"Independent search provider returned HTTP {status}.",
            "grounding_metadata": {},
        }
    try:
        payload = resp.json()
    except Exception:
        return {
            "provider": provider,
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "Independent search response was invalid JSON.",
            "grounding_metadata": {},
        }
    matches = _normalize_independent_matches(payload)
    return {
        "provider": provider,
        "configured": True,
        "status": "found",
        "matches": matches,
        "note": "Independent search results are third-party references only and were not treated as verified company identity or address.",
        "grounding_metadata": {},
    }


def _lookup_independent_evidence(company_name, website_url=None):
    cfg = _independent_search_config()
    provider = cfg["provider"]

    # Explicit disable.
    if provider == "none":
        return {
            "provider": "none",
            "configured": False,
            "status": "not_configured",
            "matches": [],
            "note": "Independent search provider not configured; no independent results were fabricated.",
            "grounding_metadata": {},
        }

    gemini_providers = {"gemini", "gemini_grounding", "google_search_grounding", "google"}
    generic_providers = {"generic_json", "searxng", "searxng_json", "custom_json"}
    tavily_providers = {"tavily"}

    def _finalize_gemini(result):
        result.setdefault("grounding_metadata", {})
        result["matches"] = _normalize_independent_matches(result.get("matches") or [])
        has_grounded_source = any(
            isinstance(m, dict) and m.get("source_metadata", {}).get("origin") == "google_search_grounding_chunk"
            for m in result.get("matches", [])
        )
        if result.get("status") == "found" and not has_grounded_source and not any(m.get("evidence_category") == "ai_grounded_summary" for m in result.get("matches", [])):
            result["status"] = "unavailable"
        return result

    def _fallback_after_gemini_unavailable(gemini_result):
        # When Gemini is unavailable/quota-exhausted/failed, fall back deterministically.
        # Preserve existing behavior: configured generic JSON endpoint takes priority when present.
        if cfg.get("endpoint"):
            fallback = _lookup_generic_json_evidence(company_name, website_url=website_url, cfg={**cfg, "provider": "generic_json"})
            if fallback.get("status") == "found":
                fallback["note"] = (fallback.get("note") or "") + " (Used configurable fallback search provider because Gemini grounding was unavailable.)"
                fallback["fallback_from"] = "gemini_grounding"
                fallback["gemini_status"] = gemini_result.get("status")
                fallback["gemini_note"] = gemini_result.get("note")
                return fallback
            gemini_result["generic_fallback_status"] = fallback.get("status")
            gemini_result["generic_fallback_note"] = fallback.get("note")
            # If endpoint fallback failed but Tavily is configured, try Tavily as secondary fallback.
            if cfg.get("tavily_api_key"):
                tavily = _lookup_tavily_evidence(company_name, website_url=website_url, cfg=cfg)
                if tavily.get("status") == "found":
                    tavily["fallback_from"] = "gemini_grounding"
                    tavily["gemini_status"] = gemini_result.get("status")
                    tavily["gemini_note"] = gemini_result.get("note")
                    return tavily
                gemini_result["tavily_status"] = tavily.get("status")
                gemini_result["tavily_note"] = tavily.get("note")
            notes = [gemini_result.get("note") or "", "No configurable fallback search provider returned usable results."]
            if cfg.get("tavily_api_key"):
                notes.append("Tavily fallback was unavailable.")
            gemini_result["note"] = " ".join([n for n in notes if n]).strip()
            return gemini_result

        # No generic endpoint configured: use Tavily if configured.
        if cfg.get("tavily_api_key"):
            tavily = _lookup_tavily_evidence(company_name, website_url=website_url, cfg=cfg)
            if tavily.get("status") == "found":
                tavily["fallback_from"] = "gemini_grounding"
                tavily["gemini_status"] = gemini_result.get("status")
                tavily["gemini_note"] = gemini_result.get("note")
                return tavily
            gemini_result["tavily_status"] = tavily.get("status")
            gemini_result["tavily_note"] = tavily.get("note")
            gemini_result["note"] = " ".join([n for n in [gemini_result.get("note") or "", "Tavily fallback was unavailable."] if n]).strip()
            return gemini_result

        gemini_result["note"] = " ".join([n for n in [gemini_result.get("note") or "", "No fallback search provider was configured."] if n]).strip()
        return gemini_result

    # Auto mode: prefer Gemini when key is configured; fall back when Gemini unavailable.
    if provider in ("", "auto"):
        if cfg.get("gemini_api_key"):
            result = _finalize_gemini(_gemini_grounding_lookup(company_name, website_url=website_url, cfg=cfg))
            if result.get("status") == "unavailable":
                return _fallback_after_gemini_unavailable(result)
            return result
        # No Gemini key: use explicitly configured fallbacks.
        if cfg.get("tavily_api_key"):
            return _lookup_tavily_evidence(company_name, website_url=website_url, cfg=cfg)
        if cfg.get("endpoint"):
            return _lookup_generic_json_evidence(company_name, website_url=website_url, cfg={**cfg, "provider": "generic_json"})
        return {
            "provider": "none",
            "configured": False,
            "status": "not_configured",
            "matches": [],
            "note": "Independent search provider not configured; no independent results were fabricated.",
            "grounding_metadata": {},
        }

    # Gemini Google Search grounding (preferred integrated provider).
    if provider in gemini_providers:
        result = _finalize_gemini(_gemini_grounding_lookup(company_name, website_url=website_url, cfg=cfg))
        if result.get("status") == "unavailable":
            return _fallback_after_gemini_unavailable(result)
        return result

    if provider in tavily_providers:
        return _lookup_tavily_evidence(company_name, website_url=website_url, cfg=cfg)

    if provider in generic_providers:
        return _lookup_generic_json_evidence(company_name, website_url=website_url, cfg=cfg)

    return {
        "provider": provider,
        "configured": True,
        "status": "unavailable",
        "matches": [],
        "note": "Unsupported independent search provider configuration.",
        "grounding_metadata": {},
    }

    endpoint = cfg["endpoint"]
    api_key = cfg["api_key"]
    if not endpoint:
        return {
            "provider": provider,
            "configured": False,
            "status": "not_configured",
            "matches": [],
            "note": "Independent search provider not configured; no independent results were fabricated.",
            "grounding_metadata": {},
        }
    try:
        # endpoint safety: allow only public http(s) endpoints
        safe_endpoint = validate_public_url(normalize_url(endpoint))
    except Exception:
        return {
            "provider": provider,
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "Independent search endpoint was invalid or unsafe.",
            "grounding_metadata": {},
        }
    headers = {"User-Agent": "JobShieldAI/1.0"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    params = {"q": company_name, "company": company_name}
    if website_url:
        params["url"] = website_url
    try:
        resp = requests.get(safe_endpoint, params=params, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.RequestException:
        return {
            "provider": provider,
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "Independent search request failed; no independent evidence was used.",
            "grounding_metadata": {},
        }
    status = getattr(resp, "status_code", 0)
    if status != 200:
        return {
            "provider": provider,
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": f"Independent search provider returned HTTP {status}.",
            "grounding_metadata": {},
        }
    try:
        payload = resp.json()
    except Exception:
        return {
            "provider": provider,
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "note": "Independent search response was invalid JSON.",
            "grounding_metadata": {},
        }
    matches = _normalize_independent_matches(payload)
    return {
        "provider": provider,
        "configured": True,
        "status": "found",
        "matches": matches,
        "note": "Independent search results are third-party references only and were not treated as verified company identity or address.",
        "grounding_metadata": {},
    }



def verify_company(company_name, website_url=None, job_title=None, fetch_func=None, timeout=None):
    if isinstance(job_title, dict) and fetch_func is None:
        # unlikely, but be tolerant
        fetch_func = job_title
        job_title = None
    if callable(website_url) and fetch_func is None and job_title is None:
        fetch_func = website_url
        website_url = None
    if fetch_func is None:
        fetch_func = fetch_page

    checked_at = _now_iso()
    result = _empty_result(company_name=company_name, submitted_url=website_url, status=STATUS_UNABLE, reason="", checked_at=checked_at)
    result["job_check"] = _make_job_check("not_requested", "No job title was provided for verification.") if not job_title else _make_job_check("not_run", "Job title verification has not run.")

    candidates = _candidate_urls(company_name, website_url)
    for c in candidates:
        c.setdefault("checked", False)
        c.setdefault("accessible", None)
        c.setdefault("note", "Not checked.")
    result["candidates"] = candidates

    submitted_normalized = None
    recognized_domain = None
    if website_url:
        try:
            submitted_normalized = validate_public_url(normalize_url(website_url))
            result["submitted_url"] = submitted_normalized
            recognized_domain = urlsplit(submitted_normalized).hostname or registrable_domain(submitted_normalized)
        except (UnsafeURLError, VerificationError, ValueError) as exc:
            result["status"] = STATUS_UNABLE
            result["status_reason"] = f"The submitted website URL could not be checked safely: {exc}"
            result["checks"].append({"label": "Submitted URL", "result": "invalid", "detail": result["status_reason"], "source": None})
            result["evidence_summary"] = [result["status_reason"]]
            result["job_check"] = _make_job_check("cannot_confirm", "The website could not be checked, so the job title could not be confirmed.")
            result["website_identity"] = {"recognized_domain": None, "access_status": "invalid"}
            result["limitations"] = [result["status_reason"]]
            result["official_website_confirmed"] = False
            result["independent_evidence"] = _lookup_independent_evidence(company_name, website_url)
            result["unavailable_checks"] = [c for c in result["checks"] if c.get("result") == "unavailable"]
            return result
    else:
        result["submitted_url"] = None

    if submitted_normalized:
        result["website_identity"] = {"recognized_domain": recognized_domain, "access_status": "unknown"}
        result["domain_identity"] = _domain_identity(company_name, submitted_normalized)
    else:
        result["website_identity"] = {"recognized_domain": None, "access_status": "not_provided"}

    if not candidates:
        result["status"] = STATUS_UNABLE
        result["status_reason"] = "No website URL was provided and no candidate domains could be checked."
        result["checks"].append({"label": "Website availability", "result": "unavailable", "detail": result["status_reason"], "source": None})
        result["limitations"] = [result["status_reason"]]
        result["independent_evidence"] = _lookup_independent_evidence(company_name, submitted_normalized)
        result["unavailable_checks"] = [c for c in result["checks"] if c.get("result") == "unavailable"]
        result["evidence_summary"] = [result["status_reason"]]
        return result

    primary_error = None
    primary_page = None
    primary_info = None
    selected_page = None
    selected_info = None
    selected_url = None
    selected_candidate = None
    used_candidate = False
    access_denied_primary = False
    blocked_primary = False
    fallback_attempted = False
    fallback_used = False
    fallback_errors = []

    # Try submitted/candidates in order
    for idx, candidate in enumerate(candidates):
        candidate["checked"] = True
        page, err = _safe_fetch(fetch_func, candidate["url"], timeout=timeout)
        if err is None:
            info = parse_page(page)
            status_code = page.get("status_code")
            if status_code == 200 and _is_blocked_or_challenge_page(info, page):
                note = "HTTP 200 response contained a blocked/CAPTCHA challenge; page content could not be checked."
                candidate["accessible"] = False
                candidate["http_status"] = 200
                candidate["final_url"] = page.get("url") or candidate["url"]
                candidate["title"] = info.get("title") or None
                candidate["note"] = note
                if idx == 0 and submitted_normalized:
                    blocked_primary = True
                    primary_error = FetchError(note, status_code=200)
                if submitted_normalized:
                    break
                continue
            candidate["accessible"] = True
            candidate["http_status"] = status_code
            candidate["final_url"] = page.get("url") or candidate["url"]
            candidate["title"] = info.get("title") or None
            candidate["note"] = "Fetched successfully."
            selected_page = page
            selected_info = info
            selected_url = page.get("url") or candidate["url"]
            selected_candidate = candidate
            used_candidate = (website_url is None) or (
                candidate["label"] == "Candidate website"
                and candidate["url"] != submitted_normalized
            )
            if idx == 0 and submitted_normalized:
                primary_page, primary_info = page, info
            break
        candidate["accessible"] = False
        candidate["http_status"] = getattr(err, "status_code", None)
        candidate["final_url"] = candidate.get("url")
        candidate["title"] = None
        candidate["note"] = str(err)
        if idx == 0 and submitted_normalized:
            primary_error = err
            access_denied_primary = (
                isinstance(err, FetchError)
                and (
                    getattr(err, "status_code", None) == 403
                    or "403" in str(err).lower()
                    or "access denied" in str(err).lower()
                )
            )
        if submitted_normalized:
            break
    # 403 fallback logic for submitted URL
    if submitted_normalized and primary_page is None and (access_denied_primary or blocked_primary):
        fallback_attempted = True
        for furl in _careers_fallback_urls(submitted_normalized):
            fpage, ferr = _safe_fetch(fetch_func, furl, timeout=timeout)
            if ferr is not None:
                fallback_errors.append((furl, ferr))
                continue
            finfo = parse_page(fpage)
            if fpage.get("status_code") == 200 and _is_blocked_or_challenge_page(finfo, fpage):
                fallback_errors.append((furl, FetchError("Fallback returned a blocked/CAPTCHA challenge.", status_code=200)))
                continue
            matched, matched_names, conflicts = _identity_match(company_name, furl, finfo)
            has_support = matched or _page_mentions_job_title(finfo, job_title) or bool(finfo.get("emails") or finfo.get("phones") or finfo.get("addresses"))
            # require some company-name/supporting evidence; do not accept unrelated page
            if has_support and not (conflicts and not matched):
                selected_page = fpage
                selected_info = finfo
                selected_url = fpage.get("url") or furl
                selected_candidate = {"label": _classify_source_url(furl, fallback=True), "url": furl}
                fallback_used = True
                break
            else:
                fallback_errors.append((furl, FetchError("Fallback page did not provide usable company evidence.")))
        # Same-domain official FAQ/investor fallback when main site blocked (evidence-backed only)
        if not fallback_used:
            base = urlsplit(submitted_normalized)
            base_domain = registrable_domain(submitted_normalized)
            faq_candidates = [
                f"{base.scheme}://{base_domain}/investors/faqs",
                f"{base.scheme}://{base_domain}/investors/faq",
                f"{base.scheme}://www.{base_domain}/investors/faqs",
                f"{base.scheme}://www.{base_domain}/investors/faq",
            ]
            seen_faq = set()
            for furl in faq_candidates:
                if furl in seen_faq:
                    continue
                seen_faq.add(furl)
                try:
                    safe_furl = validate_public_url(normalize_url(furl))
                except Exception:
                    continue
                if registrable_domain(safe_furl) != base_domain:
                    continue
                fpage, ferr = _safe_fetch(fetch_func, safe_furl, timeout=timeout)
                if ferr is not None:
                    fallback_errors.append((safe_furl, ferr))
                    continue
                finfo = parse_page(fpage)
                if fpage.get("status_code") == 200 and _is_blocked_or_challenge_page(finfo, fpage):
                    fallback_errors.append((safe_furl, FetchError("Fallback returned a blocked/CAPTCHA challenge.", status_code=200)))
                    continue
                matched, matched_names, conflicts = _identity_match(company_name, safe_furl, finfo)
                has_address = bool((finfo.get("addresses") or []) or ((finfo.get("contact_details") or {}).get("addresses") or []))
                has_support = matched or has_address
                if has_support and not (conflicts and not matched):
                    selected_page = fpage
                    selected_info = finfo
                    selected_url = fpage.get("url") or safe_furl
                    selected_candidate = {"label": _classify_source_url(safe_furl, fallback=True), "url": safe_furl}
                    fallback_used = True
                    break
                else:
                    fallback_errors.append((safe_furl, FetchError("Fallback page did not provide usable company evidence.")))

    primary_access_limited = bool(access_denied_primary or blocked_primary)
    primary_access_status = 403 if access_denied_primary else 200
    primary_access_description = (
        "HTTP 403 (access denied)"
        if access_denied_primary
        else "HTTP 200 blocked/CAPTCHA challenge"
    )
    primary_access_note = (
        str(primary_error)
        if primary_error
        else f"The submitted website returned {primary_access_description}."
    )
    primary_access_label = (
        "Submitted website (not accessible; HTTP 403)"
        if access_denied_primary
        else "Submitted website (blocked/CAPTCHA response)"
    )
    result["primary_access_denied"] = bool(access_denied_primary)
    result["primary_blocked"] = bool(blocked_primary)
    result["fallback_attempted"] = bool(fallback_attempted)
    result["fallback_used"] = bool(fallback_used)

    sources = []
    source_urls = []
    checks = []
    matching = []
    conflicts = []
    evidence_summary = []
    contact_details = {"emails": [], "phones": [], "addresses": []}
    technical_checks = []
    limitations = []
    independent_evidence = _lookup_independent_evidence(company_name, submitted_normalized or website_url)

    def add_limitation(msg):
        if msg and msg not in limitations:
            limitations.append(msg)

    if selected_page is None:
        # no accessible evidence
        if submitted_normalized:
            result["domain"] = registrable_domain(submitted_normalized)
        elif candidates:
            result["domain"] = registrable_domain(candidates[0]["url"])
        issue = _technical_issue_from_error(primary_error) if primary_error else {"kind": "unavailable", "detail": "The website could not be checked.", "status_code": None}
        if primary_access_limited:
            result["website_identity"] = {"recognized_domain": recognized_domain or (urlsplit(submitted_normalized).hostname if submitted_normalized else None), "access_status": "access_denied" if access_denied_primary else "blocked_page"}
            _add_source(sources, source_urls, primary_access_label, submitted_normalized, accessible=False, note=primary_access_note)
            _add_check(checks, "Submitted website access", "access_denied", f"The submitted website could not be checked: {primary_access_description}. {primary_access_note}", source=submitted_normalized)
            technical_detail = (
                f"HTTP 200: Blocked/CAPTCHA response (content unavailable). {primary_access_note}"
                if blocked_primary else primary_access_note
            )
            technical_checks.append({"label": "Submitted website access", "result": "access_denied" if access_denied_primary else "blocked_page", "detail": technical_detail, "source": submitted_normalized, "status_code": primary_access_status})
            for furl, ferr in fallback_errors:
                label = _classify_source_url(furl, fallback=True)
                detail = str(ferr)
                detail_lower = detail.lower()
                if isinstance(ferr, FetchError) and ("dns" in detail_lower or "resolve" in detail_lower):
                    label = f"{label} (DNS)"
                _add_source(sources, source_urls, label, furl, accessible=False, note=detail)
                ferr_issue = _technical_issue_from_error(ferr)
                technical_checks.append({"label": label, "result": ferr_issue.get("kind", "error"), "detail": detail, "source": furl, "status_code": ferr_issue.get("status_code")})
            if fallback_attempted and not fallback_used:
                _add_check(checks, "Same-domain fallback", "not_found", "Fallback same-domain pages were checked but did not provide sufficient accessible evidence.", source=submitted_normalized)

            # For HTTP 403 / blocked primary, try trusted public sources for address evidence only.
            # 1) Same-domain trusted pages (existing behavior). 2) Trusted external sources from grounding metadata.
            # Never guesses, never uses AI text as address evidence, never upgrades status to Verified.
            discovered_addresses = []
            discovered_address_source = None
            contact_info = _contact_info_from_details(contact_details)
            if submitted_normalized:
                addr_details, addr_sources = _discover_address_evidence(
                    company_name,
                    submitted_normalized,
                    fetch_func,
                    timeout=timeout,
                    existing_page_data=None,
                    independent_evidence=independent_evidence,
                    max_pages=4,
                )
                discovered_addresses = [a for a in (addr_details.get("addresses") or []) if isinstance(a, dict) and not _is_placeholder_address(a.get("value"))]
                if discovered_addresses:
                    _merge_contact_details(contact_details, addr_details)
                    contact_info = _contact_info_from_details(contact_details)
                    for src in addr_sources:
                        _add_source(sources, source_urls, src.get("label", "Trusted public page"), src.get("url"), accessible=src.get("accessible"), note=src.get("note"), origin=src.get("origin", "website"))
                    discovered_address_source = (discovered_addresses[0].get("sources") or [None])[0]
                # If same-domain pages were inaccessible, try trusted external grounded sources.
                if not discovered_addresses:
                    ext_details, ext_sources = _discover_external_address_evidence(
                        company_name,
                        submitted_normalized,
                        fetch_func,
                        timeout=timeout,
                        independent_evidence=independent_evidence,
                        max_pages=3,
                    )
                    ext_addresses = [a for a in (ext_details.get("addresses") or []) if isinstance(a, dict) and not _is_placeholder_address(a.get("value"))]
                    if ext_addresses:
                        _merge_contact_details(contact_details, ext_details)
                        contact_info = _contact_info_from_details(contact_details)
                        discovered_addresses = ext_addresses
                        for src in ext_sources:
                            _add_source(sources, source_urls, src.get("label", "Trusted external source"), src.get("url"), accessible=src.get("accessible"), note=src.get("note"), origin=src.get("origin", "external_evidence"))
                        discovered_address_source = (ext_addresses[0].get("sources") or [None])[0]

            # unavailable (not negative) content checks
            _add_check(checks, "Domain recognition", "recognized", f"Submitted domain identified ({recognized_domain}); domain recognition does not independently confirm company ownership.", source=submitted_normalized)
            _add_check(checks, "Company identity evidence", "unavailable", f"Company identity evidence could not be checked because the website returned {primary_access_description}.", source=submitted_normalized)
            _add_check(checks, "Careers page", "unavailable", f"Could not check whether an official careers page exists because the website returned {primary_access_description}.", source=submitted_normalized)
            _add_check(checks, "Public contact information", "unavailable", f"Public contact information could not be checked because the website returned {primary_access_description}.", source=submitted_normalized)
            if discovered_addresses:
                _add_check(checks, "Company address", "found", "A company address was found on an accessible trusted public page, but the main website could not be fully verified.", source=discovered_address_source)
            else:
                providers_unavailable = independent_evidence.get("status") == "unavailable"
                if providers_unavailable:
                    _add_check(checks, "Company address", "unavailable", f"Company address could not be independently confirmed because the website returned {primary_access_description} and independent public-search providers were unavailable. No address was fabricated.", source=submitted_normalized)
                else:
                    _add_check(checks, "Company address", "unavailable", f"Company address could not be checked because the website returned {primary_access_description}.", source=submitted_normalized)
            result["status"] = STATUS_UNABLE
            result["official_website"] = None
            result["official_website_confirmed"] = False
            result["status_reason"] = (
                f"The submitted website returned {primary_access_description}. Fallback same-domain checks did not provide enough accessible evidence to verify the company. "
                "This access restriction reflects a technical limitation, not that the company is fake; it is not proof of fraud."
            )
            if discovered_addresses:
                result["status_reason"] = result["status_reason"] + " A public address reference was found on a trusted public source, but it does not verify the company."
            elif independent_evidence.get("status") == "unavailable":
                result["status_reason"] = result["status_reason"] + " Independent public-search providers were unavailable, so no independent address could be confirmed."
            result["job_check"] = _make_job_check("cannot_confirm", "The submitted website could not be accessed, so the job title could not be independently confirmed.")
            add_limitation(f"Submitted website returned {primary_access_description}; website content could not be fully checked.")
            add_limitation("This technical access issue is not proof the company is fake or illegitimate.")
            if discovered_addresses:
                add_limitation("Address was sourced from an accessible trusted public source; address evidence is unverified and does not confirm company legitimacy.")
            elif independent_evidence.get("status") == "unavailable":
                add_limitation("Independent public-search/address providers were unavailable; absence of an address is not proof it does not exist.")
            result["technical_checks"] = technical_checks
            result["limitations"] = limitations
            result["checks"] = checks
            result["sources"] = sources
            result["source_urls"] = source_urls
            result["contact_info"] = contact_info
            result["contact_details"] = contact_details
            result["evidence_summary"] = [result["status_reason"]]
            result["independent_evidence"] = independent_evidence
            result["unavailable_checks"] = [c for c in checks if c.get("result") == "unavailable"]
            if result.get("domain_identity") is None and submitted_normalized:
                result["domain_identity"] = _domain_identity(company_name, submitted_normalized)
            return result

        # non-403 failure / no candidates accessible
        err = primary_error
        if err is None and not submitted_normalized and candidates:
            err = FetchError("No candidate website could be reached.")
        detail = str(err) if err else "The website could not be reached."
        issue = _technical_issue_from_error(err) if err else issue
        access_status = "dns_failure" if issue.get("kind") == "dns_failure" else ("timeout" if issue.get("kind") == "timeout" else "error")
        result["website_identity"] = {"recognized_domain": recognized_domain or (urlsplit(submitted_normalized).hostname if submitted_normalized else (registrable_domain(candidates[0]["url"]) if candidates else None)), "access_status": access_status}
        _add_source(sources, source_urls, "Submitted website" if submitted_normalized else "Candidate website", submitted_normalized or (candidates[0]["url"] if candidates else None), accessible=False, note=detail)
        _add_check(checks, "Website availability", "error", detail, source=submitted_normalized or (candidates[0]["url"] if candidates else None))
        technical_checks.append({"label": "Website availability", "result": issue.get("kind", "error"), "detail": detail, "source": submitted_normalized or (candidates[0]["url"] if candidates else None), "status_code": issue.get("status_code")})
        _add_check(checks, "Domain recognition", "recognized" if submitted_normalized else "not_available", (f"Submitted domain identified ({recognized_domain}); domain recognition does not independently confirm company ownership." if submitted_normalized else "No submitted domain was available."), source=submitted_normalized)
        _add_check(checks, "Company identity evidence", "unavailable", "Company identity evidence could not be checked because the website could not be accessed.", source=submitted_normalized)
        _add_check(checks, "Careers page", "unavailable", "Could not check whether an official careers page exists because the website could not be accessed.", source=submitted_normalized)
        _add_check(checks, "Public contact information", "unavailable", "Public contact information could not be checked because the website could not be accessed.", source=submitted_normalized)
        _add_check(checks, "Company address", "unavailable", "Company address could not be checked because the website could not be accessed.", source=submitted_normalized)
        result["status"] = STATUS_UNABLE
        result["official_website"] = None
        result["official_website_confirmed"] = False
        add_limitation(f"Technical issue prevented website verification: {detail}")
        if issue.get("kind") == "dns_failure":
            add_limitation("DNS resolution failed; this is a technical limitation, not proof the company is fake.")
        if issue.get("kind") == "timeout":
            add_limitation("The website request timed out; this is a technical limitation, not proof the company is fake.")
        result["status_reason"] = f"The website could not be verified because of a technical issue: {detail}"
        result["job_check"] = _make_job_check("cannot_confirm", "The website could not be accessed, so the job title could not be independently confirmed.")
        result["checks"] = checks
        result["sources"] = sources
        result["source_urls"] = source_urls
        result["evidence_summary"] = [result["status_reason"]]
        result["technical_checks"] = technical_checks
        result["limitations"] = limitations
        result["independent_evidence"] = independent_evidence
        result["unavailable_checks"] = [c for c in checks if c.get("result") == "unavailable"]
        if submitted_normalized and result.get("domain_identity") is None:
            result["domain_identity"] = _domain_identity(company_name, submitted_normalized)
        return result

    # We have accessible page evidence
    info = selected_info
    page = selected_page
    page_url = selected_url
    result["domain"] = (urlsplit(page_url).hostname or registrable_domain(page_url))
    result["website_identity"] = {"recognized_domain": recognized_domain or (urlsplit(submitted_normalized).hostname if submitted_normalized else (urlsplit(page_url).hostname or registrable_domain(page_url))), "access_status": "accessible" if not primary_access_limited else ("access_denied_with_fallback" if access_denied_primary else "blocked_challenge_with_fallback")}
    if submitted_normalized:
        result["domain_identity"] = _domain_identity(company_name, submitted_normalized)
    else:
        result["domain_identity"] = _domain_identity(company_name, page_url)
    _add_source(sources, source_urls, selected_candidate.get("label", "Website") if selected_candidate.get("label") not in ("Submitted website URL","Website") else _classify_source_url(page_url, content_type=page.get("content_type"), official_url=submitted_normalized or page_url), page_url, accessible=True, note="Accessible page fetched for verification.", origin=('official_domain' if _is_official_domain_url(page_url, submitted_normalized or page_url) else 'website'))

    matched, matched_names, conflict_names = _identity_match(company_name, page_url, info)
    for name in matched_names:
        matching.append({"field": "company_name", "value": name, "source": page_url})
    for name in conflict_names:
        conflicts.append(f"Page identity '{name}' conflicts with submitted company name '{company_name}'.")

    contact_details = _merge_contact_details(contact_details, info.get("contact_details"))
    contact_info = _contact_info_from_details(contact_details)

    # careers discovery
    careers_link = None
    try:
        careers_links = find_careers_links(page)
    except Exception:
        careers_links = []
    # if none found on page, try common same-site paths only by inference from links; no blind fetch beyond found links
    if careers_links:
        careers_link = careers_links[0]

    careers_page_data = None
    careers_info = None
    if careers_link:
        cpage, cerr = _safe_fetch(fetch_func, careers_link, timeout=timeout)
        if cerr is None:
            careers_page_data = cpage
            careers_info = parse_page(cpage)
            careers_link = cpage.get("url") or careers_link
            _add_source(sources, source_urls, _classify_source_url(careers_link, content_type=cpage.get("content_type"), official_url=submitted_normalized or page_url), careers_link, accessible=True, note="Accessible careers page found.", origin=('official_domain' if _is_official_domain_url(careers_link, submitted_normalized or page_url) else 'website'))
            _merge_contact_details(contact_details, careers_info.get("contact_details"))
            contact_info = _contact_info_from_details(contact_details)
            # if careers page clearly belongs to different company, record conflict
            c_matched, c_names, c_conflicts = _identity_match(company_name, careers_link, careers_info)
            if c_matched and not matched:
                matched = True
                for n in c_names:
                    matching.append({"field": "company_name", "value": n, "source": careers_link})
            for n in c_conflicts:
                conflicts.append(f"Careers page identity '{n}' conflicts with submitted company name '{company_name}'.")
        else:
            _add_source(sources, source_urls, _classify_source_url(careers_link, official_url=submitted_normalized or page_url), careers_link, accessible=False, note=str(cerr), origin=('official_domain' if _is_official_domain_url(careers_link, submitted_normalized or page_url) else 'website'))
            _add_check(checks, "Careers page", "error", f"A careers link was found but could not be accessed: {cerr}", source=careers_link)
            cerr_issue = _technical_issue_from_error(cerr)
            technical_checks.append({"label": "Careers page access", "result": cerr_issue.get("kind", "error"), "detail": str(cerr), "source": careers_link, "status_code": cerr_issue.get("status_code")})
            add_limitation(f"Careers page could not be fully checked: {cerr}")
            careers_link = None
    elif _looks_like_careers(page_url):
        careers_page_data = page
        careers_info = info
        careers_link = page_url
        _add_source(sources, source_urls, _classify_source_url(page_url, content_type=page.get("content_type"), official_url=submitted_normalized or page_url), page_url, accessible=True, note="Submitted/selected page is a careers/jobs page.", origin=('official_domain' if _is_official_domain_url(page_url, submitted_normalized or page_url) else 'website'))

    has_contact = bool(contact_info["emails"] or contact_info["phones"] or contact_info["addresses"])
    has_careers = bool(careers_link)

    # On 403/blocked primary with fallback evidence, also look for trusted same-domain address/contact pages.
    if primary_access_limited and not contact_info["addresses"]:
        addr_details, addr_sources = _discover_address_evidence(
            company_name,
            submitted_normalized or page_url,
            fetch_func,
            timeout=timeout,
            existing_page_data=page,
            independent_evidence=independent_evidence,
            max_pages=4,
        )
        discovered_addresses = [a for a in (addr_details.get("addresses") or []) if isinstance(a, dict) and not _is_placeholder_address(a.get("value"))]
        if discovered_addresses:
            _merge_contact_details(contact_details, addr_details)
            contact_info = _contact_info_from_details(contact_details)
            for src in addr_sources:
                _add_source(sources, source_urls, src.get("label", "Trusted public page"), src.get("url"), accessible=src.get("accessible"), note=src.get("note"), origin=src.get("origin", "website"))
        if not discovered_addresses:
            ext_details, ext_sources = _discover_external_address_evidence(
                company_name,
                submitted_normalized or page_url,
                fetch_func,
                timeout=timeout,
                independent_evidence=independent_evidence,
                max_pages=3,
            )
            ext_addresses = [a for a in (ext_details.get("addresses") or []) if isinstance(a, dict) and not _is_placeholder_address(a.get("value"))]
            if ext_addresses:
                _merge_contact_details(contact_details, ext_details)
                contact_info = _contact_info_from_details(contact_details)
                for src in ext_sources:
                    _add_source(sources, source_urls, src.get("label", "Trusted external source"), src.get("url"), accessible=src.get("accessible"), note=src.get("note"), origin=src.get("origin", "external_evidence"))

    has_contact = bool(contact_info["emails"] or contact_info["phones"] or contact_info["addresses"])

    # checks
    domain_label = recognized_domain or (urlsplit(submitted_normalized).hostname if submitted_normalized else (urlsplit(page_url).hostname or registrable_domain(page_url)))
    _add_check(checks, "Domain recognition", "recognized", f"Submitted domain identified ({domain_label}); domain recognition does not independently confirm company ownership.", source=submitted_normalized or page_url)
    if matched:
        _add_check(checks, "Company identity evidence", "matched", "The accessible website contains company-name evidence matching the submitted company.", source=page_url)
    else:
        if conflicts:
            _add_check(checks, "Company identity evidence", "conflict", "The accessible website content conflicts with the submitted company name.", source=page_url)
        else:
            _add_check(checks, "Company identity evidence", "not_found", "The accessible website did not provide enough company-name evidence to confirm a match.", source=page_url)

    if has_careers:
        _add_check(checks, "Careers page", "found", "An accessible careers/jobs page was found.", source=careers_link)
    else:
        if not any(c.get("label") == "Careers page" for c in checks):
            if primary_access_limited:
                _add_check(checks, "Careers page", "unavailable", f"Could not check whether an official careers page exists because the submitted website returned {primary_access_description}.", source=submitted_normalized or page_url)
            else:
                _add_check(checks, "Careers page", "not_found", "No accessible careers/jobs page was found on the website.", source=page_url)

    if has_contact:
        _add_check(checks, "Public contact information", "found", "Public contact details were found on accessible pages.", source=page_url)
    else:
        if primary_access_limited and not fallback_used:
            _add_check(checks, "Public contact information", "unavailable", f"Public contact information could not be checked because the submitted website returned {primary_access_description}.", source=submitted_normalized or page_url)
        else:
            _add_check(checks, "Public contact information", "not_found", "No public contact details were found on accessible pages.", source=page_url)

    if contact_info["addresses"]:
        _add_check(checks, "Company address", "found", "A company address was found on accessible pages.", source=(contact_details["addresses"][0].get("sources") or [page_url])[0])
    else:
        if primary_access_limited and not fallback_used:
            _add_check(checks, "Company address", "unavailable", f"Company address could not be checked because the submitted website returned {primary_access_description}.", source=submitted_normalized or page_url)
        else:
            _add_check(checks, "Company address", "not_found", "No company address was found on accessible pages.", source=page_url)

    # job check
    if job_title and str(job_title).strip():
        result_job = _evaluate_job(job_title, careers_page_data, careers_info, fetch_func, sources, source_urls, timeout=timeout)
    else:
        result_job = _make_job_check("not_requested", "No job title was provided for verification.")
    result["job_check"] = result_job

    # determine status
    has_conflict = bool(conflicts) and not matched
    if primary_access_limited and fallback_used:
        # Special 403+fallback case: submitted URL was not accessible; fallback is supporting evidence only.
        result["official_website"] = None
        result["official_website_confirmed"] = False
        # domain should reflect accessible evidence domain per test
        result["domain"] = registrable_domain(page_url)
        result["careers_page"] = careers_link
        has_supporting = matched or has_contact or has_careers or (result_job.get("result") in ("terms_only", "exact_listing_match"))
        result["status"] = STATUS_PARTIALLY if has_supporting else STATUS_UNABLE
        _add_source(sources, source_urls, primary_access_label, submitted_normalized, accessible=False, note=primary_access_note)
        _add_check(checks, "Submitted website access", "access_denied", f"The submitted website could not be checked: {primary_access_description}. {primary_access_note}", source=submitted_normalized)
        technical_detail = (
            f"HTTP 200: Blocked/CAPTCHA response (content unavailable). {primary_access_note}"
            if blocked_primary else primary_access_note
        )
        technical_checks.append({"label": "Submitted website access", "result": "access_denied" if access_denied_primary else "blocked_page", "detail": technical_detail, "source": submitted_normalized, "status_code": primary_access_status})
        fallback_label = _classify_source_url(page_url, fallback=True, content_type=page.get("content_type"), official_url=submitted_normalized or page_url)
        _add_source(sources, source_urls, fallback_label, page_url, accessible=True, note="Fallback same-domain page provided accessible evidence.", origin=('official_domain' if _is_official_domain_url(page_url, submitted_normalized or page_url) else 'website'))
        result["status_reason"] = (
            f"The submitted website returned {primary_access_description}, but an accessible same-domain fallback page provided limited public evidence. "
            "The company identity is not confirmed, and this is not independent confirmation of the official company website. This access restriction reflects a technical limitation, not that the company is fake."
        )
        add_limitation(f"Submitted website returned {primary_access_description}; primary website content could not be fully checked.")
        add_limitation("Fallback evidence came from a same-domain page and is limited, not independent confirmation.")
        if result["status"] == STATUS_UNABLE:
            result["official_website"] = None
            result["status_reason"] = (
                f"The submitted website returned {primary_access_description}. Fallback same-domain checks were attempted but did not provide enough accessible evidence to verify the company. "
                "This access restriction reflects a technical limitation, not that the company is fake; it is not proof of fraud."
            )
    else:
        if has_conflict:
            result["status"] = STATUS_UNVERIFIED
            result["official_website"] = None
            result["official_website_confirmed"] = False
            result["status_reason"] = "The reachable website content conflicts with the submitted company name; a reachable website alone is not proof of identity."
        elif matched and has_contact and has_careers and not used_candidate:
            result["status"] = STATUS_VERIFIED
            result["official_website"] = page_url
            result["official_website_confirmed"] = True
            result["status_reason"] = "The official website was accessible and public evidence matched the submitted company name."
        elif matched and used_candidate:
            result["status"] = STATUS_PARTIALLY
            result["official_website"] = page_url
            result["official_website_confirmed"] = False
            result["status_reason"] = "A candidate company website was found and partially matched public evidence, but this is not full independent confirmation."
        elif matched:
            result["status"] = STATUS_PARTIALLY
            result["official_website"] = page_url
            result["official_website_confirmed"] = False
            result["status_reason"] = "The website was accessible and partially matched the submitted company, but some verification evidence was missing."
        else:
            # reachable but not matching
            result["status"] = STATUS_UNVERIFIED
            result["official_website"] = None
            result["official_website_confirmed"] = False
            result["status_reason"] = "The website was reachable, but the available evidence did not confirm the submitted company; a reachable website alone is not proof."
        result["careers_page"] = careers_link

    # for 403 fallback case, ensure careers_page/domain already set appropriately
    if primary_access_limited and fallback_used:
        result["careers_page"] = careers_link
        result["domain"] = (urlsplit(page_url).hostname or registrable_domain(page_url))

    result["contact_info"] = contact_info
    result["contact_details"] = contact_details
    result["checks"] = checks
    result["matching"] = matching
    result["conflicts"] = conflicts
    result["sources"] = sources
    result["source_urls"] = source_urls
    result["technical_checks"] = technical_checks
    result["limitations"] = limitations
    result["independent_evidence"] = independent_evidence
    result["unavailable_checks"] = [c for c in checks if c.get("result") == "unavailable"]

    # independent evidence must never auto-verify; only annotate
    if independent_evidence.get("status") == "found" and independent_evidence.get("matches"):
        add_limitation("Independent search results are third-party references only and were not treated as verified company identity or address.")
        result["limitations"] = limitations
        # conflicting independent refs must not verify
        if any(m.get("url") and submitted_normalized and registrable_domain(m.get("url")) != registrable_domain(submitted_normalized) for m in independent_evidence.get("matches", []) if isinstance(m, dict)):
            if result.get("status") == STATUS_VERIFIED:
                result["status"] = STATUS_PARTIALLY
                result["official_website_confirmed"] = False
                result["status_reason"] = result["status_reason"] + " Independent third-party references were conflicting/unverified and were not used as proof."

    summary = [result["status_reason"]]
    if result.get("official_website"):
        summary.append(f"Official website: {result['official_website']}")
    if result.get("careers_page"):
        summary.append(f"Careers page: {result['careers_page']}")
    if result_job.get("result"):
        summary.append(f"Job check: {result_job.get('result')}")
    if limitations:
        summary.extend(limitations[:2])
    result["evidence_summary"] = summary

    # final safety: never mark verified on 403 primary access denied path
    if primary_access_limited and result["status"] == STATUS_VERIFIED:
        result["status"] = STATUS_PARTIALLY
        result["official_website_confirmed"] = False
        result["status_reason"] = (
            f"Limited evidence was found through fallback sources, but the submitted website returned {primary_access_description}; this is not full verification."
        )

    # ensure unavailable_checks present
    result["unavailable_checks"] = [c for c in result.get("checks", []) if c.get("result") == "unavailable"]
    return result


def _evaluate_job(job_title, careers_page_data, careers_info, fetch_func, sources, source_urls, timeout=None):
    if not job_title or not str(job_title).strip():
        return _make_job_check("not_requested", "No job title was provided for verification.")
    if not careers_page_data or not careers_info:
        return _make_job_check("no_careers_page", "No accessible careers page was available to check this job title.")
    job_title = str(job_title).strip()
    careers_url = careers_info.get("source_url") or careers_page_data.get("url")
    mentioned = _page_mentions_job_title(careers_info, job_title)
    links = _find_job_links_from_html(careers_page_data, careers_url, job_title)
    # Try accessible listing links for exact match
    for link in links:
        try:
            listing_page = _call_fetch(fetch_func, link, timeout=timeout)
        except (FetchError, UnsafeURLError, requests.RequestException, TypeError):
            continue
        listing_info = parse_page(listing_page)
        if _listing_has_exact_title(listing_info, job_title):
            _add_source(sources, source_urls, "Job listing page", listing_page.get("url") or link, accessible=True, note="Accessible job listing page used for exact title check.")
            return _make_job_check(
                "exact_listing_match",
                "An accessible job listing page matched the exact title, but this does not prove or independently confirm the listing is legitimate.",
                source=listing_page.get("url") or link,
                listing_url=listing_page.get("url") or link,
            )
    if links:
        # links existed but none were accessible / exact-confirmed
        # if page mentions title, still cannot confirm listing
        return _make_job_check(
            "cannot_confirm",
            "A possible job listing link was found, but no individual listing could be accessed or independently confirmed. The role is not independently confirmed.",
            source=careers_url,
        )
    if mentioned:
        return _make_job_check(
            "terms_only",
            "The careers page mentions the job title terms, but no individual job listing was found and the role is not independently confirmed.",
            source=careers_url,
        )
    return _make_job_check(
        "not_found",
        "The job title was not found on the accessible careers page content.",
        source=careers_url,
    )
