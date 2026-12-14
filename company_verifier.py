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

    digits = re.sub(r"\D", "", str(phone))

    if len(digits) < 7:
        return True

    if re.fullmatch(r"1?\d{3}555\d{4}", digits):
        return True

    return False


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
    if "corporate headquarters" in hay or "headquarters" in hay:
        return "Corporate Headquarters"
    if "head office" in hay:
        return "Head Office"
    return "Office"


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
        locations.append({
            "address": item["value"],
            "source": item["source"],
            "office_type": item.get("office_type") or "Office",
            "maps_url": maps_url,
            "preview_url": preview_url,
            "evidence_backed": True,
        })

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

    phones = list(dict.fromkeys(
        phone
        for phone in re.findall(
            r"\+?[\d][\d\s().-]{7,}\d",
            text
        )
        if not _is_placeholder_phone(phone)
    ))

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
        m = re.search(r"\b(Registered Office|Corporate Headquarters|Head Office|Headquarters)\b\s*[:\-]\s*(.+)", line, re.I)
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


def _extract_identity_names(info):
    names = []
    title = (info or {}).get("title")
    generic_titles = {"home", "homepage", "welcome", "index", "default", "untitled"}
    if title:
        parts = [
            part.strip()
            for part in __import__("re").split(r"[|:?-]", title)
            if part.strip()
        ]
        # Ignore the entire title when it contains a generic page-title part.
        if not any(_normalize_name(part) in generic_titles for part in parts):
            names.append(title)
            names.extend(parts)
    for heading in (info or {}).get("headings") or []:
        if isinstance(heading, str) and heading.strip():
            names.append(heading.strip())
    desc = (info or {}).get("description")
    if desc:
        names.append(desc[:120])
    for item in (info or {}).get("jsonld") or []:
        if not isinstance(item, dict):
            continue
        for key in ("name", "legalName", "alternateName"):
            value = item.get(key)
            if isinstance(value, str) and value.strip():
                names.append(value.strip())
        publisher = item.get("publisher")
        if isinstance(publisher, dict):
            name = publisher.get("name")
            if isinstance(name, str) and name.strip():
                names.append(name.strip())
    out = []
    seen = set()
    for name in names:
        norm = _normalize_name(name)
        if not norm or norm in generic_titles or norm in seen:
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
    names = _extract_identity_names(info)
    matched = []
    conflicts = []
    company_norm = _normalize_name(company_name)
    for name in names:
        norm = _normalize_name(name)
        name_tokens = company_core_tokens(name)
        if not name_tokens:
            continue
        token_hit = any(t in name_tokens or t in norm for t in tokens)
        domain_hit = any(t in domain_label for t in tokens)
        exactish = company_norm and (
            company_norm == norm or company_norm in norm or norm in company_norm
        )
        if token_hit or exactish:
            matched.append(name)
        elif domain_hit and not token_hit:
            conflicts.append(name)
        elif not token_hit and len(name_tokens) >= 1 and len(norm) >= 4:
            if any(x in norm for x in ("inc", "llc", "ltd", "corp", "company")) or " " in norm:
                conflicts.append(name)
    # Domain alignment alone is not company identity evidence.
    if matched:
        conflicts = [
            c for c in conflicts
            if _normalize_name(c) not in {_normalize_name(m) for m in matched}
        ]
    return bool(matched), matched[:5], conflicts[:5]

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
            if item.get("origin"):
                index[key]["origin"] = item.get("origin")
            if item.get("office_type"):
                index[key]["office_type"] = item.get("office_type")
            if item.get("evidence_text"):
                index[key]["evidence_text"] = item.get("evidence_text")
            existing.append(index[key])
        target = index[key]
        for src in item.get("sources") or []:
            safe = _is_safe_source_url(src)
            if safe and safe not in target.setdefault("sources", []):
                target["sources"].append(safe)
        if item.get("origin") and not target.get("origin"):
            target["origin"] = item.get("origin")
        if item.get("office_type") and not target.get("office_type"):
            target["office_type"] = item.get("office_type")
        if item.get("evidence_text") and not target.get("evidence_text"):
            target["evidence_text"] = item.get("evidence_text")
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
    key = (label, safe, entry.get("accessible"), note or "")
    if key not in {(s.get("label"), s.get("url"), s.get("accessible"), s.get("note", "")) for s in sources}:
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
    return {"provider": provider, "endpoint": endpoint, "api_key": api_key}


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
        snippet = str(item.get("snippet") or item.get("description") or "").strip()
        if not (title or url or snippet):
            continue
        safe_url = _is_safe_source_url(url) if url else None
        match = {
            "title": title or None,
            "url": safe_url or (url or None),
            "snippet": snippet or None,
            "confidence": "low",
            "evidence_category": "third_party_reference",
            "note": "Third-party search reference only; unverified and not proof of company identity or location.",
        }
        matches.append(match)
    return matches


def _lookup_independent_evidence(company_name, website_url=None):
    cfg = _independent_search_config()
    provider = cfg["provider"]
    if not provider or provider == "none":
        return {"provider": provider or "none", "configured": False, "status": "not_configured", "matches": [], "note": "Independent search provider not configured; no independent results were fabricated."}
    if provider != "generic_json":
        return {"provider": provider, "configured": True, "status": "unavailable", "matches": [], "note": "Unsupported independent search provider configuration."}
    endpoint = cfg["endpoint"]
    api_key = cfg["api_key"]
    if not endpoint:
        return {"provider": provider, "configured": False, "status": "not_configured", "matches": [], "note": "Independent search provider not configured; no independent results were fabricated."}
    try:
        # endpoint safety: allow only public http(s) endpoints
        safe_endpoint = validate_public_url(normalize_url(endpoint))
    except Exception:
        return {"provider": provider, "configured": True, "status": "unavailable", "matches": [], "note": "Independent search endpoint was invalid or unsafe."}
    headers = {"User-Agent": "JobShieldAI/1.0"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    params = {"q": company_name, "company": company_name}
    if website_url:
        params["url"] = website_url
    try:
        resp = requests.get(safe_endpoint, params=params, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.RequestException:
        return {"provider": provider, "configured": True, "status": "unavailable", "matches": [], "note": "Independent search request failed; no independent evidence was used."}
    status = getattr(resp, "status_code", 0)
    if status != 200:
        return {"provider": provider, "configured": True, "status": "unavailable", "matches": [], "note": f"Independent search provider returned HTTP {status}."}
    try:
        payload = resp.json()
    except Exception:
        return {"provider": provider, "configured": True, "status": "unavailable", "matches": [], "note": "Independent search response was invalid JSON."}
    matches = _normalize_independent_matches(payload)
    return {"provider": provider, "configured": True, "status": "found", "matches": matches, "note": "Independent search results are third-party references only and were not treated as verified company identity or address."}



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
                selected_candidate = {"label": "Careers-domain fallback", "url": furl}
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
                    selected_candidate = {"label": "Official same-domain FAQ/investor page", "url": safe_furl}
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
                label = "Careers-domain fallback"
                detail = str(ferr)
                detail_lower = detail.lower()
                if isinstance(ferr, FetchError) and ("dns" in detail_lower or "resolve" in detail_lower):
                    label = "Careers-domain fallback (DNS)"
                _add_source(sources, source_urls, label, furl, accessible=False, note=detail)
                ferr_issue = _technical_issue_from_error(ferr)
                technical_checks.append({"label": label, "result": ferr_issue.get("kind", "error"), "detail": detail, "source": furl, "status_code": ferr_issue.get("status_code")})
            if fallback_attempted and not fallback_used:
                _add_check(checks, "Careers-domain fallback", "not_found", "Fallback same-domain pages were checked but did not provide sufficient accessible evidence.", source=submitted_normalized)
            # unavailable (not negative) content checks
            _add_check(checks, "Domain recognition", "recognized", f"Submitted domain identified ({recognized_domain}); domain recognition does not independently confirm company ownership.", source=submitted_normalized)
            _add_check(checks, "Company identity evidence", "unavailable", f"Company identity evidence could not be checked because the website returned {primary_access_description}.", source=submitted_normalized)
            _add_check(checks, "Careers page", "unavailable", f"Could not check whether an official careers page exists because the website returned {primary_access_description}.", source=submitted_normalized)
            _add_check(checks, "Public contact information", "unavailable", f"Public contact information could not be checked because the website returned {primary_access_description}.", source=submitted_normalized)
            _add_check(checks, "Company address", "unavailable", f"Company address could not be checked because the website returned {primary_access_description}.", source=submitted_normalized)
            result["status"] = STATUS_UNABLE
            result["official_website"] = None
            result["official_website_confirmed"] = False
            result["status_reason"] = (
                f"The submitted website returned {primary_access_description}. Fallback same-domain checks did not provide enough accessible evidence to verify the company. "
                "This access restriction reflects a technical limitation, not that the company is fake; it is not proof of fraud."
            )
            result["job_check"] = _make_job_check("cannot_confirm", "The submitted website could not be accessed, so the job title could not be independently confirmed.")
            add_limitation(f"Submitted website returned {primary_access_description}; website content could not be fully checked.")
            add_limitation("This technical access issue is not proof the company is fake or illegitimate.")
            result["technical_checks"] = technical_checks
            result["limitations"] = limitations
            result["checks"] = checks
            result["sources"] = sources
            result["source_urls"] = source_urls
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
    _add_source(sources, source_urls, selected_candidate.get("label", "Website"), page_url, accessible=True, note="Accessible page fetched for verification.")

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
            _add_source(sources, source_urls, "Careers page", careers_link, accessible=True, note="Accessible careers page found.")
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
            _add_source(sources, source_urls, "Careers page", careers_link, accessible=False, note=str(cerr))
            _add_check(checks, "Careers page", "error", f"A careers link was found but could not be accessed: {cerr}", source=careers_link)
            cerr_issue = _technical_issue_from_error(cerr)
            technical_checks.append({"label": "Careers page access", "result": cerr_issue.get("kind", "error"), "detail": str(cerr), "source": careers_link, "status_code": cerr_issue.get("status_code")})
            add_limitation(f"Careers page could not be fully checked: {cerr}")
            careers_link = None
    elif _looks_like_careers(page_url):
        careers_page_data = page
        careers_info = info
        careers_link = page_url

    has_contact = bool(contact_info["emails"] or contact_info["phones"] or contact_info["addresses"])
    has_careers = bool(careers_link)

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
        _add_source(sources, source_urls, "Careers-domain fallback", page_url, accessible=True, note="Fallback same-domain page provided accessible evidence.")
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
