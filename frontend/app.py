
"""Flask API + static frontend. Run: py backend/app.py"""

import logging
import os
import re
from difflib import SequenceMatcher
from urllib.parse import urlsplit, unquote

import requests
from flask import Flask, jsonify, request, send_file, send_from_directory
from flask_cors import CORS

import config
import database
import model
import report_generator
import website_analyzer


# =========================================================
# INITIALIZATION
# =========================================================

config.LOG_FILE.parent.mkdir(exist_ok=True)
config.UPLOAD_DIR.mkdir(exist_ok=True)
config.REPORT_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    filename=config.LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

app = Flask(
    __name__,
    static_folder=str(config.ROOT / "frontend"),
    static_url_path=""
)

CORS(app)
database.init_db()


# =========================================================
# CONFIGURATION
# =========================================================

FREESERP_API_URL = "https://freeserp.ai/api.php"
FREESERP_TIMEOUT = (5, 20)

MULTI_PART_SUFFIXES = {
    "co.in", "com.in", "net.in", "org.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.nz", "com.br", "com.cn",
    "co.jp", "co.za", "com.sg"
}

CONFUSABLE_CHARACTERS = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "6": "g",
    "7": "t",
    "8": "b",
    "9": "g"
})

LOGIN_TERMS = {
    "login", "logon", "signin", "signon",
    "account", "secure", "verify", "verification",
    "authentication", "password", "authenticate"
}

INFORMATIONAL_PATH_TERMS = {
    "about", "article", "articles", "blog", "blogs",
    "guide", "guides", "activity", "history",
    "security", "scam", "scams", "news", "tips",
    "help", "support", "learn", "learning",
    "understanding", "complete", "explained",
    "what", "why", "when", "where", "which",
    "how", "view", "check", "information",
    "management", "access", "protect", "protection",
    "criminals", "steal", "warning", "warnings"
}


# =========================================================
# DOMAIN AND URL INTELLIGENCE
# =========================================================

def get_hostname(value):
    value = str(value or "").strip()

    if not value:
        return ""

    try:
        parsed = urlsplit(
            value if "://" in value else "//" + value
        )
        hostname = (parsed.hostname or "").lower().strip()
    except ValueError:
        return ""

    if hostname.startswith("www."):
        hostname = hostname[4:]

    return hostname.rstrip(".")


def get_domain_name(hostname):
    hostname = get_hostname(hostname)

    if not hostname:
        return ""

    parts = hostname.split(".")

    if len(parts) < 2:
        return ""

    suffix = ".".join(parts[-2:])

    if suffix in MULTI_PART_SUFFIXES:
        if len(parts) < 3:
            return ""
        return parts[-3]

    return parts[-2]


def get_registered_domain(hostname):
    hostname = get_hostname(hostname)

    if not hostname:
        return ""

    parts = hostname.split(".")

    if len(parts) < 2:
        return hostname

    suffix = ".".join(parts[-2:])

    if suffix in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])

    return ".".join(parts[-2:])


def normalize_confusables(domain):
    return str(domain or "").translate(CONFUSABLE_CHARACTERS)


def normalize_brand(brand):
    return re.sub(
        r"[^a-z0-9]",
        "",
        str(brand or "").lower()
    )


def similarity_ratio(first, second):
    if not first or not second:
        return 0.0

    return SequenceMatcher(
        None,
        first,
        second,
        autojunk=False
    ).ratio()


def hostname_similarity(first, second):
    first_host = get_hostname(first)
    second_host = get_hostname(second)

    if not first_host or not second_host:
        return 0.0

    if first_host == second_host:
        return 1.0

    first_domain = normalize_brand(get_domain_name(first_host))
    second_domain = normalize_brand(get_domain_name(second_host))

    if not first_domain or not second_domain:
        return 0.0

    if min(len(first_domain), len(second_domain)) < 4:
        return 0.0

    length_ratio = (
        min(len(first_domain), len(second_domain))
        / max(len(first_domain), len(second_domain))
    )

    if length_ratio < 0.70:
        return 0.0

    original_score = similarity_ratio(
        first_domain,
        second_domain
    )

    normalized_score = similarity_ratio(
        normalize_confusables(first_domain),
        normalize_confusables(second_domain)
    )

    return max(original_score, normalized_score)


def brand_domain_similarity(brand, hostname):
    brand_name = normalize_brand(brand)
    domain_name = normalize_brand(get_domain_name(hostname))

    if not brand_name or not domain_name:
        return 0.0

    if min(len(brand_name), len(domain_name)) < 4:
        return 0.0

    original_score = similarity_ratio(
        brand_name,
        domain_name
    )

    normalized_score = similarity_ratio(
        normalize_confusables(brand_name),
        normalize_confusables(domain_name)
    )

    substring_score = (
        len(brand_name) / len(domain_name)
        if brand_name in domain_name
        else 0.0
    )

    return max(
        original_score,
        normalized_score,
        substring_score
    )


def extract_url_parts(url):
    try:
        parsed = urlsplit(str(url or "").strip())

        hostname = (parsed.hostname or "").lower()
        path = unquote(parsed.path or "").lower()

        return hostname, path, parsed

    except (ValueError, TypeError):
        return "", "", None


def analyze_brand_url_signals(brand, candidate_url, official_url):
    brand_name = normalize_brand(brand)

    candidate_host, candidate_path, parsed = extract_url_parts(
        candidate_url
    )

    official_host = get_hostname(official_url)

    empty_result = {
        "hostname_similarity_percent": 0,
        "brand_in_hostname": False,
        "brand_in_path": False,
        "login_term_in_path": False,
        "lookalike_hostname": False,
        "brand_login_path_pattern": False,
        "suspicious_path_domain_pattern": False,
        "same_registered_domain": False,
        "informational_path": False,
        "url_signal_level": "Insufficient information"
    }

    if not brand_name or not candidate_host or parsed is None:
        return empty_result

    candidate_registered = get_registered_domain(candidate_host)
    official_registered = get_registered_domain(official_host)

    same_registered_domain = (
        bool(candidate_registered)
        and bool(official_registered)
        and candidate_registered == official_registered
    )

    host_score = hostname_similarity(
        candidate_host,
        official_host
    )

    host_domain = normalize_brand(
        get_domain_name(candidate_host)
    )

    path_segments = [
        segment for segment in candidate_path.split("/")
        if segment
    ]

    path_tokens = [
        normalize_brand(segment)
        for segment in path_segments
    ]

    brand_in_hostname = (
        brand_name in host_domain
        or brand_name in normalize_brand(candidate_host)
    )

    brand_in_path = any(
        brand_name in token
        for token in path_tokens
    )

    login_term_in_path = any(
        term in token
        for token in path_tokens
        for term in LOGIN_TERMS
    )

    informational_path = any(
        term in token
        for token in path_tokens
        for term in INFORMATIONAL_PATH_TERMS
    )

    lookalike_hostname = (
        not same_registered_domain
        and host_score >= 0.70
        and host_score < 1.0
    )

    compact_brand_login_segments = []

    for segment, token in zip(path_segments, path_tokens):
        if (
            brand_name in token
            and any(term in token for term in LOGIN_TERMS)
        ):
            compact_brand_login_segments.append(
                (segment, token)
            )

    brand_login_path_pattern = False

    for segment, token in compact_brand_login_segments:
        words = [
            word for word in re.split(r"[^a-z0-9]+", segment.lower())
            if word
        ]

        has_informational_word = any(
            word in INFORMATIONAL_PATH_TERMS
            for word in words
        )

        compact_slug = (
            len(token) <= len(brand_name) + 22
            and len(token) <= 42
        )

        if compact_slug and not has_informational_word:
            brand_login_path_pattern = True
            break

    suspicious_path_domain_pattern = False

    for segment in path_segments:
        if "." not in segment:
            continue

        segment_without_extension = segment.split(".", 1)[0]
        segment_normalized = normalize_brand(
            segment_without_extension
        )

        if (
            segment_normalized
            and any(
                term in segment_normalized
                for term in LOGIN_TERMS
            )
        ):
            suspicious_path_domain_pattern = True
            break

    suspicious_path_domain_pattern = (
        suspicious_path_domain_pattern
        and brand_in_path
    )

    if same_registered_domain:
        signal_level = "Same registered domain"
    elif lookalike_hostname:
        signal_level = "High hostname resemblance"
    elif suspicious_path_domain_pattern:
        signal_level = "Suspicious hosted-path pattern"
    elif brand_login_path_pattern:
        signal_level = "Compact brand and login URL pattern"
    elif informational_path:
        signal_level = "Informational-looking URL path"
    elif brand_in_hostname or brand_in_path:
        signal_level = "Brand reference in URL"
    else:
        signal_level = "No strong URL brand signal"

    return {
        "hostname_similarity_percent": round(host_score * 100),
        "brand_in_hostname": brand_in_hostname,
        "brand_in_path": brand_in_path,
        "login_term_in_path": login_term_in_path,
        "lookalike_hostname": lookalike_hostname,
        "brand_login_path_pattern": brand_login_path_pattern,
        "suspicious_path_domain_pattern": suspicious_path_domain_pattern,
        "same_registered_domain": same_registered_domain,
        "informational_path": informational_path,
        "url_signal_level": signal_level
    }


def classify_verified_candidate(
    comparison_score,
    url_signals,
    same_registered_domain
):
    score = float(comparison_score or 0)

    if same_registered_domain:
        return (
            "Unverified",
            "The candidate uses the same approximate registered "
            "domain as the official reference. Hosting and ownership "
            "must be investigated separately."
        )

    if score >= 0.78:
        return (
            "Potential Clone",
            "Strong similarity across multiple webpage signals. "
            "Manual investigation is still required."
        )

    if score >= 0.48:
        return (
            "Suspicious Website",
            "Some webpage characteristics resemble the official "
            "reference. Further investigation is recommended."
        )

    if url_signals.get("lookalike_hostname"):
        return (
            "Suspicious Website",
            "The hostname strongly resembles the official brand "
            "domain but is not the same registered domain. "
            "Page similarity alone did not establish a clone."
        )

    if url_signals.get("suspicious_path_domain_pattern"):
        return (
            "Suspicious Website",
            "The URL contains a brand-related login path and an "
            "embedded domain-like path segment. This pattern "
            "deserves manual investigation."
        )

    if url_signals.get("brand_login_path_pattern"):
        return (
            "Suspicious Website",
            "The URL contains a compact brand-and-login path pattern. "
            "This is a warning signal, not proof of phishing."
        )

    return (
        "Unverified",
        "The comparison did not find strong page similarity or "
        "sufficient URL signals for a stronger classification."
    )


# =========================================================
# FRONTEND AND BASIC API
# =========================================================

@app.get("/")
def home():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/health")
def health():
    return jsonify(
        status="ok",
        project=config.PROJECT_NAME
    )


@app.get("/api/stats")
def stats():
    return jsonify(database.stats())


@app.get("/api/model")
def model_status():
    return jsonify(model.status())


# =========================================================
# WEBSITE SCANNING
# =========================================================

@app.post("/api/website/scan")
def website_scan():
    data = request.get_json(silent=True) or {}

    try:
        cls, summary, ev, details = website_analyzer.analyze(
            data.get("url", ""),
            data.get("reference_url", "").strip(),
            data.get("mode", "reference")
        )

    except ValueError as e:
        return jsonify(error=str(e)), 400

    except Exception as e:
        logging.exception("Website scan failed")
        return jsonify(
            error=f"Could not fetch the site: {str(e)[:120]}"
        ), 502

    sid = database.save_scan(
        "website",
        data["url"],
        cls,
        summary,
        ev,
        details
    )

    logging.info("Website scan %s -> %s", sid, cls)

    return jsonify(database.get_scan(sid))


# =========================================================
# GLOBAL WEBSITE DISCOVERY
# =========================================================

@app.post("/api/website/discover")
def discover_websites():
    data = request.get_json(silent=True) or {}

    brand = str(data.get("brand", "")).strip()
    query = str(data.get("query", "")).strip()

    if not query and brand:
        query = f"{brand} login"

    if not query:
        return jsonify(
            error="Please provide a brand or search query."
        ), 400

    if len(query) > 150:
        return jsonify(
            error="Search query must be 150 characters or fewer."
        ), 400

    if len(brand) > 80:
        return jsonify(
            error="Brand name must be 80 characters or fewer."
        ), 400

    try:
        response = requests.get(
            FREESERP_API_URL,
            params={
                "index": "web",
                "q": query,
                "lang": "en",
                "size": 10
            },
            headers={
                "User-Agent": "PHISHGUARD-AI/1.0"
            },
            timeout=FREESERP_TIMEOUT
        )

        response.raise_for_status()
        search_data = response.json()

    except requests.RequestException:
        logging.exception("FreeSerp request failed")
        return jsonify(
            error="Website discovery service is temporarily unavailable."
        ), 502

    except ValueError:
        logging.exception("Invalid FreeSerp response")
        return jsonify(
            error="The discovery service returned an invalid response."
        ), 502

    if not isinstance(search_data, dict) or not search_data.get("ok"):
        return jsonify(
            error="The discovery service could not complete the search."
        ), 502

    raw_results = search_data.get("results", [])

    if not isinstance(raw_results, list):
        raw_results = []

    fallback = bool(search_data.get("engine_fallback", False))

    results = []
    seen_urls = set()

    for item in raw_results:
        if not isinstance(item, dict):
            continue

        url = str(item.get("url", "")).strip()

        try:
            parsed = urlsplit(url)
        except ValueError:
            continue

        if (
            parsed.scheme.lower() not in ("http", "https")
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            continue

        normalized_url = url.split("#", 1)[0]

        if normalized_url in seen_urls:
            continue

        seen_urls.add(normalized_url)

        domain = (
            str(item.get("domain", "")).strip().lower()
            or get_hostname(url)
        )

        if not domain:
            continue

        url_signals = analyze_brand_url_signals(
            brand,
            url,
            ""
        ) if brand else {}

        similarity = (
            round(brand_domain_similarity(brand, domain) * 100)
            if brand else None
        )

        results.append({
            "url": url,
            "domain": domain,
            "title": str(item.get("title", ""))[:300],
            "snippet": str(item.get("snippet", ""))[:600],
            "similarity_percent": similarity,
            "brand_name_match": (
                similarity >= 50 if similarity is not None else None
            ),
            "url_signals": url_signals,
            "search_score": item.get("score"),
            "crawled_at": item.get("crawled_at"),
            "source": "FreeSerp Global",
            "verification_status": "Not yet verified",
            "classification": "Unclassified candidate"
        })

    results.sort(
        key=lambda item: (
            item["similarity_percent"] or 0
        ),
        reverse=True
    )

    logging.info(
        "FreeSerp discovery: query=%s results=%s fallback=%s",
        query,
        len(results),
        fallback
    )

    return jsonify({
        "success": True,
        "brand": brand,
        "query": query,
        "source": "FreeSerp Global",
        "total_candidates": search_data.get("total"),
        "returned_candidates": len(results),
        "engine_fallback": fallback,
        "search_status": (
            "Fallback results - review required"
            if fallback
            else "Search completed without reported fallback"
        ),
        "results": results,
        "notice": (
            "These are publicly indexed search results, not confirmed "
            "phishing websites. Hostname and URL-path similarity are "
            "investigation signals, not proof of impersonation. "
            "Search fallback results may have different coverage. "
            "Investigate each candidate before assigning a security "
            "classification."
        )
    })


# =========================================================
# CANDIDATE WEBSITE VERIFICATION
# =========================================================

@app.post("/api/website/verify-candidates")
def verify_candidates():
    data = request.get_json(silent=True) or {}

    brand = str(data.get("brand", "")).strip()
    official_url = str(data.get("official_url", "")).strip()
    candidates = data.get("candidates", [])

    if len(brand) > 80:
        return jsonify(
            error="Brand name must be 80 characters or fewer."
        ), 400

    if not official_url or len(official_url) > 2048:
        return jsonify(
            error="A valid official reference URL is required."
        ), 400

    if not isinstance(candidates, list) or not candidates:
        return jsonify(
            error="Please provide candidate website URLs."
        ), 400

    if len(candidates) > 5:
        return jsonify(
            error="A maximum of 5 candidates can be verified at once."
        ), 400

    try:
        ok, message = website_analyzer.validate_url(official_url)

        if not ok:
            return jsonify(
                error="Official reference URL rejected: " + message
            ), 400

        official_status, official_html, official_final, _ = (
            website_analyzer.fetch(official_url)
        )

        if official_status < 200 or official_status >= 400:
            return jsonify(
                error=(
                    "The official reference website returned "
                    "an unsuccessful HTTP status."
                )
            ), 502

        official_page = website_analyzer.parse_html(official_html)
        official_host = get_hostname(official_final)
        official_registered = get_registered_domain(official_host)

    except requests.exceptions.Timeout:
        logging.exception("Official reference timed out")
        return jsonify(
            error="The official reference website timed out."
        ), 504

    except requests.exceptions.RequestException:
        logging.exception("Official reference connection failed")
        return jsonify(
            error="Could not connect to the official reference website."
        ), 502

    except Exception:
        logging.exception("Official reference retrieval failed")
        return jsonify(
            error=(
                "Could not safely retrieve the official "
                "reference website."
            )
        ), 502

    results = []
    seen_candidates = set()

    for candidate in candidates:
        if isinstance(candidate, dict):
            candidate_url = str(candidate.get("url", "")).strip()
        else:
            candidate_url = str(candidate or "").strip()

        if not candidate_url or len(candidate_url) > 2048:
            continue

        try:
            parsed_candidate = urlsplit(candidate_url)

            if (
                parsed_candidate.scheme.lower() not in ("http", "https")
                or not parsed_candidate.hostname
                or parsed_candidate.username
                or parsed_candidate.password
            ):
                results.append({
                    "url": candidate_url,
                    "verification_status": "Invalid URL",
                    "classification": "Unverified",
                    "reason": (
                        "Only public HTTP and HTTPS URLs are accepted."
                    )
                })
                continue

        except ValueError:
            results.append({
                "url": candidate_url,
                "verification_status": "Invalid URL",
                "classification": "Unverified",
                "reason": "The candidate URL is malformed."
            })
            continue

        normalized_candidate = candidate_url.split("#", 1)[0]

        if normalized_candidate in seen_candidates:
            continue

        seen_candidates.add(normalized_candidate)

        url_signals = analyze_brand_url_signals(
            brand,
            candidate_url,
            official_final
        )

        try:
            ok, message = website_analyzer.validate_url(candidate_url)

            if not ok:
                results.append({
                    "url": candidate_url,
                    "hostname": get_hostname(candidate_url),
                    "verification_status": "Blocked",
                    "classification": "Unverified",
                    "url_signals": url_signals,
                    "reason": message
                })
                continue

            status, html, final_url, redirects = (
                website_analyzer.fetch(candidate_url)
            )

            if status < 200 or status >= 400:
                results.append({
                    "url": candidate_url,
                    "final_url": final_url,
                    "hostname": get_hostname(final_url),
                    "http_status": status,
                    "verification_status": "HTTP error",
                    "classification": "Unverified",
                    "url_signals": url_signals,
                    "reason": (
                        "The candidate returned an unsuccessful "
                        "HTTP status."
                    )
                })
                continue

            candidate_page = website_analyzer.parse_html(html)
            candidate_host = get_hostname(final_url)
            candidate_registered = get_registered_domain(candidate_host)

            final_url_signals = analyze_brand_url_signals(
                brand,
                final_url,
                official_final
            )

            comparison = website_analyzer.compare_pages(
                candidate_page,
                official_page,
                candidate_host,
                official_host
            )

            score = float(comparison.get("score", 0))

            same_domain = (
                bool(candidate_registered)
                and bool(official_registered)
                and candidate_registered == official_registered
            ) or bool(comparison.get("same_domain", False))

            classification, reason = classify_verified_candidate(
                score,
                final_url_signals,
                same_domain
            )

            results.append({
                "url": candidate_url,
                "final_url": final_url,
                "hostname": candidate_host,
                "http_status": status,
                "brand": brand,
                "verification_status": "Page comparison completed",
                "classification": classification,
                "similarity_percent": round(score * 100),
                "same_registered_domain": same_domain,
                "url_signals": final_url_signals,
                "comparison": comparison,
                "reason": reason,
                "redirect_count": len(redirects)
            })

        except requests.exceptions.Timeout:
            timeout_classification = "Could Not Verify"

            if (
                url_signals.get("lookalike_hostname")
                or url_signals.get("suspicious_path_domain_pattern")
                or url_signals.get("brand_login_path_pattern")
            ):
                timeout_classification = "Suspicious URL Pattern"

            results.append({
                "url": candidate_url,
                "hostname": get_hostname(candidate_url),
                "verification_status": "Connection timeout",
                "classification": timeout_classification,
                "url_signals": url_signals,
                "reason": (
                    "The candidate website did not respond before "
                    "the connection timeout. URL signals are shown "
                    "separately because page content could not be inspected."
                )
            })

        except requests.exceptions.RequestException:
            results.append({
                "url": candidate_url,
                "hostname": get_hostname(candidate_url),
                "verification_status": "Connection failed",
                "classification": "Could Not Verify",
                "url_signals": url_signals,
                "reason": (
                    "A connection to the candidate website could "
                    "not be established. URL signals do not establish "
                    "whether the page is malicious."
                )
            })

        except Exception:
            logging.exception(
                "Candidate verification failed for %s",
                candidate_url
            )

            results.append({
                "url": candidate_url,
                "hostname": get_hostname(candidate_url),
                "verification_status": "Verification error",
                "classification": "Could Not Verify",
                "url_signals": url_signals,
                "reason": (
                    "An unexpected error prevented website verification."
                )
            })

    return jsonify({
        "success": True,
        "brand": brand,
        "official_reference": official_final,
        "verified_candidates": len(results),
        "results": results,
        "notice": (
            "Classifications combine available HTML similarity and "
            "URL signals. Suspicious URL patterns are indicators, not "
            "proof of phishing, ownership or malicious intent. "
            "Informational article URLs are not automatically treated "
            "as suspicious based only on brand and login keywords. "
            "Could Not Verify means insufficient connection or access "
            "to complete page comparison; it does not mean safe."
        )
    })


# =========================================================
# SCAN HISTORY
# =========================================================

@app.get("/api/scans")
def scans():
    return jsonify(
        database.list_scans(
            request.args.get("q", ""),
            request.args.get("type", ""),
            request.args.get("classification", "")
        )
    )


@app.get("/api/scans/<sid>")
def scan(sid):
    result = database.get_scan(sid)

    if result:
        return jsonify(result)

    return jsonify(error="Not found"), 404


# =========================================================
# SAVED SCAN SIMILARITY
# =========================================================

@app.get("/api/scans/<sid>/similar")
def similar_websites(sid):
    """
    Compare the current scanned hostname with previously saved scans.

    Excludes:
    - The current scan itself.
    - Previous scans of the exact same hostname.
    - Previous scans on the official registered domain.

    Exact duplicate scans are reported separately for transparency.
    """

    current = database.get_scan(sid)

    if not current:
        return jsonify(error="Scan not found"), 404

    if current.get("scan_type") != "website":
        return jsonify(
            error="This is not a website scan"
        ), 400

    current_details = current.get("details") or {}

    current_host = (
        current_details.get("hostname")
        or get_hostname(current.get("target"))
    )

    if not current_host:
        return jsonify(
            error="Could not identify the scanned website hostname"
        ), 400

    current_host = get_hostname(current_host)
    current_registered = get_registered_domain(current_host)

    current_classification = current.get("classification")

    current_brand_data = (
        current_details.get("brand_identification") or {}
    )

    current_brand = current_brand_data.get("name", "")

    official_host = (
        get_hostname(current_brand_data.get("official_url", ""))
        or get_hostname(
            current_brand_data.get("official_domain", "")
        )
    )

    official_registered = get_registered_domain(official_host)

    previous_scans = database.get_previous_website_scans(
        exclude_id=sid
    )

    matches = []
    official_reference_matches = []
    duplicate_hostname_scans = []

    seen_scan_ids = set()

    for previous in previous_scans:
        previous_id = str(previous.get("id") or "")

        if previous_id and previous_id in seen_scan_ids:
            continue

        if previous_id:
            seen_scan_ids.add(previous_id)

        details = previous.get("details") or {}

        previous_host = (
            details.get("hostname")
            or get_hostname(previous.get("target"))
        )

        previous_host = get_hostname(previous_host)

        if not previous_host:
            continue

        previous_registered = get_registered_domain(previous_host)

        # Exclude repeated scans of the exact same hostname.
        # They are not separate potential lookalike websites.
        if previous_host == current_host:
            duplicate_hostname_scans.append({
                "id": previous.get("id"),
                "url": previous.get("target"),
                "hostname": previous_host,
                "created_at": previous.get("created_at"),
                "classification": previous.get("classification"),
                "match_label": "Repeated scan of the same hostname"
            })
            continue

        # Separate scans belonging to the official registered domain.
        if (
            official_registered
            and previous_registered == official_registered
        ):
            official_reference_matches.append({
                "id": previous.get("id"),
                "url": previous.get("target"),
                "hostname": previous_host,
                "created_at": previous.get("created_at"),
                "classification": previous.get("classification"),
                "match_label": "Official reference domain"
            })
            continue

        score = hostname_similarity(
            current_host,
            previous_host
        )

        percent = round(score * 100)

        if percent < 70:
            continue

        matches.append({
            "id": previous.get("id"),
            "url": previous.get("target"),
            "hostname": previous_host,
            "created_at": previous.get("created_at"),
            "classification": previous.get("classification"),
            "scanned_hostname": current_host,
            "scanned_classification": current_classification,
            "brand": current_brand or None,
            "official_hostname": official_host or None,
            "summary": previous.get("summary"),
            "similarity_percent": percent,
            "match_label": "Similar saved hostname",
            "match_context": (
                f"{current_host} resembles the saved hostname "
                f"{previous_host}."
            )
        })

    matches.sort(
        key=lambda item: item["similarity_percent"],
        reverse=True
    )

    return jsonify({
        "scanned_hostname": current_host,
        "scanned_classification": current_classification,
        "brand": current_brand or None,
        "official_hostname": official_host or None,
        "total_previous_scans": len(previous_scans),
        "match_count": len(matches),
        "matches": matches[:20],
        "duplicate_hostname_scan_count": len(
            duplicate_hostname_scans
        ),
        "duplicate_hostname_scans": duplicate_hostname_scans[:20],
        "official_reference_match_count": len(
            official_reference_matches
        ),
        "official_reference_matches": official_reference_matches[:10],
        "notice": (
            "Potential lookalike results exclude previous scans "
            "of the exact same hostname and scans belonging to the "
            "official registered domain. Repeated scans are reported "
            "separately and are not counted as distinct websites. "
            "Matches are based on hostname similarity within saved "
            "scan history. A similar hostname does not prove cloning "
            "or malicious activity. Manual investigation is required."
        )
    })


# =========================================================
# DELETE SCAN
# =========================================================

@app.delete("/api/scans/<sid>")
def delete_scan(sid):
    if not database.delete_scan(sid):
        return jsonify(error="Scan not found"), 404

    logging.info("Scan %s deleted", sid)

    return jsonify(
        message="Scan deleted",
        id=sid
    )


# =========================================================
# PDF AND CSV REPORTS
# =========================================================

@app.get("/api/scans/<sid>/report.<fmt>")
def report(sid, fmt):
    scan_data = database.get_scan(sid)

    if not scan_data or fmt not in ("pdf", "csv"):
        return jsonify(error="Not found"), 404

    if fmt == "pdf":
        file_path = report_generator.make_pdf(scan_data)
    else:
        file_path = report_generator.make_csv(scan_data)

    return send_file(
        file_path,
        as_attachment=True
    )


# =========================================================
# APPLICATION START
# =========================================================

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))

    print(
        f"\n{config.PROJECT_NAME} running on port {port} "
        "(Ctrl+C to stop)\n"
    )

    app.run(
        host="0.0.0.0",
        port=port
    )
def get_previous_website_scans(exclude_id=None):
    with _conn() as c:
        if exclude_id:
            rows = c.execute(
                """SELECT * FROM scans
                   WHERE scan_type='website' AND id != ?
                   ORDER BY created_at DESC
                   LIMIT 500""",
                (exclude_id,)
            ).fetchall()
        else:
            rows = c.execute(
                """SELECT * FROM scans
                   WHERE scan_type='website'
                   ORDER BY created_at DESC
                   LIMIT 500"""
            ).fetchall()

    return [_row(r) for r in rows]
