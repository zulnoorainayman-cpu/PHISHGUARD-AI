
"""Flask API + static frontend. Run: py backend/app.py"""

import logging
import os
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse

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

FREESERP_API_URL = "https://freeserp.ai/api.php"
FREESERP_TIMEOUT = (5, 20)


# =========================================================
# SHARED HELPERS
# =========================================================

def get_hostname(url):
    """Safely extract a lowercase hostname from a URL."""
    try:
        value = str(url or "").strip()

        if not value:
            return ""

        if "://" not in value:
            value = "https://" + value

        return (urlparse(value).hostname or "").lower().rstrip(".")

    except ValueError:
        return ""


def hostname_similarity(host_a, host_b):
    """Calculate approximate hostname similarity."""
    return SequenceMatcher(
        None,
        (host_a or "").lower(),
        (host_b or "").lower()
    ).ratio()


def normalize_brand(brand):
    """Normalize a brand name for hostname matching."""
    return re.sub(r"[^a-z0-9]", "", str(brand or "").lower())


def brand_hostname_impersonation(brand, candidate_host, official_host):
    """
    Detect a brand name embedded in a different registered domain.

    This is a warning signal, not proof of phishing.
    """
    brand_token = normalize_brand(brand)

    if not brand_token or not candidate_host or not official_host:
        return False

    candidate_domain = website_analyzer.registered_domain(
        candidate_host
    )

    official_domain = website_analyzer.registered_domain(
        official_host
    )

    # A candidate on the official registered domain is not flagged
    # by this particular check.
    if candidate_domain == official_domain:
        return False

    labels = candidate_host.lower().split(".")

    # Check hostname labels except the final TLD-like label.
    # Example: microsoft-login.be -> microsoft-login.
    # cloud.microsoft does not trigger this rule because
    # "microsoft" is the final label.
    searchable_labels = labels[:-1]

    return any(
        brand_token in re.sub(r"[^a-z0-9]", "", label)
        for label in searchable_labels
    )


def discover_result_fields(item):
    """Normalize external search results for the frontend."""
    if not isinstance(item, dict):
        return None

    url = (
        item.get("url")
        or item.get("link")
        or item.get("href")
        or ""
    )

    if not isinstance(url, str) or not url.strip():
        return None

    url = url.strip()

    title = (
        item.get("title")
        or item.get("name")
        or get_hostname(url)
        or "Untitled website"
    )

    snippet = (
        item.get("snippet")
        or item.get("description")
        or item.get("content")
        or ""
    )

    return {
        "title": str(title),
        "url": url,
        "snippet": str(snippet),
        "description": str(snippet),
        "domain": get_hostname(url)
    }


# =========================================================
# HOME AND STATUS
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

    url = str(data.get("url", "")).strip()
    reference_url = str(data.get("reference_url", "")).strip()
    mode = data.get("mode", "reference")

    if not url:
        return jsonify(error="Enter a website URL."), 400

    try:
        cls, summary, evidence, details = website_analyzer.analyze(
            url,
            reference_url,
            mode
        )

    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    except Exception:
        logging.exception("Website scan failed")
        return jsonify(
            error="Website analysis could not be completed."
        ), 502

    sid = database.save_scan(
        "website",
        url,
        cls,
        summary,
        evidence,
        details
    )

    logging.info("Website scan %s -> %s", sid, cls)

    return jsonify(database.get_scan(sid))


# =========================================================
# GLOBAL SIMILAR WEBSITE DISCOVERY
# =========================================================

@app.route(
    "/api/website/discover",
    methods=["POST", "OPTIONS"]
)
def discover_websites():

    if request.method == "OPTIONS":
        return "", 204

    data = request.get_json(silent=True) or {}

    brand = str(data.get("brand", "")).strip()
    query = str(data.get("query", "")).strip()

    if not query and brand:
        query = f"{brand} login"

    if not query:
        return jsonify(
            error="A brand or search query is required."
        ), 400

    if len(query) > 200:
        return jsonify(
            error="Search query is too long."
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
        logging.exception("Global discovery request failed")
        return jsonify(
            error="The external search service is temporarily unavailable."
        ), 502

    except ValueError:
        logging.exception("Invalid discovery response")
        return jsonify(
            error="The search service returned an invalid response."
        ), 502

    if not isinstance(search_data, dict):
        return jsonify(
            error="The search service returned an unexpected response."
        ), 502

    if not search_data.get("ok"):
        return jsonify(
            error="The search service could not complete the request."
        ), 502

    raw_results = search_data.get("results", [])

    if not isinstance(raw_results, list):
        raw_results = []

    results = []

    for item in raw_results:
        normalized = discover_result_fields(item)

        if normalized:
            results.append(normalized)

    return jsonify({
        "success": True,
        "brand": brand,
        "query": query,
        "source": "FreeSerp",
        "total_candidates": len(raw_results),
        "returned_candidates": len(results),
        "engine_fallback": False,
        "search_status": "completed",
        "results": results,
        "notice": (
            "Search results are unverified candidates. "
            "They are not confirmed phishing websites."
        )
    })


# =========================================================
# VERIFY DISCOVERED WEBSITES AGAINST OFFICIAL REFERENCE
# =========================================================

@app.post("/api/website/verify-candidates")
def verify_candidates():

    data = request.get_json(silent=True) or {}

    brand = str(data.get("brand", "")).strip()
    official_url = str(data.get("official_url", "")).strip()
    candidates = data.get("candidates", [])

    if not official_url:
        return jsonify(
            error="The official reference URL is required."
        ), 400

    if not isinstance(candidates, list):
        return jsonify(
            error="Candidates must be a list."
        ), 400

    if not candidates:
        return jsonify(
            error="Select at least one candidate website."
        ), 400

    if len(candidates) > 5:
        return jsonify(
            error="A maximum of five candidates can be verified at once."
        ), 400

    # Fetch the official reference once.
    try:
        ref_status, ref_html, ref_final, ref_redirects = (
            website_analyzer.fetch(official_url)
        )

        reference_page = website_analyzer.parse_html(ref_html)
        reference_host = get_hostname(ref_final)

    except ValueError as exc:
        return jsonify(
            error=f"Official reference URL rejected: {str(exc)}"
        ), 400

    except Exception:
        logging.exception("Official reference retrieval failed")
        return jsonify(
            error="Could not retrieve the official reference website."
        ), 502

    results = []

    for candidate in candidates:

        if isinstance(candidate, dict):
            candidate_url = str(
                candidate.get("url", "")
            ).strip()
        elif isinstance(candidate, str):
            candidate_url = candidate.strip()
        else:
            continue

        if not candidate_url:
            continue

        candidate_result = {
            "url": candidate_url,
            "hostname": get_hostname(candidate_url),
            "classification": "Unverified",
            "verification_status": "Could not verify",
            "similarity_percent": None,
            "reason": ""
        }

        try:
            status, html, final_url, redirects = (
                website_analyzer.fetch(candidate_url)
            )

            candidate_page = website_analyzer.parse_html(html)
            candidate_host = get_hostname(final_url)

            comparison = website_analyzer.compare_pages(
                candidate_page,
                reference_page,
                candidate_host,
                reference_host
            )

            classification, evidence = website_analyzer.classify(
                candidate_page,
                candidate_host,
                comparison,
                urlparse(final_url).scheme.lower() == "https"
            )

            similarity_percent = round(
                comparison["score"] * 100,
                1
            )

            reason = (
                f"Page similarity to the official reference: "
                f"{similarity_percent}%."
            )

            # Additional brand-hostname impersonation check.
            # This does not change the content similarity score.
            brand_mismatch = brand_hostname_impersonation(
                brand,
                candidate_host,
                reference_host
            )

            if brand_mismatch:
                classification = "Suspicious"

                warning = (
                    f"The hostname contains the brand name '{brand}', "
                    "but uses a different registered domain from "
                    "the official reference. This is a potential "
                    "brand-impersonation signal requiring manual review."
                )

                reason = warning + " " + reason

                if not isinstance(evidence, list):
                    evidence = [str(evidence)]

                evidence.append(warning)

            candidate_result.update({
                "url": candidate_url,
                "final_url": final_url,
                "hostname": candidate_host,
                "classification": classification,
                "verification_status": "Compared with official reference",
                "similarity_percent": similarity_percent,
                "reason": reason,
                "evidence": evidence,
                "comparison": comparison,
                "http_status": status,
                "brand_hostname_mismatch": brand_mismatch
            })

        except ValueError as exc:
            candidate_result["reason"] = str(exc)

        except requests.RequestException as exc:
            candidate_result["reason"] = (
                website_analyzer._network_error(exc)
            )

        except Exception:
            logging.exception(
                "Candidate verification failed for %s",
                candidate_url
            )

            candidate_result["reason"] = (
                "An unexpected error prevented this candidate from being verified."
            )

        results.append(candidate_result)

    verified_count = sum(
        1 for item in results
        if item["verification_status"] == "Compared with official reference"
    )

    suspicious_count = sum(
        1 for item in results
        if item["classification"] == "Suspicious"
    )

    return jsonify({
        "success": True,
        "brand": brand,
        "official_url": ref_final,
        "total_candidates": len(candidates),
        "verified": verified_count,
        "suspicious_candidates": suspicious_count,
        "results": results,
        "notice": (
            "Similarity scores describe page-content resemblance. "
            "Brand-hostname mismatch warnings are separate URL signals. "
            "Neither independently proves phishing, ownership or cloning."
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
# SIMILAR WEBSITE FINDER
# =========================================================

@app.get("/api/scans/<sid>/similar")
def similar_websites(sid):

    current = database.get_scan(sid)

    if not current:
        return jsonify(error="Scan not found"), 404

    if current.get("scan_type") != "website":
        return jsonify(
            error="This feature supports website scans only."
        ), 400

    current_host = get_hostname(current.get("target"))

    if not current_host:
        return jsonify(
            error="Could not identify the scanned website hostname."
        ), 400

    previous_scans = database.get_previous_website_scans(
        exclude_id=sid
    )

    matches = []

    for previous in previous_scans:

        previous_host = get_hostname(previous.get("target"))

        if not previous_host:
            continue

        similarity = hostname_similarity(
            current_host,
            previous_host
        )

        same_registered_domain = (
            website_analyzer.registered_domain(current_host)
            == website_analyzer.registered_domain(previous_host)
        )

        if similarity < 0.50 and not same_registered_domain:
            continue

        similarity_percent = round(similarity * 100, 1)

        if same_registered_domain:
            match_label = "Same registered domain"
        elif similarity >= 0.80:
            match_label = "Strong hostname resemblance"
        elif similarity >= 0.65:
            match_label = "Moderate hostname resemblance"
        else:
            match_label = "Possible hostname resemblance"

        matches.append({
            "id": previous.get("id"),
            "url": previous.get("target"),
            "hostname": previous_host,
            "classification": previous.get("classification"),
            "created_at": previous.get("created_at"),
            "similarity_percent": similarity_percent,
            "match_label": match_label
        })

    matches.sort(
        key=lambda item: item["similarity_percent"],
        reverse=True
    )

    return jsonify({
        "success": True,
        "scan_id": sid,
        "hostname": current_host,
        "total_previous_scans": len(previous_scans),
        "match_count": len(matches),
        "matches": matches,
        "notice": (
            "Hostname similarity is an investigation signal. "
            "It does not establish that websites are clones."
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

    result = database.get_scan(sid)

    if not result or fmt not in ("pdf", "csv"):
        return jsonify(error="Not found"), 404

    if fmt == "pdf":
        file_path = report_generator.make_pdf(result)
    else:
        file_path = report_generator.make_csv(result)

    return send_file(
        file_path,
        as_attachment=True
    )


# =========================================================
# RUN APPLICATION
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
