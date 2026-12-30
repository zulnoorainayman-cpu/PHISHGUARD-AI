
"""Flask API + static frontend. Run: py backend/app.py"""

import logging
import os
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
        return jsonify(error="A brand or search query is required"), 400

    if len(query) > 200:
        return jsonify(error="Search query is too long"), 400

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
        logging.exception("Global website discovery request failed")
        return jsonify(
            error="The external search service is temporarily unavailable."
        ), 502

    except ValueError:
        logging.exception("Invalid discovery response")
        return jsonify(
            error="The search service returned an invalid response."
        ), 502

    if not isinstance(search_data, dict) or not search_data.get("ok"):
        return jsonify(
            error="The search service could not complete the discovery request."
        ), 502

    raw_results = search_data.get("results", [])

    results = []

    for item in raw_results:
        if not isinstance(item, dict):
            continue

        url = (
            item.get("url")
            or item.get("link")
            or item.get("href")
            or ""
        )

        if not url:
            continue

        results.append({
            "title": item.get("title", "Untitled website"),
            "url": url,
            "description": (
                item.get("description")
                or item.get("snippet")
                or ""
            ),
            "domain": item.get("domain", "")
        })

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
            "Investigate websites before drawing conclusions."
        )
    })


# =========================================================
# VERIFY DISCOVERED CANDIDATES
# =========================================================

@app.post("/api/website/verify-candidates")
def verify_candidates():
    data = request.get_json(silent=True) or {}

    candidates = data.get("candidates", [])

    if not isinstance(candidates, list):
        return jsonify(error="Candidates must be a list"), 400

    # Candidate verification is performed through the normal
    # website scanner so existing safeguards remain active.
    results = []

    for candidate in candidates[:10]:
        if isinstance(candidate, str):
            url = candidate
        elif isinstance(candidate, dict):
            url = candidate.get("url", "")
        else:
            continue

        if not url:
            continue

        try:
            cls, summary, evidence, details = website_analyzer.analyze(
                url,
                "",
                "automatic"
            )

            results.append({
                "url": url,
                "classification": cls,
                "summary": summary,
                "evidence": evidence,
                "details": details
            })

        except Exception as e:
            results.append({
                "url": url,
                "error": str(e)[:120]
            })

    return jsonify({
        "success": True,
        "verified": len(results),
        "results": results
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
        return jsonify(error="This feature supports website scans only"), 400

    def hostname(url):
        from urllib.parse import urlsplit

        value = str(url or "").strip()

        if not value:
            return ""

        if "://" not in value:
            value = "https://" + value

        try:
            return (urlsplit(value).hostname or "").lower()
        except ValueError:
            return ""

    current_host = hostname(current.get("target"))

    previous_scans = database.get_previous_website_scans(
        exclude_id=sid
    )

    matches = []

    for previous in previous_scans:

        previous_host = hostname(previous.get("target"))

        if not previous_host:
            continue

        if previous_host == current_host:
            reason = "Same website hostname"
        elif (
            current_host
            and (
                current_host in previous_host
                or previous_host in current_host
            )
        ):
            reason = "Related website hostname"
        else:
            continue

        matches.append({
            "id": previous.get("id"),
            "url": previous.get("target"),
            "hostname": previous_host,
            "classification": previous.get("classification"),
            "created_at": previous.get("created_at"),
            "reason": reason
        })

    return jsonify({
        "success": True,
        "scan_id": sid,
        "hostname": current_host,
        "total_previous_scans": len(previous_scans),
        "match_count": len(matches),
        "matches": matches,
        "notice": (
            "Matches are based on previously saved website scan hostnames. "
            "They do not establish that websites are clones."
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
    s = database.get_scan(sid)

    if not s or fmt not in ("pdf", "csv"):
        return jsonify(error="Not found"), 404

    if fmt == "pdf":
        file_path = report_generator.make_pdf(s)
    else:
        file_path = report_generator.make_csv(s)

    return send_file(file_path, as_attachment=True)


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
