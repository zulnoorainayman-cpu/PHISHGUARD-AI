
"""Flask API + static frontend. Run: py backend/app.py"""

import logging
import os

from flask import Flask, jsonify, request, send_file, send_from_directory
from flask_cors import CORS

import config
import database
import model
import report_generator
import website_analyzer


# Create required directories
config.LOG_FILE.parent.mkdir(exist_ok=True)
config.UPLOAD_DIR.mkdir(exist_ok=True)
config.REPORT_DIR.mkdir(exist_ok=True)


# Configure logging
logging.basicConfig(
    filename=config.LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)


# Initialize Flask application
app = Flask(
    __name__,
    static_folder=str(config.ROOT / "frontend"),
    static_url_path=""
)

CORS(app)

# Initialize database
database.init_db()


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


@app.delete("/api/scans/<sid>")
def delete_scan(sid):
    if not database.delete_scan(sid):
        return jsonify(error="Scan not found"), 404

    logging.info("Scan %s deleted", sid)

    return jsonify(
        message="Scan deleted",
        id=sid
    )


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
