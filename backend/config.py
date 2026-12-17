"""Central settings: folders, limits, project names."""
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "database" / "project.db"
UPLOAD_DIR = ROOT / "uploads"
REPORT_DIR = ROOT / "reports"
LOG_FILE = ROOT / "logs" / "application.log"
MODEL_DIR = ROOT / "machine_learning" / "models"
RESULTS_DIR = ROOT / "machine_learning" / "results"
PROJECT_NAME = "PHISHGUARD AI"
PROJECT_TITLE = "Advanced Website Impersonation Intelligence Platform"
REQUEST_TIMEOUT = 10          # seconds
MAX_HTML_BYTES = 2_000_000    # never download more than 2 MB of a page
BLOCK_PRIVATE_HOSTS = True    # tests switch this off
