import sys, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "backend"))
import pytest, config, database, report_generator, website_analyzer as wa, model

@pytest.fixture(autouse=True)
def tmp(tmp_path, monkeypatch):
    for n in ("DB_PATH",): monkeypatch.setattr(database, n, tmp_path / "t.db")
    monkeypatch.setattr(config, "REPORT_DIR", tmp_path); monkeypatch.setattr(config, "BLOCK_PRIVATE_HOSTS", False)
    database.init_db()

def test_health():
    import app; r = app.app.test_client().get("/api/health"); assert r.json["status"] == "ok"
def test_url_validation():
    assert not wa.validate_url("ftp://x.com")[0] and not wa.validate_url("nonsense")[0] and wa.validate_url("https://example.com")[0]
def test_private_host_blocked(monkeypatch):
    monkeypatch.setattr(config, "BLOCK_PRIVATE_HOSTS", True); assert not wa.validate_url("http://127.0.0.1")[0]
A = "<html><head><title>MyBank Login</title><meta name='description' content='Secure banking'></head><body><div><a>x</a></div></body></html>"
def test_reference_comparison_clone():
    c = wa.compare_pages(wa.parse_html(A), wa.parse_html(A), "mybank-secure.xyz", "mybank.com")
    assert c["score"] == 1.0 and wa.classify(None, "", c, True)[0] == "Potentially Cloned"
def test_same_domain_original():
    c = wa.compare_pages(wa.parse_html(A), wa.parse_html(A), "www.mybank.com", "mybank.com"); assert wa.classify(None, "", c, True)[0] == "Potentially Original"
def test_no_reference_inconclusive(): assert wa.classify(None, "a.com", None, True)[0] == "Inconclusive"
def test_database_and_reports():
    assert database.stats()["total"] == 0
    sid = database.save_scan("website", "https://x.com", "Suspicious", "s", ["e"], {"limitations": ["l"]})
    assert database.list_scans(q="x.com")[0]["id"] == sid and database.stats()["suspicious"] == 1
    s = database.get_scan(sid); assert report_generator.make_csv(s).exists() and report_generator.make_pdf(s).stat().st_size > 500
def test_model_not_faked(): 
    if not (config.RESULTS_DIR / "metrics.json").exists(): assert model.status()["trained"] is False


def test_automatic_brand_catalogue_matches_paypal_lookalike():
    import brand_intelligence
    page = wa.parse_html("<html><head><title>Account sign in</title></head></html>")
    result = brand_intelligence.identify_brand("https://paypa1.com", page)
    assert result["name"] == "PayPal"
    assert result["official_url"] == "https://www.paypal.com/"
    assert result["exact_official_domain"] is False


def test_automatic_brand_catalogue_recognises_official_domain():
    import brand_intelligence
    page = wa.parse_html("<html><head><title>PayPal</title></head></html>")
    result = brand_intelligence.identify_brand("https://www.paypal.com", page)
    assert result["name"] == "PayPal"
    assert result["exact_official_domain"] is True


def test_automatic_brand_catalogue_does_not_guess_unknown_domain():
    import brand_intelligence
    page = wa.parse_html("<html><head><title>Personal website</title></head></html>")
    assert brand_intelligence.identify_brand("https://example.org", page) is None


def test_trained_model_has_url_inference():
    result = model.assess_url("https://www.google.com/")
    assert result is not None
    assert result["available"] is True
    assert result["features_used"] == 10
    assert 0 <= result["phishing_risk"] <= 1
