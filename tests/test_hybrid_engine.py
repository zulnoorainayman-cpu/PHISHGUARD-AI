import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "backend"))
import website_analyzer as wa


def test_parser_extracts_text_images_and_forms():
    page = wa.parse_html("""
    <html><head><title>Secure Account</title><meta name="description" content="Sign in"></head>
    <body><h1>Welcome</h1><img src="/logo.png" alt="Brand logo">
    <form action="https://other.example/collect" method="post">
    <input type="password"><input type="text"></form></body></html>
    """)
    assert "Welcome" in page.text
    assert page.images[0]["alt"] == "Brand logo"
    assert page.forms[0]["password_fields"] == 1


def test_comparison_includes_text_and_form_evidence():
    html = """<html><head><title>Bank Login</title><meta name="description" content="Online banking"></head>
    <body><h1>Welcome customer</h1><form><input type="password"></form></body></html>"""
    page_a = wa.parse_html(html)
    page_b = wa.parse_html(html)
    result = wa.compare_pages(page_a, page_b, "bank-copy.example", "bank.example")
    assert result["parts"]["text"] == 1.0
    assert result["score"] > 0.7
    assert result["investigated_forms"]["password_forms"] == 1


def test_private_ip_is_blocked():
    import config
    old = config.BLOCK_PRIVATE_HOSTS
    config.BLOCK_PRIVATE_HOSTS = True
    try:
        assert wa.validate_url("http://127.0.0.1")[0] is False
    finally:
        config.BLOCK_PRIVATE_HOSTS = old
