"""Transparent known-brand catalogue and URL lookalike signals."""
import difflib
import re
import unicodedata
from urllib.parse import urlparse

BRANDS = [
    {"name": "PayPal", "domain": "paypal.com", "url": "https://www.paypal.com/", "terms": ["paypal", "pay pal"]},
    {"name": "Google", "domain": "google.com", "url": "https://www.google.com/", "terms": ["google"]},
    {"name": "Microsoft", "domain": "microsoft.com", "url": "https://www.microsoft.com/", "terms": ["microsoft", "outlook", "live.com"]},
    {"name": "Amazon", "domain": "amazon.com", "url": "https://www.amazon.com/", "terms": ["amazon"]},
    {"name": "Apple", "domain": "apple.com", "url": "https://www.apple.com/", "terms": ["apple"]},
    {"name": "Facebook", "domain": "facebook.com", "url": "https://www.facebook.com/", "terms": ["facebook"]},
    {"name": "Instagram", "domain": "instagram.com", "url": "https://www.instagram.com/", "terms": ["instagram"]},
    {"name": "Netflix", "domain": "netflix.com", "url": "https://www.netflix.com/", "terms": ["netflix"]},
    {"name": "WhatsApp", "domain": "whatsapp.com", "url": "https://www.whatsapp.com/", "terms": ["whatsapp"]},
    {"name": "Adobe", "domain": "adobe.com", "url": "https://www.adobe.com/", "terms": ["adobe"]},
]

_TRANSLATE = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a"})


def _normalise(value):
    value = unicodedata.normalize("NFKD", value or "").encode("ascii", "ignore").decode("ascii")
    value = value.lower().translate(_TRANSLATE)
    return re.sub(r"[^a-z0-9]", "", value)


def identify_brand(url, page):
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_host = host
    base_host = ascii_host.removeprefix("www.")
    text = " ".join([
        getattr(page, "title", ""),
        getattr(page, "text", "")[:3000],
        " ".join(getattr(page, "meta", {}).values()),
    ]).lower()
    normal_host = _normalise(base_host)
    candidates = []
    for brand in BRANDS:
        official = brand["domain"]
        official_name = official.split(".")[0]
        domain_score = difflib.SequenceMatcher(None, normal_host, _normalise(official_name)).ratio()
        host_labels = re.sub(r"[^a-z0-9]", " ", base_host)
        term_hit = any(term in host_labels or term in text for term in brand["terms"])
        # Exact official host/subdomain match is distinct from a lookalike candidate.
        exact = base_host == official or base_host.endswith("." + official)
        score = 1.0 if exact else max(domain_score, 0.82 if term_hit else 0.0)
        candidates.append((score, brand, exact, domain_score, term_hit))
    score, brand, exact, domain_score, term_hit = max(candidates, key=lambda item: item[0])
    if score < 0.72:
        return None
    return {
        "name": brand["name"], "official_domain": brand["domain"],
        "official_url": brand["url"], "catalogue_match_score": round(score, 3),
        "domain_match_score": round(domain_score, 3),
        "exact_official_domain": exact, "brand_term_found": term_hit,
        "hostname_ascii": ascii_host,
        "unicode_hostname": ascii_host.startswith("xn--") or "xn--" in ascii_host,
    }
