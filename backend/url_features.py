"""URL-only features aligned with the PhiUSIIL subset used for training."""
from urllib.parse import urlparse
import ipaddress

def extract_url_features(url):
    u = str(url or "").strip()
    parsed = urlparse(u)
    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0
    labels = [part for part in host.split(".") if part]
    tld = labels[-1] if labels else ""
    return {
        "URLLength": max(0, len(u.rstrip("/")) - 1) if u.endswith("/") and parsed.path == "/" else max(0, len(u) - 1),
        "DomainLength": len(host),
        "IsDomainIP": is_ip,
        "TLDLength": len(tld),
        "NoOfSubDomain": max(0, len(labels) - 2),
        "NoOfEqualsInURL": u.count("="),
        "NoOfQMarkInURL": u.count("?"),
        "NoOfAmpersandInURL": u.count("&"),
        "IsHTTPS": int(parsed.scheme.lower() == "https"),
        "NoOfDigitsInURL": sum(ch.isdigit() for ch in u),
    }
