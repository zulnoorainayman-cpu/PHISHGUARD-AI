
"""Evidence-based website analysis with URL-first phishing classification.

Automatic mode classifies using:
- Known official brand-domain matches.
- Brand lookalike/domain similarity.
- Random Forest phishing URL-risk estimates.
- Redirect security indicators.

Page comparison remains available as supplementary evidence.
URL signals alone cannot prove that a website is an actual clone.
"""
import difflib
import ipaddress
import re
import socket
import ssl
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests
import config
import brand_intelligence
import model as ml_model


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = ""
        self._in_title = False
        self.meta = {}
        self.favicon = ""
        self.links = []
        self.scripts = []
        self.tags = []
        self.text_parts = []
        self.images = []
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append(tag)

        if tag == "title":
            self._in_title = True
        elif tag == "meta" and (a.get("name") or a.get("property")):
            key = (a.get("name") or a.get("property") or "").lower()
            self.meta[key] = a.get("content", "")
        elif tag == "link" and "icon" in (a.get("rel") or "").lower():
            self.favicon = a.get("href", "")
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "img":
            self.images.append({
                "src": a.get("src", ""),
                "alt": a.get("alt", "")
            })
        elif tag == "form":
            self._form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "password_fields": 0,
                "input_count": 0,
            }
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            self._form["input_count"] += 1
            if (a.get("type") or "").lower() == "password":
                self._form["password_fields"] += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        clean = " ".join((data or "").split())
        if self._in_title:
            self.title += clean + " "
        if clean:
            self.text_parts.append(clean)


def _host_is_public(host):
    """Resolve a host and reject private or non-public destinations."""
    try:
        addresses = socket.getaddrinfo(
            host, None, type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        return False, "Host name could not be resolved."

    if not addresses:
        return False, "Host name did not resolve to an IP address."

    for info in addresses:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            return False, "The host returned an invalid IP address."

        if not ip.is_global:
            return False, (
                "Private, local, reserved or non-public network "
                "addresses are not analysed."
            )

    return True, "ok"


def validate_url(url):
    """Validate HTTP(S) URL and block non-public destinations."""
    try:
        p = urlparse((url or "").strip())

        if p.scheme.lower() not in ("http", "https") or not p.hostname:
            return False, (
                "Enter a full URL starting with http:// or https://"
            )

        if p.username or p.password:
            return False, (
                "URLs containing embedded credentials are not accepted."
            )

        _ = p.port

        if config.BLOCK_PRIVATE_HOSTS:
            return _host_is_public(p.hostname)

        return True, "ok"

    except ValueError:
        return False, "The URL is malformed."


def parse_html(html):
    page = _Page()
    page.feed(html or "")
    page.title = page.title.strip()
    page.text = re.sub(
        r"\s+", " ", " ".join(page.text_parts)
    ).strip()[:12000]
    return page


def registered_domain(host):
    # Conservative approximation; not a public-suffix-list implementation.
    labels = (host or "").lower().rstrip(".").split(".")
    return (
        ".".join(labels[-2:])
        if len(labels) >= 2
        else (labels[0] if labels else "")
    )


def fetch(url):
    """Fetch a public page and record every validated HTTP redirect."""
    current = url
    redirect_chain = []

    headers = {
        "User-Agent": "PHISHGUARD-AI-Student-Research/2.0"
    }

    for _ in range(6):
        ok, msg = validate_url(current)
        if not ok:
            raise ValueError("Blocked unsafe destination: " + msg)

        with requests.get(
            current,
            timeout=config.REQUEST_TIMEOUT,
            stream=True,
            headers=headers,
            allow_redirects=False,
        ) as response:

            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")

                if not location:
                    raise ValueError(
                        "The website returned a redirect without a destination."
                    )

                next_url = urljoin(current, location)

                old_host = (urlparse(current).hostname or "").lower()
                new_host = (urlparse(next_url).hostname or "").lower()

                redirect_chain.append({
                    "from_url": current,
                    "to_url": next_url,
                    "status_code": response.status_code,
                    "from_host": old_host,
                    "to_host": new_host,
                    "cross_domain": (
                        registered_domain(old_host)
                        != registered_domain(new_host)
                    ),
                    "https_downgrade": (
                        urlparse(current).scheme.lower() == "https"
                        and urlparse(next_url).scheme.lower() == "http"
                    ),
                })

                current = next_url
                continue

            body = response.raw.read(
                config.MAX_HTML_BYTES,
                decode_content=True
            )
            encoding = response.encoding or "utf-8"

            return (
                response.status_code,
                body.decode(encoding, errors="replace"),
                current,
                redirect_chain,
            )

    raise ValueError("Too many redirects; analysis stopped.")


def analyze_redirects(original_url, final_url, chain):
    """Create explainable redirect-chain findings."""
    cross_domain = [
        item for item in chain if item.get("cross_domain")
    ]

    downgrades = [
        item for item in chain if item.get("https_downgrade")
    ]

    original_host = (
        urlparse(original_url).hostname or ""
    ).lower()

    final_host = (
        urlparse(final_url).hostname or ""
    ).lower()

    changed_domain = (
        registered_domain(original_host)
        != registered_domain(final_host)
    )

    indicators = []

    if cross_domain:
        indicators.append(
            "The redirect chain crossed one or more registered-domain boundaries."
        )

    if downgrades:
        indicators.append(
            "At least one redirect changed from HTTPS to HTTP."
        )

    if len(chain) >= 3:
        indicators.append(
            "The website used three or more redirects; review the redirect path."
        )

    if changed_domain:
        indicators.append(
            "The final destination uses a different approximate registered domain."
        )

    return {
        "redirect_count": len(chain),
        "redirect_chain": chain,
        "original_url": original_url,
        "final_url": final_url,
        "original_host": original_host,
        "final_host": final_host,
        "cross_domain_redirect_count": len(cross_domain),
        "https_downgrade_count": len(downgrades),
        "registered_domain_changed": changed_domain,
        "indicators": indicators,
    }


def redirect_evidence(analysis):
    """Convert redirect analysis into readable evidence."""
    evidence = []
    count = analysis.get("redirect_count", 0)

    if count == 0:
        evidence.append(
            "No HTTP redirects were observed during retrieval."
        )
        return evidence

    evidence.append(
        f"Smart Redirect Analysis recorded {count} HTTP redirect(s)."
    )

    for item in analysis.get("redirect_chain", []):
        evidence.append(
            f"HTTP {item['status_code']} redirect: "
            f"{item['from_host']} → {item['to_host']}."
        )

    if analysis.get("cross_domain_redirect_count"):
        evidence.append(
            f"{analysis['cross_domain_redirect_count']} redirect(s) "
            "crossed an approximate registered-domain boundary."
        )

    if analysis.get("https_downgrade_count"):
        evidence.append(
            "Warning: an HTTPS-to-HTTP redirect was observed."
        )

    if analysis.get("registered_domain_changed"):
        evidence.append(
            "The final destination uses a different approximate "
            "registered domain from the original URL."
        )

    if count >= 3:
        evidence.append(
            "Multiple redirects were observed. This behaviour "
            "deserves review but is not proof of phishing."
        )

    return evidence


def ssl_info(host):
    try:
        with socket.create_connection(
            (host, 443), timeout=config.REQUEST_TIMEOUT
        ) as sock:
            with ssl.create_default_context().wrap_socket(
                sock, server_hostname=host
            ) as tls:
                cert = tls.getpeercert()
                return {
                    "issuer": dict(
                        x[0] for x in cert.get("issuer", [])
                    ).get("organizationName", ""),
                    "valid_until": cert.get("notAfter", ""),
                }
    except Exception as exc:
        return {"error": str(exc)[:100]}


def _ratio(a, b):
    return difflib.SequenceMatcher(
        None,
        str(a or "").lower(),
        str(b or "").lower()
    ).ratio()


def _form_summary(page, host):
    summaries = []
    external_actions = 0
    password_forms = 0

    for form in page.forms:
        action = urljoin(
            "https://" + host + "/",
            form.get("action") or ""
        )
        action_host = (urlparse(action).hostname or "").lower()

        external = bool(
            action_host
            and action_host != host
            and not action_host.endswith("." + host)
        )

        external_actions += int(external)
        password_forms += int(
            form.get("password_fields", 0) > 0
        )

        summaries.append({
            "method": form.get("method"),
            "input_count": form.get("input_count"),
            "password_fields": form.get("password_fields"),
            "external_action": external,
            "action_host": action_host,
        })

    return {
        "count": len(summaries),
        "password_forms": password_forms,
        "external_actions": external_actions,
        "forms": summaries[:15],
    }


def compare_pages(sub, ref, sub_host, ref_host):
    """Return similarity signals. Scores are evidence indicators, not proof."""
    parts = {
        "title": _ratio(sub.title, ref.title),
        "structure": difflib.SequenceMatcher(
            None, sub.tags[:500], ref.tags[:500]
        ).ratio(),
        "description": _ratio(
            sub.meta.get("description", ""),
            ref.meta.get("description", "")
        ),
        "text": _ratio(sub.text[:6000], ref.text[:6000]),
        "images": _ratio(
            " ".join(x.get("alt", "") for x in sub.images),
            " ".join(x.get("alt", "") for x in ref.images)
        ),
        "favicon": (
            1.0 if not sub.favicon and not ref.favicon else
            float(bool(
                sub.favicon
                and ref.favicon
                and urlparse(sub.favicon).path.split("/")[-1].lower()
                == urlparse(ref.favicon).path.split("/")[-1].lower()
            ))
        ),
    }

    score = (
        0.18 * parts["title"]
        + 0.22 * parts["structure"]
        + 0.10 * parts["description"]
        + 0.30 * parts["text"]
        + 0.10 * parts["images"]
        + 0.10 * parts["favicon"]
    )

    return {
        "parts": {k: round(v, 3) for k, v in parts.items()},
        "score": round(score, 3),
        "domain_similarity": round(
            _ratio(sub_host, ref_host), 3
        ),
        "same_domain": (
            registered_domain(sub_host)
            == registered_domain(ref_host)
        ),
        "investigated_forms": _form_summary(sub, sub_host),
        "reference_forms": _form_summary(ref, ref_host),
    }


def classify(page, host, cmp, https):
    evidence = []

    if not https:
        evidence.append(
            "The investigated page uses HTTP rather than HTTPS; "
            "this is a security weakness, not proof of cloning."
        )

    if cmp is None:
        return (
            "Suspicious" if not https else "Inconclusive"
        ), evidence + [
            "No trusted reference page was compared, so clone "
            "similarity could not be measured."
        ]

    evidence.append(
        f"Combined page similarity to reference: {cmp['score']:.0%}."
    )

    if cmp["same_domain"]:
        return "Potentially Original", evidence + [
            "The investigated and reference hosts resolve to the "
            "same approximate registered domain."
        ]

    evidence.append(
        f"The domains differ; hostname similarity is "
        f"{cmp['domain_similarity']:.0%}."
    )

    forms = cmp.get("investigated_forms", {})

    if forms.get("password_forms"):
        evidence.append(
            f"The investigated page contains "
            f"{forms['password_forms']} form(s) with password fields."
        )

    if forms.get("external_actions"):
        evidence.append(
            f"{forms['external_actions']} form(s) submit to a "
            "different host; review the destination carefully."
        )

    if cmp["score"] >= 0.78:
        return "Potentially Cloned", evidence + [
            "A different domain hosts a page with strong similarity "
            "across multiple page signals."
        ]

    if cmp["score"] >= 0.48 or cmp["domain_similarity"] >= 0.72:
        return "Suspicious", evidence + [
            "Some page or domain indicators resemble the reference; "
            "manual review is needed."
        ]

    return "Inconclusive", evidence + [
        "The available comparison did not find strong clone indicators."
    ]


def _ml_risk(assessment):
    """Safely extract the model's phishing-like score."""
    if not assessment:
        return None

    try:
        return float(assessment.get("phishing_risk_percent"))
    except (TypeError, ValueError, AttributeError):
        return None


def classify_url_only(url, brand, ml_assessment, redirect_analysis):
    """
    Classify from URL/domain and supporting URL-risk signals.

    These thresholds are transparent project heuristics, not
    scientifically validated probabilities.
    """
    evidence = []
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    risk = _ml_risk(ml_assessment)

    if not urlparse(url).scheme.lower() == "https":
        evidence.append(
            "The URL uses HTTP rather than HTTPS. This is a security "
            "weakness, but does not by itself prove phishing."
        )

    if brand:
        name = brand.get("name", "a known brand")
        official_url = brand.get("official_url", "")
        exact = bool(brand.get("exact_official_domain"))

        try:
            score = float(
                brand.get(
                    "domain_match_score",
                    brand.get("catalogue_match_score", 0)
                ) or 0
            )
        except (TypeError, ValueError):
            score = 0.0

        if exact:
            evidence.append(
                f"The hostname matches the known official "
                f"{name} domain in the local brand catalogue."
            )
            if official_url:
                evidence.append(
                    f"Catalogue reference: {official_url}"
                )

            return "Potentially Original", evidence

        evidence.append(
            f"Possible brand candidate: {name}. "
            f"Hostname match score: {score:.0%}."
        )

        if official_url:
            evidence.append(
                f"Official catalogue reference: {official_url}"
            )

        if score >= 0.90:
            evidence.append(
                "The hostname has a very strong resemblance to a "
                "known brand domain. This URL-only result does not "
                "prove that the webpage is a clone."
            )
            return "Potentially Cloned", evidence

        if score >= 0.80:
            evidence.append(
                "The hostname strongly resembles a known brand "
                "domain but is not its exact official domain."
            )
            return "Suspected Brand Misuse", evidence

        if score >= 0.65:
            evidence.append(
                "The hostname has a moderate resemblance to a known "
                "brand. Further review is recommended."
            )
            return "Suspicious", evidence

    else:
        evidence.append(
            "No sufficiently strong known-brand match was found "
            "in the current local brand catalogue."
        )

    if risk is not None:
        evidence.append(
            f"Random Forest phishing-like URL-risk estimate: "
            f"{risk:.1f}%. This is a model score, not a probability "
            "that the website is fraudulent."
        )

    if redirect_analysis:
        cross_count = int(
            redirect_analysis.get("cross_domain_redirect_count", 0)
        )
        downgrade_count = int(
            redirect_analysis.get("https_downgrade_count", 0)
        )

        if cross_count:
            evidence.append(
                f"The URL redirected across {cross_count} "
                "approximate registered-domain boundary/boundaries."
            )

        if downgrade_count:
            evidence.append(
                "An HTTPS-to-HTTP redirect was observed."
            )

    if risk is not None and risk >= 70:
        evidence.append(
            "The URL model detected a high phishing-like pattern score."
        )
        return "Suspicious", evidence

    if redirect_analysis and (
        redirect_analysis.get("https_downgrade_count", 0) > 0
    ):
        evidence.append(
            "The HTTPS downgrade is a warning signal requiring review."
        )
        return "Suspicious", evidence

    if risk is not None and risk >= 50:
        evidence.append(
            "The URL model detected some phishing-like characteristics."
        )
        return "Suspicious", evidence

    evidence.append(
        "The available URL and domain signals are insufficient "
        "to determine whether the website is genuine or cloned."
    )
    return "Inconclusive", evidence


def _network_error(exc):
    """Return a short explanation for a failed public-page retrieval."""
    if isinstance(exc, requests.exceptions.SSLError):
        return "The website's SSL/TLS connection could not be verified."

    if isinstance(exc, requests.exceptions.Timeout):
        return "The website did not respond before the connection timed out."

    if isinstance(exc, requests.exceptions.ConnectionError):
        return "A connection to the website could not be established."

    if isinstance(exc, requests.exceptions.RequestException):
        return "The website could not be retrieved."

    return str(exc)[:180]


def _partial_result(
    url,
    host,
    mode,
    ml_assessment,
    brand,
    reference_url="",
    retrieval_error="",
):
    """Build a URL-based result when public-page retrieval is unavailable."""
    evidence = []

    if retrieval_error:
        evidence.append(
            "Website content could not be retrieved: "
            + retrieval_error
        )

    redirect_analysis = analyze_redirects(url, url, [])

    if mode == "automatic":
        classification, url_evidence = classify_url_only(
            url,
            brand,
            ml_assessment,
            redirect_analysis,
        )
        evidence.extend(url_evidence)

    else:
        classification = "Inconclusive"

        if reference_url:
            reference_host = (
                urlparse(reference_url).hostname or ""
            ).lower()

            if reference_host:
                similarity = _ratio(
                    registered_domain(host),
                    registered_domain(reference_host)
                )

                evidence.append(
                    f"Hostname similarity to the supplied reference: "
                    f"{similarity:.0%}."
                )

                if (
                    registered_domain(host)
                    == registered_domain(reference_host)
                ):
                    evidence.append(
                        "Both URLs use the same approximate registered "
                        "domain. Page content could not be compared."
                    )
                elif similarity >= 0.72:
                    classification = "Suspicious"
                    evidence.append(
                        "The investigated domain resembles the reference "
                        "domain. Page comparison is unavailable, so "
                        "cloning cannot be confirmed."
                    )

        if ml_assessment:
            risk = _ml_risk(ml_assessment)
            if risk is not None:
                evidence.append(
                    f"Random Forest URL-risk estimate: {risk:.1f}%."
                )

    evidence.append(
        "This result is based on URL and domain signals only; "
        "website content, forms and visual similarity were not inspected."
    )

    details = {
        "url": url,
        "final_url": url,
        "hostname": host,
        "http_status": None,
        "https": urlparse(url).scheme.lower() == "https",
        "title": "",
        "description": "",
        "favicon": "",
        "external_link_hosts": [],
        "script_count": 0,
        "image_count": 0,
        "form_analysis": {
            "count": 0,
            "password_forms": 0,
            "external_actions": 0,
            "forms": [],
        },
        "ssl": None,
        "comparison": None,
        "reference_url": reference_url,
        "detection_mode": mode,
        "ml_assessment": ml_assessment,
        "brand_identification": brand,
        "redirect_analysis": redirect_analysis,
        "reference_redirect_analysis": None,
        "limitations": [
            "The website could not be retrieved, so page content and HTML were not compared.",
            "The redirect chain could not be fully inspected because retrieval failed.",
            "URL and domain resemblance are warning signals, not proof of cloning or fraud.",
            "The brand catalogue is limited and can miss brands or produce false candidates.",
            "A valid HTTPS certificate does not establish that a website is genuine.",
            "The Random Forest score is supplementary and is not proof of cloning.",
        ],
    }

    summary = (
        f"{host}: {classification}. "
        "A URL-based assessment was completed, but website content "
        "could not be inspected."
    )

    return classification, summary, evidence, details


def analyze(url, reference_url="", mode="reference"):
    """Run URL intelligence, redirect analysis and optional page comparison."""

    url = (url or "").strip()
    reference_url = (reference_url or "").strip()

    try:
        parsed = urlparse(url)

        if (
            parsed.scheme.lower() not in ("http", "https")
            or not parsed.hostname
        ):
            raise ValueError(
                "Enter a full URL starting with http:// or https://"
            )

        if parsed.username or parsed.password:
            raise ValueError(
                "URLs containing embedded credentials are not accepted."
            )

        _ = parsed.port

    except ValueError as exc:
        raise ValueError(str(exc) or "The URL is malformed.")

    host = (parsed.hostname or "").lower().rstrip(".")

    if mode not in ("automatic", "reference"):
        mode = "reference"

    ml_assessment = ml_model.assess_url(url)

    empty_page = parse_html("")
    brand = None

    if mode == "automatic":
        brand = brand_intelligence.identify_brand(url, empty_page)

    ok, msg = validate_url(url)

    if not ok:
        if msg == "Host name could not be resolved.":
            return _partial_result(
                url=url,
                host=host,
                mode=mode,
                ml_assessment=ml_assessment,
                brand=brand,
                reference_url=reference_url,
                retrieval_error=msg,
            )

        raise ValueError(msg)

    try:
        status, html, final_url, redirect_chain = fetch(url)
    except requests.exceptions.RequestException as exc:
        return _partial_result(
            url=url,
            host=host,
            mode=mode,
            ml_assessment=ml_assessment,
            brand=brand,
            reference_url=reference_url,
            retrieval_error=_network_error(exc),
        )

    final_host = (
        urlparse(final_url).hostname or ""
    ).lower()

    https = urlparse(final_url).scheme.lower() == "https"
    page = parse_html(html)

    redirect_analysis = analyze_redirects(
        url, final_url, redirect_chain
    )
    evidence = redirect_evidence(redirect_analysis)

    if mode == "automatic":
        brand = brand_intelligence.identify_brand(final_url, page)

    cmp = None
    effective_reference = reference_url
    reference_error = ""
    reference_redirect_analysis = None

    if mode == "automatic":
        if brand and not brand.get("exact_official_domain"):
            effective_reference = brand.get("official_url", "")

            if effective_reference:
                try:
                    (
                        ref_status,
                        ref_html,
                        ref_final,
                        ref_redirect_chain,
                    ) = fetch(effective_reference)

                    reference_redirect_analysis = analyze_redirects(
                        effective_reference,
                        ref_final,
                        ref_redirect_chain,
                    )

                    cmp = compare_pages(
                        page,
                        parse_html(ref_html),
                        final_host,
                        (
                            urlparse(ref_final).hostname or ""
                        ).lower(),
                    )
                except requests.exceptions.RequestException as exc:
                    reference_error = _network_error(exc)

    elif reference_url:
        ref_ok, ref_msg = validate_url(reference_url)

        if not ref_ok:
            if ref_msg == "Host name could not be resolved.":
                reference_error = ref_msg
            else:
                raise ValueError("Reference: " + ref_msg)
        else:
            try:
                (
                    ref_status,
                    ref_html,
                    ref_final,
                    ref_redirect_chain,
                ) = fetch(reference_url)

                reference_redirect_analysis = analyze_redirects(
                    reference_url,
                    ref_final,
                    ref_redirect_chain,
                )

                cmp = compare_pages(
                    page,
                    parse_html(ref_html),
                    final_host,
                    (
                        urlparse(ref_final).hostname or ""
                    ).lower(),
                )
            except requests.exceptions.RequestException as exc:
                reference_error = _network_error(exc)

    if mode == "automatic":
        classification, url_evidence = classify_url_only(
            url,
            brand,
            ml_assessment,
            redirect_analysis,
        )
        evidence.extend(url_evidence)

        if cmp:
            evidence.append(
                f"Supplementary page similarity to the brand reference: "
                f"{cmp['score']:.0%}. This comparison does not replace "
                "the URL-based classification."
            )

    else:
        classification, comparison_evidence = classify(
            page, final_host, cmp, https
        )
        evidence.extend(comparison_evidence)

    if reference_error:
        evidence.append(
            "The trusted reference page could not be retrieved: "
            + reference_error
        )

    risk = _ml_risk(ml_assessment)

    if ml_assessment and risk is not None:
        evidence.append(
            f"Random Forest URL-risk estimate: {risk:.1f}% "
            "phishing-like pattern score. This is supplementary "
            "and is not proof of cloning."
        )

    external_hosts = sorted({
        urlparse(urljoin(final_url, link)).hostname
        for link in page.links
        if urlparse(urljoin(final_url, link)).hostname
        and urlparse(urljoin(final_url, link)).hostname != final_host
    })

    form_analysis = _form_summary(page, final_host)

    details = {
        "url": url,
        "final_url": final_url,
        "hostname": final_host,
        "http_status": status,
        "https": https,
        "title": page.title,
        "description": page.meta.get("description", ""),
        "favicon": (
            urljoin(final_url, page.favicon)
            if page.favicon else ""
        ),
        "external_link_hosts": external_hosts[:20],
        "script_count": len(page.scripts),
        "image_count": len(page.images),
        "form_analysis": form_analysis,
        "ssl": ssl_info(final_host) if https else None,
        "comparison": cmp,
        "reference_url": effective_reference,
        "detection_mode": mode,
        "ml_assessment": ml_assessment,
        "brand_identification": brand,
        "redirect_analysis": redirect_analysis,
        "reference_redirect_analysis": reference_redirect_analysis,
        "limitations": [
            "Automatic mode classifies from URL, brand-domain and supporting URL-risk signals.",
            "URL-only lookalike detection cannot prove that a webpage is an actual clone.",
            "Potentially Cloned and Suspected Brand Misuse are heuristic warning labels, not verified findings.",
            "Redirect-chain findings are indicators, not proof of phishing.",
            "Registered-domain comparison is a conservative approximation, not a full public-suffix-list implementation.",
            "Page similarity uses public HTML text, metadata, tag sequence, image alt text and favicon filename; it is not pixel-level visual comparison.",
            "The brand catalogue is limited and can miss brands or produce false candidates.",
            "Similarity and URL-risk scores are indicators, not proof of ownership, cloning or fraud.",
            "A valid HTTPS certificate does not establish that a website is genuine.",
            "Only a bounded portion of the public HTML is inspected; dynamic content may be missed.",
        ],
    }

    if mode == "automatic":
        summary = f"{final_host}: {classification}. URL-first automatic assessment."
        if brand:
            summary += f" Brand candidate: {brand.get('name', 'Unknown')}."
    else:
        summary = f"{final_host}: {classification}. " + (
            f"Compared with {reference_url}"
            if cmp
            else "No successful reference comparison."
        )

    return classification, summary, evidence, details
