from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import SplitResult, unquote, urlsplit, urlunsplit
from uuid import uuid4

from .schemas import (
    AnalysisResponse,
    DataHandling,
    Finding,
    FindingSeverity,
    ObservationSignals,
    RiskLevel,
    TargetSummary,
)


class InvalidTarget(ValueError):
    pass


@dataclass(frozen=True)
class ParsedTarget:
    kind: str
    original: str
    split: SplitResult
    hostname: str
    registrable_domain: str
    normalized_url: str | None
    query_redacted: bool
    fragment_redacted: bool
    is_ip: bool


# This intentionally small, bundled suffix set avoids an online public-suffix update.
COMMON_SECOND_LEVEL_SUFFIXES = {
    "ac.uk",
    "co.in",
    "co.jp",
    "co.nz",
    "co.uk",
    "co.za",
    "com.au",
    "com.br",
    "com.cn",
    "com.mx",
    "com.sg",
    "com.tr",
    "gov.uk",
    "net.au",
    "org.au",
    "org.uk",
}

SUSPICIOUS_TLDS = {
    "buzz",
    "cam",
    "click",
    "country",
    "download",
    "fit",
    "gq",
    "kim",
    "link",
    "loan",
    "men",
    "ml",
    "mom",
    "party",
    "review",
    "science",
    "stream",
    "support",
    "tk",
    "top",
    "work",
    "zip",
}

SUSPICIOUS_HOST_WORDS = {
    "account",
    "auth",
    "confirm",
    "invoice",
    "login",
    "password",
    "recover",
    "secure",
    "signin",
    "support",
    "unlock",
    "update",
    "verify",
    "wallet",
}

BRAND_DOMAINS: dict[str, set[str]] = {
    "adobe": {"adobe.com"},
    "amazon": {"amazon.com"},
    "apple": {"apple.com"},
    "bankofamerica": {"bankofamerica.com"},
    "chase": {"chase.com"},
    "coinbase": {"coinbase.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"},
    "facebook": {"facebook.com", "fb.com"},
    "google": {"google.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "netflix": {"netflix.com"},
    "paypal": {"paypal.com"},
    "wellsfargo": {"wellsfargo.com"},
}

KNOWN_JS_BEHAVIORS: dict[str, tuple[str, str]] = {
    "clipboard": ("Clipboard access", "The page script accesses clipboard data."),
    "dynamic script": ("Dynamic script injection", "The page dynamically injects executable scripts."),
    "eval": ("Dynamic code execution", "The page uses eval-like dynamic code execution."),
    "fingerprint": ("Browser fingerprinting", "The page collects signals commonly used for browser fingerprinting."),
    "keylog": ("Keystroke capture", "The page contains behavior consistent with broad keystroke capture."),
    "obfuscat": ("Obfuscated JavaScript", "The page contains heavily obfuscated JavaScript."),
    "websocket": ("Persistent socket", "The page opens a persistent WebSocket connection."),
}


def _finding(
    code: str,
    category: str,
    title: str,
    description: str,
    severity: FindingSeverity,
    points: int,
) -> Finding:
    return Finding(
        code=code,
        category=category,
        title=title,
        description=description,
        severity=severity,
        points=points,
    )


def _idna_hostname(hostname: str) -> str:
    hostname = hostname.strip().rstrip(".")
    if not hostname:
        raise InvalidTarget("target must include a hostname")
    if any(character.isspace() or ord(character) < 32 for character in hostname):
        raise InvalidTarget("hostname contains invalid whitespace or control characters")
    try:
        ipaddress.ip_address(hostname)
        return hostname.lower()
    except ValueError:
        pass
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidTarget("hostname is not valid IDNA") from exc
    if len(ascii_hostname) > 253:
        raise InvalidTarget("hostname is longer than 253 characters")
    labels = ascii_hostname.split(".")
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or re.fullmatch(r"[a-z0-9-]+", label) is None
        for label in labels
    ):
        raise InvalidTarget("hostname contains an invalid label")
    return ascii_hostname


def registrable_domain(hostname: str) -> str:
    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass
    labels = hostname.split(".")
    if len(labels) <= 2:
        return hostname
    final_two = ".".join(labels[-2:])
    if final_two in COMMON_SECOND_LEVEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return final_two


def _netloc(hostname: str, port: int | None) -> str:
    host = f"[{hostname}]" if ":" in hostname else hostname
    return f"{host}:{port}" if port is not None else host


def parse_url(raw_url: str) -> ParsedTarget:
    original = raw_url.strip()
    if not original:
        raise InvalidTarget("URL cannot be empty")
    if any(ord(character) < 32 for character in original):
        raise InvalidTarget("URL contains control characters")
    split = urlsplit(original)
    if split.scheme.lower() not in {"http", "https"}:
        raise InvalidTarget("only http and https URLs can be analyzed")
    if split.hostname is None:
        raise InvalidTarget("URL must include a hostname")
    hostname = _idna_hostname(split.hostname)
    try:
        port = split.port
    except ValueError as exc:
        raise InvalidTarget("URL contains an invalid port") from exc
    normalized = urlunsplit(
        (
            split.scheme.lower(),
            _netloc(hostname, port),
            split.path or "/",
            "",
            "",
        )
    )
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False
    return ParsedTarget(
        kind="url",
        original=original,
        split=split,
        hostname=hostname,
        registrable_domain=registrable_domain(hostname),
        normalized_url=normalized,
        query_redacted=bool(split.query),
        fragment_redacted=bool(split.fragment),
        is_ip=is_ip,
    )


def parse_domain(raw_domain: str) -> ParsedTarget:
    original = raw_domain.strip()
    if "://" in original or any(character in original for character in "/?#@"):
        raise InvalidTarget("domain must be a hostname without a scheme, path, port, or user information")
    hostname = _idna_hostname(original)
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False
    split = urlsplit(f"https://{_netloc(hostname, None)}/")
    return ParsedTarget(
        kind="domain",
        original=original,
        split=split,
        hostname=hostname,
        registrable_domain=registrable_domain(hostname),
        normalized_url=None,
        query_redacted=False,
        fragment_redacted=False,
        is_ip=is_ip,
    )


def _edit_distance(left: str, right: str) -> int:
    if left == right:
        return 0
    if not left:
        return len(right)
    previous = list(range(len(right) + 1))
    for left_index, left_character in enumerate(left, start=1):
        current = [left_index]
        for right_index, right_character in enumerate(right, start=1):
            current.append(
                min(
                    current[-1] + 1,
                    previous[right_index] + 1,
                    previous[right_index - 1] + (left_character != right_character),
                )
            )
        previous = current
    return previous[-1]


def _domain_is_expected(hostname: str, expected_domains: set[str]) -> bool:
    return any(hostname == domain or hostname.endswith(f".{domain}") for domain in expected_domains)


def _brand_lookalike(parsed: ParsedTarget) -> tuple[str, set[str]] | None:
    label = parsed.registrable_domain.split(".")[0]
    compact = re.sub(r"[^a-z0-9]", "", label)
    tokens = {token for token in re.split(r"[^a-z0-9]+", label) if token}
    for brand, official_domains in BRAND_DOMAINS.items():
        if _domain_is_expected(parsed.hostname, official_domains):
            continue
        # Attackers commonly append urgency words after a hyphen (for example,
        # "paypa1-secure-login"). Compare both the full label and its tokens,
        # plus short windows, so the extra words do not hide a near-spelling.
        candidates = {compact, *tokens}
        for width in range(max(4, len(brand) - 1), len(brand) + 2):
            candidates.update(compact[index : index + width] for index in range(max(0, len(compact) - width + 1)))
        close_typo = any(
            (distance := _edit_distance(candidate, brand)) <= 1
            or (len(brand) >= 8 and distance <= 2)
            for candidate in candidates
        )
        embedded = brand in compact and compact != brand
        if close_typo or embedded:
            return brand, official_domains
    return None


def _cross_domain_redirects(redirect_chain: list[str], target_domain: str) -> tuple[int, int]:
    valid_count = 0
    foreign_domains: set[str] = set()
    for item in redirect_chain:
        try:
            redirect = parse_url(item)
        except InvalidTarget:
            continue
        valid_count += 1
        if redirect.registrable_domain != target_domain:
            foreign_domains.add(redirect.registrable_domain)
    return valid_count, len(foreign_domains)


def _analyze_lexical(parsed: ParsedTarget) -> list[Finding]:
    findings: list[Finding] = []
    split = parsed.split
    if parsed.kind == "url" and split.scheme.lower() == "http":
        findings.append(
            _finding(
                "url.insecure_transport",
                "url",
                "Unencrypted connection",
                "The URL uses HTTP, so traffic and entered credentials may be exposed in transit.",
                FindingSeverity.high,
                18,
            )
        )
    if parsed.kind == "url" and (split.username is not None or split.password is not None):
        findings.append(
            _finding(
                "url.embedded_credentials",
                "url",
                "User information embedded in URL",
                "The URL places user information before the hostname, a pattern that can disguise the real destination.",
                FindingSeverity.high,
                25,
            )
        )
    if parsed.is_ip:
        findings.append(
            _finding(
                "domain.ip_address",
                "domain",
                "IP address used instead of a domain",
                "The destination uses a raw IP address, which removes normal domain identity cues.",
                FindingSeverity.high,
                22,
            )
        )
    else:
        if any(label.startswith("xn--") for label in parsed.hostname.split(".")):
            findings.append(
                _finding(
                    "domain.punycode",
                    "domain",
                    "Internationalized hostname encoding",
                    "The hostname contains Punycode. This can be legitimate, but it is also used for visual lookalikes.",
                    FindingSeverity.medium,
                    16,
                )
            )
        labels = parsed.hostname.split(".")
        if len(labels) >= 5:
            findings.append(
                _finding(
                    "domain.deep_subdomains",
                    "domain",
                    "Deep subdomain chain",
                    "The hostname uses many subdomain levels, which can make the registered domain harder to notice.",
                    FindingSeverity.medium,
                    8,
                )
            )
        tld = labels[-1]
        if tld in SUSPICIOUS_TLDS:
            findings.append(
                _finding(
                    "domain.abuse_prone_tld",
                    "domain",
                    "Higher-risk top-level domain",
                    f"The .{tld} namespace is frequently seen in short-lived abuse campaigns; this is not proof by itself.",
                    FindingSeverity.medium,
                    10,
                )
            )
        registered_label = parsed.registrable_domain.split(".")[0]
        host_tokens = set(re.findall(r"[a-z0-9]+", unquote(parsed.hostname).lower()))
        suspicious_words = sorted(host_tokens & SUSPICIOUS_HOST_WORDS)
        if suspicious_words:
            findings.append(
                _finding(
                    "domain.urgency_terms",
                    "domain",
                    "Security or account terms in hostname",
                    f"The hostname uses attention-sensitive terms ({', '.join(suspicious_words[:4])}).",
                    FindingSeverity.low,
                    min(10, 4 + 2 * len(suspicious_words)),
                )
            )
        if registered_label.count("-") >= 2:
            findings.append(
                _finding(
                    "domain.many_hyphens",
                    "domain",
                    "Hyphen-heavy registered name",
                    "The registered domain label uses multiple hyphens, a pattern common in disposable impersonation domains.",
                    FindingSeverity.low,
                    6,
                )
            )
        lookalike = _brand_lookalike(parsed)
        if lookalike:
            brand, official_domains = lookalike
            findings.append(
                _finding(
                    "domain.brand_lookalike",
                    "domain",
                    "Possible brand lookalike",
                    f"The registered name resembles {brand.title()}, but it is not one of the known domains ({', '.join(sorted(official_domains))}).",
                    FindingSeverity.critical,
                    35,
                )
            )
    if len(parsed.hostname) > 50:
        findings.append(
            _finding(
                "domain.long_hostname",
                "domain",
                "Unusually long hostname",
                "A long hostname can obscure the registered domain in a browser address bar.",
                FindingSeverity.low,
                6,
            )
        )
    if parsed.kind == "url":
        default_port = split.port is None or (split.scheme == "http" and split.port == 80) or (split.scheme == "https" and split.port == 443)
        if not default_port:
            findings.append(
                _finding(
                    "url.nonstandard_port",
                    "url",
                    "Non-standard web port",
                    "The URL uses a non-standard port, which deserves additional scrutiny.",
                    FindingSeverity.low,
                    5,
                )
            )
        if len(parsed.original) > 160:
            findings.append(
                _finding(
                    "url.long_url",
                    "url",
                    "Unusually long URL",
                    "The submitted URL is long enough to hide meaningful destination details.",
                    FindingSeverity.low,
                    6,
                )
            )
        if split.query:
            query_keys = [part.split("=", 1)[0].lower() for part in split.query.split("&")]
            sensitive_keys = {"access_token", "auth", "code", "key", "password", "session", "token"}
            if sensitive_keys.intersection(query_keys):
                findings.append(
                    _finding(
                        "url.sensitive_query_key",
                        "url",
                        "Sensitive-looking query parameter",
                        "The URL has a query key associated with credentials or sessions. Its value was discarded.",
                        FindingSeverity.medium,
                        8,
                    )
                )
    return findings


def _analyze_signals(parsed: ParsedTarget, signals: ObservationSignals) -> list[Finding]:
    findings: list[Finding] = []
    if signals.domain_age_days is not None:
        if signals.domain_age_days < 30:
            findings.append(
                _finding(
                    "domain.very_new",
                    "domain",
                    "Very recently registered domain",
                    f"The supplied registration age is {signals.domain_age_days} days. New domains are common in short-lived phishing campaigns.",
                    FindingSeverity.high,
                    25,
                )
            )
        elif signals.domain_age_days < 180:
            findings.append(
                _finding(
                    "domain.recent",
                    "domain",
                    "Recently registered domain",
                    f"The supplied registration age is {signals.domain_age_days} days.",
                    FindingSeverity.medium,
                    12,
                )
            )
    redirect_count, foreign_count = _cross_domain_redirects(signals.redirect_chain, parsed.registrable_domain)
    if redirect_count >= 3:
        findings.append(
            _finding(
                "redirect.long_chain",
                "redirect",
                "Multiple redirects observed",
                f"The supplied redirect chain contains {redirect_count} valid web URLs.",
                FindingSeverity.medium,
                min(12, 5 + redirect_count),
            )
        )
    if foreign_count:
        findings.append(
            _finding(
                "redirect.cross_domain",
                "redirect",
                "Cross-domain redirects observed",
                f"The supplied chain crosses {foreign_count} other registered domain(s).",
                FindingSeverity.high,
                min(20, 12 + foreign_count * 2),
            )
        )
    certificate = signals.certificate
    if certificate:
        if certificate.present is False and parsed.split.scheme == "https":
            findings.append(
                _finding(
                    "certificate.missing",
                    "certificate",
                    "Certificate not observed",
                    "The supplied browser observation reports no certificate for this HTTPS target.",
                    FindingSeverity.high,
                    20,
                )
            )
        if certificate.valid is False:
            findings.append(
                _finding(
                    "certificate.invalid",
                    "certificate",
                    "Invalid certificate",
                    "The supplied browser observation reports that certificate validation failed.",
                    FindingSeverity.critical,
                    28,
                )
            )
        if certificate.hostname_matches is False:
            findings.append(
                _finding(
                    "certificate.hostname_mismatch",
                    "certificate",
                    "Certificate hostname mismatch",
                    "The supplied certificate observation does not match the requested hostname.",
                    FindingSeverity.critical,
                    28,
                )
            )
        if certificate.self_signed is True:
            findings.append(
                _finding(
                    "certificate.self_signed",
                    "certificate",
                    "Self-signed certificate",
                    "The supplied observation identifies a self-signed certificate.",
                    FindingSeverity.high,
                    18,
                )
            )
        if certificate.days_until_expiry is not None and certificate.days_until_expiry < 0:
            findings.append(
                _finding(
                    "certificate.expired",
                    "certificate",
                    "Expired certificate",
                    "The supplied certificate observation indicates that the certificate has expired.",
                    FindingSeverity.high,
                    20,
                )
            )
        elif certificate.days_until_expiry is not None and certificate.days_until_expiry <= 7:
            findings.append(
                _finding(
                    "certificate.expiring",
                    "certificate",
                    "Certificate expires soon",
                    f"The supplied certificate observation shows {certificate.days_until_expiry} day(s) until expiry.",
                    FindingSeverity.low,
                    6,
                )
            )
    page = signals.page
    if not page:
        return findings
    if page.password_field_count:
        points = 4 if parsed.split.scheme == "https" else 14
        severity = FindingSeverity.low if parsed.split.scheme == "https" else FindingSeverity.high
        findings.append(
            _finding(
                "page.password_fields",
                "page",
                "Password entry present",
                f"The supplied page observation found {page.password_field_count} password field(s).",
                severity,
                points,
            )
        )
    foreign_actions: set[str] = set()
    for action in page.form_actions:
        if not action.strip() or action.startswith(('#', '/')):
            continue
        try:
            action_target = parse_url(action)
        except InvalidTarget:
            continue
        if action_target.registrable_domain != parsed.registrable_domain:
            foreign_actions.add(action_target.registrable_domain)
    if foreign_actions:
        findings.append(
            _finding(
                "page.external_form_action",
                "page",
                "Form submits to another domain",
                f"A supplied form action sends data to {len(foreign_actions)} different registered domain(s).",
                FindingSeverity.critical,
                28,
            )
        )
    if page.hidden_element_count >= 10:
        findings.append(
            _finding(
                "page.hidden_elements",
                "page",
                "Many hidden elements",
                f"The supplied page observation found {page.hidden_element_count} hidden elements.",
                FindingSeverity.low,
                min(10, 5 + page.hidden_element_count // 50),
            )
        )
    matched_behaviors: set[str] = set()
    for reported_behavior in page.suspicious_javascript:
        for keyword, (title, description) in KNOWN_JS_BEHAVIORS.items():
            if keyword in reported_behavior and keyword not in matched_behaviors:
                matched_behaviors.add(keyword)
                points = 12 if keyword in {"eval", "keylog", "obfuscat"} else 7
                severity = FindingSeverity.high if points == 12 else FindingSeverity.medium
                findings.append(
                    _finding(
                        f"javascript.{keyword.replace(' ', '_')}",
                        "javascript",
                        title,
                        description,
                        severity,
                        points,
                    )
                )
    visual = page.visual_match
    if visual and visual.similarity >= 0.85:
        expected = set(visual.expected_domains)
        if not expected:
            expected = BRAND_DOMAINS.get(re.sub(r"[^a-z0-9]", "", visual.brand.lower()), set())
        if expected and not _domain_is_expected(parsed.hostname, expected):
            local_phrase = "on-device" if visual.processed_locally else "supplied"
            findings.append(
                _finding(
                    "visual.brand_mismatch",
                    "visual",
                    "Strong visual brand match on an unexpected domain",
                    f"The {local_phrase} comparison is {visual.similarity:.0%} similar to {visual.brand}, but the hostname is not an expected domain.",
                    FindingSeverity.critical,
                    35,
                )
            )
    return findings


def _risk_level(score: int) -> RiskLevel:
    if score >= 75:
        return RiskLevel.critical
    if score >= 50:
        return RiskLevel.high
    if score >= 25:
        return RiskLevel.medium
    return RiskLevel.low


def analyze(parsed: ParsedTarget, signals: ObservationSignals) -> AnalysisResponse:
    findings = _analyze_lexical(parsed) + _analyze_signals(parsed, signals)
    findings.sort(key=lambda finding: finding.points, reverse=True)
    score = min(100, sum(finding.points for finding in findings))
    level = _risk_level(score)
    if findings:
        summary = (
            f"{level.value.title()} risk ({score}/100). "
            f"Found {len(findings)} indicator(s); the strongest is: {findings[0].title}."
        )
    else:
        summary = "Low observed risk (0/100). No configured indicators were found in the supplied data."
    limitations = [
        "This is a triage result, not a verdict that a site is safe or malicious.",
        "The service made no request to the target and performed no DNS, WHOIS, certificate, or page-content retrieval.",
        "Optional browser observations are treated as supplied facts and are not independently verified.",
        "Registrable-domain detection uses a small offline suffix list and may be imprecise for uncommon suffixes.",
    ]
    return AnalysisResponse(
        id=uuid4(),
        analyzed_at=datetime.now(timezone.utc),
        target=TargetSummary(
            kind=parsed.kind,
            hostname=parsed.hostname,
            registrable_domain=parsed.registrable_domain,
            normalized_url=parsed.normalized_url,
            query_redacted=parsed.query_redacted,
            fragment_redacted=parsed.fragment_redacted,
        ),
        score=score,
        risk_level=level,
        summary=summary,
        findings=findings,
        limitations=limitations,
        data_handling=DataHandling(),
    )
