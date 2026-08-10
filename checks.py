"""
WebGuard - Website Security Posture Analyzer
Core check implementations. Every check is defensive/passive only:
it inspects publicly available information (TLS handshake, DNS records,
HTTP response headers, cookies, WHOIS records). No exploitation,
no brute forcing, no intrusive testing is performed anywhere here.
"""

import re
import socket
import ssl
import datetime
import ipaddress
import concurrent.futures
from urllib.parse import urlparse

import requests
import dns.resolver

try:
    import whois as pywhois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

REQUEST_TIMEOUT = 8
DNS_TIMEOUT = 5
SOCKET_TIMEOUT = 6
WHOIS_TIMEOUT = 8

SEVERITY_WEIGHT = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def finding(name, status, severity, evidence, explanation, recommendation):
    """Build a single finding record in a consistent shape."""
    return {
        "name": name,
        "status": status,  # PASS | WARNING | FAIL | UNAVAILABLE
        "severity": severity,  # CRITICAL | HIGH | MEDIUM | LOW | INFO
        "evidence": evidence,
        "explanation": explanation,
        "recommendation": recommendation,
    }


def score_findings(findings):
    """Compute a 0-100 score for a list of findings. Returns None if there
    is nothing scorable (e.g. everything is UNAVAILABLE or INFO-only)."""
    total_weight = 0
    earned = 0
    for f in findings:
        if f["status"] == "UNAVAILABLE":
            continue
        w = SEVERITY_WEIGHT.get(f["severity"], 0)
        if w == 0:
            continue
        total_weight += w
        if f["status"] == "PASS":
            earned += w
        elif f["status"] == "WARNING":
            earned += w * 0.5
        # FAIL earns 0
    if total_weight == 0:
        return None
    return round((earned / total_weight) * 100, 1)


def run_with_timeout(fn, timeout, *args, **kwargs):
    """Run fn in a worker thread and enforce a hard wall-clock timeout,
    used for libraries (like python-whois) that don't expose their own
    timeout parameter."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(fn, *args, **kwargs)
        return future.result(timeout=timeout)


# ---------------------------------------------------------------------------
# URL validation / normalization
# ---------------------------------------------------------------------------

def normalize_url(raw_url):
    """Turn user input like 'google.com' into 'https://google.com'.
    Returns (normalized_url, hostname) or raises ValueError."""
    raw_url = (raw_url or "").strip()
    if not raw_url:
        raise ValueError("Please enter a URL or domain name.")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_url):
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)
    hostname = parsed.hostname

    if not hostname:
        raise ValueError("That doesn't look like a valid URL or domain.")

    # basic hostname sanity check: letters/digits/dots/hyphens, or an IP
    valid_host = re.match(
        r"^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$",
        hostname,
    )
    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        pass

    if not valid_host and not is_ip and hostname != "localhost":
        raise ValueError(f"'{hostname}' doesn't look like a valid hostname.")

    return raw_url, hostname


# ---------------------------------------------------------------------------
# SSL / TLS check
# ---------------------------------------------------------------------------

def check_ssl(hostname, port=443):
    findings = []
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=SOCKET_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
                cipher = ssock.cipher()

        findings.append(finding(
            "HTTPS/TLS connection",
            "PASS", "HIGH",
            f"Successfully established a TLS connection on port {port} using {proto}.",
            "The site accepts encrypted HTTPS connections, protecting data in transit.",
            "No action needed.",
        ))

        # Certificate expiry
        not_after = cert.get("notAfter")
        if not_after:
            expire_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expire_dt - datetime.datetime.utcnow()).days
            if days_left < 0:
                findings.append(finding(
                    "Certificate validity",
                    "FAIL", "CRITICAL",
                    f"Certificate expired on {expire_dt.strftime('%Y-%m-%d')} ({abs(days_left)} days ago).",
                    "An expired certificate means browsers will show security warnings to visitors.",
                    "Renew the SSL/TLS certificate immediately.",
                ))
            elif days_left < 15:
                findings.append(finding(
                    "Certificate validity",
                    "WARNING", "HIGH",
                    f"Certificate expires in {days_left} day(s), on {expire_dt.strftime('%Y-%m-%d')}.",
                    "The certificate is close to expiring, which will break HTTPS if not renewed.",
                    "Renew the certificate soon, ideally with auto-renewal (e.g. Let's Encrypt/ACME).",
                ))
            else:
                findings.append(finding(
                    "Certificate validity",
                    "PASS", "MEDIUM",
                    f"Certificate is valid until {expire_dt.strftime('%Y-%m-%d')} ({days_left} days remaining).",
                    "The certificate has a healthy remaining lifetime.",
                    "No action needed.",
                ))

        # Protocol version
        if proto in ("TLSv1.3", "TLSv1.2"):
            findings.append(finding(
                "TLS protocol version",
                "PASS", "MEDIUM",
                f"Negotiated protocol: {proto}.",
                "Modern TLS versions (1.2/1.3) protect against known protocol-level attacks.",
                "No action needed.",
            ))
        else:
            findings.append(finding(
                "TLS protocol version",
                "WARNING", "HIGH",
                f"Negotiated protocol: {proto}.",
                "Older TLS versions (below 1.2) are deprecated and considered insecure.",
                "Disable TLS 1.0/1.1 on the server and only allow TLS 1.2+.",
            ))

        # Issuer info
        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        findings.append(finding(
            "Certificate issuer",
            "PASS", "INFO",
            f"Issued by: {issuer.get('organizationName', issuer.get('commonName', 'Unknown'))}. "
            f"Subject: {subject.get('commonName', 'Unknown')}.",
            "Shows which Certificate Authority vouches for this site's identity.",
            "Ensure the issuer is a trusted, well-known CA.",
        ))

        # cipher strength (basic informational)
        if cipher:
            findings.append(finding(
                "Cipher suite",
                "PASS", "LOW",
                f"Negotiated cipher: {cipher[0]} ({cipher[2]}-bit).",
                "The cipher suite used for this connection.",
                "Prefer modern AEAD ciphers (e.g. AES-GCM, ChaCha20-Poly1305); avoid RC4/3DES/CBC-only suites.",
            ))

    except ssl.SSLCertVerificationError as e:
        findings.append(finding(
            "HTTPS/TLS connection",
            "FAIL", "CRITICAL",
            f"Certificate verification failed: {e}",
            "The server's certificate could not be verified as trustworthy, which browsers will flag.",
            "Install a valid certificate from a trusted Certificate Authority.",
        ))
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError) as e:
        findings.append(finding(
            "HTTPS/TLS connection",
            "UNAVAILABLE", "HIGH",
            f"Could not establish a TLS connection: {e}",
            "The site may not support HTTPS on this port, or it did not respond in time.",
            "Verify the host is reachable and that HTTPS (port 443) is enabled.",
        ))
    except Exception as e:
        findings.append(finding(
            "HTTPS/TLS connection",
            "UNAVAILABLE", "HIGH",
            f"Unexpected error while checking SSL/TLS: {e}",
            "Could not complete the TLS check due to an unexpected error.",
            "Retry the scan; if this persists the host may be blocking automated TLS probes.",
        ))
    return findings


# ---------------------------------------------------------------------------
# DNS check
# ---------------------------------------------------------------------------

def _resolve(hostname, rtype, resolver):
    try:
        answers = resolver.resolve(hostname, rtype)
        return [r.to_text() for r in answers]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except Exception:
        return None  # signals an error distinct from "no records"


def check_dns(hostname):
    findings = []
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT

    try:
        a_records = _resolve(hostname, "A", resolver)
        aaaa_records = _resolve(hostname, "AAAA", resolver)
        mx_records = _resolve(hostname, "MX", resolver)
        ns_records = _resolve(hostname, "NS", resolver)
        txt_records = _resolve(hostname, "TXT", resolver)

        if a_records is None and aaaa_records is None:
            findings.append(finding(
                "DNS resolution",
                "UNAVAILABLE", "HIGH",
                "DNS lookup failed or timed out for this hostname.",
                "Could not resolve the domain to an IP address.",
                "Verify the domain name is spelled correctly and is currently registered/active.",
            ))
            return findings

        if a_records:
            findings.append(finding(
                "A record (IPv4)",
                "PASS", "INFO",
                f"Resolves to: {', '.join(a_records)}",
                "The domain has valid IPv4 address record(s).",
                "No action needed.",
            ))
        else:
            findings.append(finding(
                "A record (IPv4)",
                "WARNING", "LOW",
                "No IPv4 (A) records found.",
                "No IPv4 address is published for this hostname.",
                "Confirm this is intentional (e.g. IPv6-only deployment).",
            ))

        if aaaa_records:
            findings.append(finding(
                "AAAA record (IPv6)",
                "PASS", "INFO",
                f"Resolves to: {', '.join(aaaa_records)}",
                "The domain supports IPv6.",
                "No action needed.",
            ))
        else:
            findings.append(finding(
                "AAAA record (IPv6)",
                "WARNING", "INFO",
                "No IPv6 (AAAA) records found.",
                "The domain does not appear to support IPv6 yet.",
                "Consider adding IPv6 support for future-proofing (not a security requirement).",
            ))

        if ns_records:
            findings.append(finding(
                "Nameservers",
                "PASS", "INFO",
                f"{', '.join(ns_records)}",
                "Authoritative nameservers for this domain.",
                "No action needed.",
            ))

        if mx_records:
            findings.append(finding(
                "MX (mail) records",
                "PASS", "INFO",
                f"{', '.join(mx_records)}",
                "Mail exchange servers configured for this domain.",
                "No action needed.",
            ))

        # SPF / DMARC presence, informational email-spoofing hygiene
        txt_records = txt_records or []
        spf = any("v=spf1" in t.lower() for t in txt_records)
        dmarc_records = _resolve(f"_dmarc.{hostname}", "TXT", resolver) or []
        dmarc = any("v=dmarc1" in t.lower() for t in dmarc_records)

        if mx_records:
            if spf:
                findings.append(finding(
                    "SPF record",
                    "PASS", "MEDIUM",
                    "An SPF (v=spf1) TXT record was found.",
                    "SPF helps prevent email spoofing by declaring which servers may send mail for this domain.",
                    "No action needed.",
                ))
            else:
                findings.append(finding(
                    "SPF record",
                    "WARNING", "MEDIUM",
                    "No SPF record found in TXT records.",
                    "Without SPF, it is easier for attackers to spoof emails claiming to be from this domain.",
                    "Publish an SPF TXT record (v=spf1 ...) for the domain.",
                ))
            if dmarc:
                findings.append(finding(
                    "DMARC record",
                    "PASS", "MEDIUM",
                    "A DMARC TXT record was found at _dmarc subdomain.",
                    "DMARC builds on SPF/DKIM to reduce email spoofing and phishing risk.",
                    "No action needed.",
                ))
            else:
                findings.append(finding(
                    "DMARC record",
                    "WARNING", "MEDIUM",
                    "No DMARC record found.",
                    "Without DMARC, spoofed emails from this domain are harder to detect and block.",
                    "Publish a DMARC TXT record at _dmarc.<domain>.",
                ))

    except Exception as e:
        findings.append(finding(
            "DNS resolution",
            "UNAVAILABLE", "HIGH",
            f"Unexpected DNS error: {e}",
            "Could not complete DNS checks due to an unexpected error.",
            "Retry the scan.",
        ))
    return findings


# ---------------------------------------------------------------------------
# HTTP security headers check
# ---------------------------------------------------------------------------

HEADER_SPECS = [
    ("Strict-Transport-Security", "HIGH",
     "Forces browsers to only use HTTPS for this site, preventing downgrade/SSL-stripping attacks.",
     "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to server responses."),
    ("Content-Security-Policy", "HIGH",
     "Restricts which sources of scripts/styles/etc. the browser may load, mitigating XSS.",
     "Define a Content-Security-Policy header tailored to the site's actual resource needs."),
    ("X-Content-Type-Options", "MEDIUM",
     "Prevents browsers from MIME-sniffing responses away from the declared Content-Type.",
     "Add 'X-Content-Type-Options: nosniff' to server responses."),
    ("X-Frame-Options", "MEDIUM",
     "Prevents the site from being embedded in a hidden iframe (clickjacking).",
     "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN', or use CSP frame-ancestors."),
    ("Referrer-Policy", "LOW",
     "Controls how much referrer information is leaked to other sites when users navigate away.",
     "Add a 'Referrer-Policy' header, e.g. 'strict-origin-when-cross-origin'."),
    ("Permissions-Policy", "LOW",
     "Restricts which browser features (camera, geolocation, etc.) the page may use.",
     "Add a 'Permissions-Policy' header limiting unused browser features."),
]


def check_headers(url):
    findings = []
    try:
        resp = requests.get(
            url, timeout=REQUEST_TIMEOUT, allow_redirects=True,
            headers={"User-Agent": "WebGuard-Scanner/1.0 (+defensive security scan)"},
        )
        headers = resp.headers

        for header_name, severity, explanation, recommendation in HEADER_SPECS:
            value = headers.get(header_name)
            if value:
                findings.append(finding(
                    header_name,
                    "PASS", severity,
                    f"Present: {value[:150]}",
                    explanation,
                    "No action needed.",
                ))
            else:
                findings.append(finding(
                    header_name,
                    "FAIL" if severity == "HIGH" else "WARNING", severity,
                    "Header not present in the response.",
                    explanation,
                    recommendation,
                ))

        # Server / X-Powered-By info disclosure
        server_hdr = headers.get("Server")
        xpb = headers.get("X-Powered-By")
        disclosed = [h for h in (server_hdr, xpb) if h]
        if disclosed:
            findings.append(finding(
                "Server info disclosure",
                "WARNING", "LOW",
                f"Server header(s) reveal: {', '.join(disclosed)}",
                "Revealing server/framework versions can help attackers target known vulnerabilities.",
                "Suppress or genericize the 'Server' / 'X-Powered-By' headers.",
            ))
        else:
            findings.append(finding(
                "Server info disclosure",
                "PASS", "LOW",
                "No Server or X-Powered-By header disclosed.",
                "The server does not leak detailed version/technology information.",
                "No action needed.",
            ))

        findings.append(finding(
            "HTTP status / reachability",
            "PASS", "INFO",
            f"Final response: HTTP {resp.status_code} from {resp.url}",
            "The site responded successfully to a standard GET request.",
            "No action needed.",
        ))

        return findings, resp
    except requests.exceptions.SSLError as e:
        findings.append(finding(
            "HTTP security headers",
            "UNAVAILABLE", "HIGH",
            f"TLS error while fetching the page: {e}",
            "Could not retrieve HTTP headers because the HTTPS connection failed.",
            "Fix the underlying SSL/TLS configuration first.",
        ))
        return findings, None
    except requests.exceptions.Timeout:
        findings.append(finding(
            "HTTP security headers",
            "UNAVAILABLE", "MEDIUM",
            f"Request timed out after {REQUEST_TIMEOUT}s.",
            "The server did not respond in time.",
            "Verify the site is up and not blocking automated requests.",
        ))
        return findings, None
    except requests.exceptions.RequestException as e:
        findings.append(finding(
            "HTTP security headers",
            "UNAVAILABLE", "MEDIUM",
            f"Could not retrieve the page: {e}",
            "An HTTP-level error prevented header inspection.",
            "Verify the URL is correct and publicly accessible.",
        ))
        return findings, None


# ---------------------------------------------------------------------------
# Cookie security check
# ---------------------------------------------------------------------------

def check_cookies(resp):
    findings = []
    if resp is None:
        findings.append(finding(
            "Cookie security",
            "UNAVAILABLE", "MEDIUM",
            "No HTTP response available (page fetch failed).",
            "Cookies could not be inspected because the page could not be retrieved.",
            "Resolve connectivity issues first, then re-scan.",
        ))
        return findings

    try:
        raw_cookies = resp.raw.headers.getlist("Set-Cookie") if resp.raw else []
    except Exception:
        raw_cookies = []

    if not raw_cookies:
        findings.append(finding(
            "Cookies set",
            "PASS", "INFO",
            "No cookies were set on the initial response.",
            "No cookies to evaluate for security attributes on this page.",
            "No action needed.",
        ))
        return findings

    for raw in raw_cookies:
        name = raw.split("=", 1)[0].strip()
        lower = raw.lower()
        has_secure = "secure" in lower
        has_httponly = "httponly" in lower
        has_samesite = "samesite" in lower

        issues = []
        if not has_secure:
            issues.append("missing Secure")
        if not has_httponly:
            issues.append("missing HttpOnly")
        if not has_samesite:
            issues.append("missing SameSite")

        if not issues:
            findings.append(finding(
                f"Cookie: {name}",
                "PASS", "MEDIUM",
                "Has Secure, HttpOnly, and SameSite attributes set.",
                "Well-configured cookies resist theft via network sniffing, XSS, and CSRF.",
                "No action needed.",
            ))
        else:
            severity = "HIGH" if ("missing Secure" in issues or "missing HttpOnly" in issues) else "MEDIUM"
            findings.append(finding(
                f"Cookie: {name}",
                "WARNING", severity,
                f"Flags: {', '.join(issues)}.",
                "Cookies without Secure/HttpOnly/SameSite are more vulnerable to interception, "
                "XSS-based theft, or cross-site request forgery.",
                "Set Secure, HttpOnly, and an appropriate SameSite value on all sensitive cookies.",
            ))

    return findings


# ---------------------------------------------------------------------------
# URL analysis (static, string-based, no network)
# ---------------------------------------------------------------------------

def check_url_analysis(original_input, normalized_url, hostname):
    findings = []
    parsed = urlparse(normalized_url)

    if parsed.scheme == "https":
        findings.append(finding(
            "URL scheme",
            "PASS", "HIGH",
            f"URL uses '{parsed.scheme}://'.",
            "HTTPS encrypts traffic between the browser and server.",
            "No action needed.",
        ))
    else:
        findings.append(finding(
            "URL scheme",
            "FAIL", "HIGH",
            f"URL uses '{parsed.scheme}://'.",
            "Non-HTTPS URLs transmit data in plaintext, exposing it to interception.",
            "Use an https:// URL; enable HTTPS on the server if not already available.",
        ))

    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        findings.append(finding(
            "IP-based address",
            "WARNING", "MEDIUM",
            f"The host is a raw IP address ({hostname}) rather than a domain name.",
            "Legitimate sites usually use domain names; raw IPs are more commonly seen in phishing links.",
            "Prefer domain names; treat IP-only links with caution.",
        ))
    else:
        findings.append(finding(
            "IP-based address",
            "PASS", "INFO",
            "The host is a domain name, not a raw IP.",
            "This is the normal, expected pattern for legitimate websites.",
            "No action needed.",
        ))

    if "@" in normalized_url:
        findings.append(finding(
            "'@' symbol in URL",
            "FAIL", "HIGH",
            "The URL contains an '@' character.",
            "Attackers use '@' in URLs to hide the real destination host from users "
            "(everything before '@' is ignored by browsers).",
            "Avoid/remove '@' symbols in URLs; verify the true destination.",
        ))
    else:
        findings.append(finding(
            "'@' symbol in URL",
            "PASS", "INFO",
            "No '@' character present.",
            "No indication of host-masking via '@'.",
            "No action needed.",
        ))

    if hostname.startswith("xn--") or ".xn--" in hostname:
        findings.append(finding(
            "Punycode / IDN domain",
            "WARNING", "MEDIUM",
            f"Hostname contains punycode encoding: {hostname}",
            "Punycode (internationalized domains) can be used to visually spoof trusted brand names "
            "(homograph attacks).",
            "Verify the domain carefully; check the decoded Unicode form before trusting it.",
        ))
    else:
        findings.append(finding(
            "Punycode / IDN domain",
            "PASS", "INFO",
            "No punycode encoding detected in the hostname.",
            "No indication of a homograph/lookalike domain trick.",
            "No action needed.",
        ))

    subdomain_count = max(0, hostname.count(".") - 1)
    if subdomain_count >= 3:
        findings.append(finding(
            "Subdomain depth",
            "WARNING", "LOW",
            f"Hostname has {subdomain_count} subdomain levels: {hostname}",
            "Excessively deep subdomains are sometimes used to make phishing URLs look more legitimate "
            "at a glance.",
            "Verify the registrable (root) domain is what you expect.",
        ))
    else:
        findings.append(finding(
            "Subdomain depth",
            "PASS", "INFO",
            f"Hostname structure looks normal ({subdomain_count} subdomain level(s)).",
            "No unusual subdomain nesting detected.",
            "No action needed.",
        ))

    if len(normalized_url) > 100:
        findings.append(finding(
            "URL length",
            "WARNING", "LOW",
            f"URL is {len(normalized_url)} characters long.",
            "Unusually long URLs are sometimes used to obscure the real destination or hide parameters.",
            "Review long URLs carefully, especially unfamiliar query parameters.",
        ))
    else:
        findings.append(finding(
            "URL length",
            "PASS", "INFO",
            f"URL length is {len(normalized_url)} characters.",
            "Within a normal, unremarkable range.",
            "No action needed.",
        ))

    suspicious_words = ["login", "verify", "secure", "account", "update", "confirm", "banking"]
    hit_words = [w for w in suspicious_words if w in hostname.lower()]
    if hit_words:
        findings.append(finding(
            "Suspicious keywords in hostname",
            "WARNING", "LOW",
            f"Hostname contains: {', '.join(hit_words)}",
            "These words are commonly used in phishing domains impersonating login/account pages.",
            "Confirm this is the organization's real domain, not a lookalike.",
        ))
    else:
        findings.append(finding(
            "Suspicious keywords in hostname",
            "PASS", "INFO",
            "No common phishing-related keywords found in the hostname.",
            "No indication of keyword-based brand impersonation.",
            "No action needed.",
        ))

    return findings


# ---------------------------------------------------------------------------
# WHOIS (optional)
# ---------------------------------------------------------------------------

def check_whois(hostname):
    findings = []
    if not WHOIS_AVAILABLE:
        findings.append(finding(
            "WHOIS lookup",
            "UNAVAILABLE", "INFO",
            "The python-whois library is not installed.",
            "WHOIS is an optional, supplementary check.",
            "Install python-whois to enable domain registration details.",
        ))
        return findings

    try:
        w = run_with_timeout(pywhois.whois, WHOIS_TIMEOUT, hostname)

        if not w or not getattr(w, "domain_name", None):
            findings.append(finding(
                "WHOIS lookup",
                "UNAVAILABLE", "INFO",
                "Could not retrieve WHOIS data for this domain (registry may restrict/rate-limit queries).",
                "WHOIS data is optional and not always publicly queryable (privacy protection, rate limits).",
                "Try an online WHOIS lookup service manually if this information is needed.",
            ))
            return findings

        registrar = w.registrar if isinstance(w.registrar, str) else (w.registrar[0] if w.registrar else None)
        creation = w.creation_date
        expiration = w.expiration_date
        if isinstance(creation, list):
            creation = creation[0]
        if isinstance(expiration, list):
            expiration = expiration[0]

        findings.append(finding(
            "Domain registrar",
            "PASS", "INFO",
            f"Registrar: {registrar or 'Could not retrieve'}",
            "Identifies who the domain is registered through.",
            "No action needed.",
        ))

        if creation:
            age_days = (datetime.datetime.now() - creation.replace(tzinfo=None)).days
            age_years = round(age_days / 365, 1)
            if age_days < 90:
                findings.append(finding(
                    "Domain age",
                    "WARNING", "MEDIUM",
                    f"Registered on {creation.strftime('%Y-%m-%d')} ({age_days} days ago).",
                    "Very newly registered domains are somewhat more associated with phishing/scam campaigns "
                    "(this alone is not proof of anything malicious).",
                    "Exercise extra caution with very new domains, especially for sensitive transactions.",
                ))
            else:
                findings.append(finding(
                    "Domain age",
                    "PASS", "INFO",
                    f"Registered on {creation.strftime('%Y-%m-%d')} (~{age_years} years ago).",
                    "An established registration history is a mildly positive trust signal.",
                    "No action needed.",
                ))

        if expiration:
            days_to_expire = (expiration.replace(tzinfo=None) - datetime.datetime.now()).days
            if days_to_expire < 30:
                findings.append(finding(
                    "Domain expiration",
                    "WARNING", "MEDIUM",
                    f"Domain registration expires {expiration.strftime('%Y-%m-%d')} ({days_to_expire} days).",
                    "A soon-to-expire domain risks lapsing, which can lead to service outage or domain hijacking.",
                    "Renew the domain registration well before expiry.",
                ))
            else:
                findings.append(finding(
                    "Domain expiration",
                    "PASS", "INFO",
                    f"Domain registration expires {expiration.strftime('%Y-%m-%d')}.",
                    "The domain is not at imminent risk of expiring.",
                    "No action needed.",
                ))

    except concurrent.futures.TimeoutError:
        findings.append(finding(
            "WHOIS lookup",
            "UNAVAILABLE", "INFO",
            f"WHOIS query timed out after {WHOIS_TIMEOUT}s.",
            "The WHOIS server did not respond in time; this is optional/supplementary data.",
            "Retry later or use an online WHOIS lookup service.",
        ))
    except Exception as e:
        findings.append(finding(
            "WHOIS lookup",
            "UNAVAILABLE", "INFO",
            f"WHOIS lookup failed: {e}",
            "WHOIS servers commonly rate-limit or block automated queries; this is optional data.",
            "Try an online WHOIS lookup service manually if this information is needed.",
        ))
    return findings
