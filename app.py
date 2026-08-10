"""
WebGuard - Website Security Posture Analyzer
Flask backend. Orchestrates passive/defensive checks against a target
URL and returns a structured JSON report. No exploitation of any kind
is performed; every check inspects publicly available information only.
"""

import datetime
import traceback

from flask import Flask, render_template, request, jsonify

import checks

app = Flask(__name__)

# Category weights for the overall score (must sum to 100).
CATEGORY_WEIGHTS = {
    "SSL/TLS": 25,
    "DNS": 15,
    "Security Headers": 25,
    "Cookies": 10,
    "URL Analysis": 15,
    "Domain Information (WHOIS)": 10,
}


def risk_level(score):
    if score is None:
        return "UNKNOWN"
    if score >= 90:
        return "LOW"
    if score >= 75:
        return "LOW-MEDIUM"
    if score >= 50:
        return "MEDIUM"
    if score >= 25:
        return "HIGH"
    return "CRITICAL"


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True) or {}
    raw_input = data.get("url", "")

    try:
        normalized_url, hostname = checks.normalize_url(raw_input)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    categories = []

    # --- SSL/TLS ---
    try:
        ssl_findings = checks.check_ssl(hostname)
    except Exception:
        ssl_findings = [checks.finding(
            "SSL/TLS check", "UNAVAILABLE", "HIGH",
            "An unexpected error occurred.", "Could not complete this check.",
            "Retry the scan.",
        )]
    categories.append({"category": "SSL/TLS", "findings": ssl_findings})

    # --- DNS ---
    try:
        dns_findings = checks.check_dns(hostname)
    except Exception:
        dns_findings = [checks.finding(
            "DNS check", "UNAVAILABLE", "HIGH",
            "An unexpected error occurred.", "Could not complete this check.",
            "Retry the scan.",
        )]
    categories.append({"category": "DNS", "findings": dns_findings})

    # --- Headers (also gives us the response object for cookies) ---
    resp = None
    try:
        header_findings, resp = checks.check_headers(normalized_url)
    except Exception:
        header_findings = [checks.finding(
            "HTTP headers check", "UNAVAILABLE", "MEDIUM",
            "An unexpected error occurred.", "Could not complete this check.",
            "Retry the scan.",
        )]
    categories.append({"category": "Security Headers", "findings": header_findings})

    # --- Cookies ---
    try:
        cookie_findings = checks.check_cookies(resp)
    except Exception:
        cookie_findings = [checks.finding(
            "Cookie check", "UNAVAILABLE", "MEDIUM",
            "An unexpected error occurred.", "Could not complete this check.",
            "Retry the scan.",
        )]
    categories.append({"category": "Cookies", "findings": cookie_findings})

    # --- URL analysis ---
    try:
        url_findings = checks.check_url_analysis(raw_input, normalized_url, hostname)
    except Exception:
        url_findings = [checks.finding(
            "URL analysis", "UNAVAILABLE", "LOW",
            "An unexpected error occurred.", "Could not complete this check.",
            "Retry the scan.",
        )]
    categories.append({"category": "URL Analysis", "findings": url_findings})

    # --- WHOIS (optional) ---
    try:
        whois_findings = checks.check_whois(hostname)
    except Exception:
        whois_findings = [checks.finding(
            "WHOIS lookup", "UNAVAILABLE", "INFO",
            "An unexpected error occurred.", "WHOIS is optional/supplementary data.",
            "Try an online WHOIS lookup service manually.",
        )]
    categories.append({"category": "Domain Information (WHOIS)", "findings": whois_findings})

    # --- Scoring ---
    total_weight_used = 0
    weighted_sum = 0
    for cat in categories:
        cat_score = checks.score_findings(cat["findings"])
        cat["score"] = cat_score
        cat["risk_level"] = risk_level(cat_score)
        if cat_score is not None:
            w = CATEGORY_WEIGHTS.get(cat["category"], 0)
            weighted_sum += cat_score * w
            total_weight_used += w

    overall_score = round(weighted_sum / total_weight_used, 1) if total_weight_used > 0 else None

    result = {
        "target_url": normalized_url,
        "hostname": hostname,
        "scan_time": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "overall_score": overall_score,
        "risk_level": risk_level(overall_score),
        "categories": categories,
    }
    return jsonify(result)


@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Internal server error", "detail": str(e)}), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
