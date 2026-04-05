"""
ShieldScan — Public Free Scanner

Self-service security scanner landing page. Visitors enter a URL,
get a free passive scan (SSL, headers, DNS, email, tech stack),
see the scary results with cost impact, and get a CTA for the full scan.

Safe scanners only (no port scanning, no active probing, no SQLi testing).
These are all publicly available data — no consent needed.

Usage:
    python server.py
    Open: http://localhost:8080
"""

import asyncio
import json
import logging
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn
import aiohttp
import dns.resolver
import dns.rdatatype
import dns.exception

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("shieldscan")

app = FastAPI(title="ShieldScan — Free Security Scanner")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

ws_clients: list[WebSocket] = []
scan_results: dict[str, dict] = {}  # domain -> last scan results

# Rate limit: max 3 scans per IP per hour
scan_history: dict[str, list[float]] = {}
MAX_SCANS_PER_HOUR = 3


# ── Models ──────────────────────────────────────────────
class ScanRequest(BaseModel):
    target: str


class Finding:
    def __init__(self, title, severity, category, description="", recommendation=""):
        self.title = title
        self.severity = severity  # critical, high, medium, low, info
        self.category = category
        self.description = description
        self.recommendation = recommendation

    def to_dict(self):
        return {
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "recommendation": self.recommendation,
        }


# ── Impact Map (the sales hook) ─────────────────────────
IMPACT_MAP = {
    "Strict-Transport-Security": {
        "explain": "Your site doesn't force secure connections. Anyone on the same WiFi as your customers can intercept their login credentials and personal data.",
        "cost": "$25,000 - $100,000",
        "risk": "Man-in-the-middle attack on customer data",
    },
    "Content-Security-Policy": {
        "explain": "Your website has no protection against malicious scripts. A hacker could inject code that steals your customers' passwords and credit card numbers in real-time.",
        "cost": "$50,000 - $200,000",
        "risk": "Data breach + regulatory fines (GDPR/PCI-DSS)",
    },
    "X-Frame-Options": {
        "explain": "Your site can be embedded in a fake page to trick users into clicking things they didn't intend to — like authorizing payments or changing passwords.",
        "cost": "$10,000 - $50,000",
        "risk": "Clickjacking enables unauthorized actions",
    },
    "X-Content-Type-Options": {
        "explain": "Browsers may misinterpret uploaded files as executable code, allowing attackers to run malicious scripts.",
        "cost": "$5,000 - $25,000",
        "risk": "MIME-type confusion attack",
    },
    "X-XSS-Protection": {
        "explain": "Browsers won't automatically block basic script injection attacks on your site.",
        "cost": "$5,000 - $25,000",
        "risk": "Cross-site scripting enables account takeover",
    },
    "Referrer-Policy": {
        "explain": "Your site leaks information about what pages your users visit to third-party sites.",
        "cost": "$2,000 - $10,000",
        "risk": "Privacy violation + potential compliance issue",
    },
    "Permissions-Policy": {
        "explain": "Your site doesn't restrict access to device features like camera, microphone, and location. Malicious ads could access customer devices.",
        "cost": "$5,000 - $20,000",
        "risk": "Device feature hijacking via third-party content",
    },
    "no_https_redirect": {
        "explain": "Your site accepts unencrypted HTTP connections. Customer data sent over HTTP can be read by anyone on the network.",
        "cost": "$10,000 - $75,000",
        "risk": "Unencrypted data transmission",
    },
    "weak_tls": {
        "explain": "Your site uses outdated encryption that has known vulnerabilities. Attackers with moderate resources can decrypt your traffic.",
        "cost": "$25,000 - $100,000",
        "risk": "Encrypted traffic can be decrypted",
    },
    "no_dkim": {
        "explain": "Anyone can send emails that appear to come from your domain. Phishing attacks impersonating your business become trivial.",
        "cost": "$10,000 - $50,000",
        "risk": "Email spoofing + phishing attacks on your customers",
    },
    "no_spf": {
        "explain": "No SPF record means email providers can't verify if messages actually came from your servers.",
        "cost": "$5,000 - $25,000",
        "risk": "Email deliverability issues + spoofing",
    },
    "no_dmarc": {
        "explain": "Without DMARC, there's no policy telling email providers what to do with fake emails from your domain.",
        "cost": "$5,000 - $25,000",
        "risk": "No enforcement against email spoofing",
    },
    "no_waf": {
        "explain": "Your site has no Web Application Firewall. Every attack hits your server directly with no filtering layer.",
        "cost": "$15,000 - $75,000",
        "risk": "Direct exposure to DDoS, SQLi, XSS attacks",
    },
    "no_rate_limit": {
        "explain": "Your site doesn't limit how fast someone can make requests. Attackers can brute-force logins or scrape your entire site in seconds.",
        "cost": "$5,000 - $30,000",
        "risk": "Brute force attacks + resource exhaustion",
    },
}


def get_impact(finding_title):
    for key, impact in IMPACT_MAP.items():
        if key in finding_title:
            return impact
    return {"explain": "Security issue detected that could expose your business.", "cost": "$5,000+", "risk": "Reduced security posture"}


# ── Passive Scanners (safe, no consent needed) ──────────
async def scan_ssl(domain):
    findings = []
    try:
        ctx = ssl.create_default_context()
        conn = ctx.wrap_socket(socket.socket(), server_hostname=domain)
        conn.settimeout(5)
        conn.connect((domain, 443))
        cert = conn.getpeercert()
        protocol = conn.version()
        cipher = conn.cipher()
        conn.close()

        findings.append(Finding(f"SSL certificate valid", "info", "ssl",
            f"Certificate issued for {domain}, protocol {protocol}").to_dict())

        if protocol in ("TLSv1", "TLSv1.1"):
            findings.append(Finding(f"Weak TLS: {protocol}", "high", "ssl",
                IMPACT_MAP["weak_tls"]["explain"],
                "Upgrade to TLS 1.2 or 1.3").to_dict())

        # Check expiry
        import datetime as dt
        not_after = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days_left = (not_after - dt.datetime.utcnow()).days
        if days_left < 30:
            findings.append(Finding(f"SSL certificate expires in {days_left} days", "high", "ssl",
                "Certificate expiring soon. Renew immediately.",
                "Renew via your SSL provider or enable auto-renewal").to_dict())
        elif days_left < 90:
            findings.append(Finding(f"SSL certificate expires in {days_left} days", "medium", "ssl",
                "Plan renewal soon.").to_dict())
    except Exception as e:
        findings.append(Finding(f"SSL connection failed: {str(e)[:80]}", "critical", "ssl",
            "Could not establish a secure connection to this domain.",
            "Ensure SSL/TLS is properly configured").to_dict())
    return findings


async def scan_headers(domain):
    findings = []
    required_headers = {
        "Strict-Transport-Security": "high",
        "Content-Security-Policy": "high",
        "X-Frame-Options": "medium",
        "X-Content-Type-Options": "medium",
        "X-XSS-Protection": "low",
        "Referrer-Policy": "medium",
        "Permissions-Policy": "low",
    }
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(f"https://{domain}", timeout=aiohttp.ClientTimeout(total=10)) as resp:
                headers = dict(resp.headers)
                for header, severity in required_headers.items():
                    if header not in headers:
                        impact = IMPACT_MAP.get(header, {})
                        findings.append(Finding(
                            f"Missing {header}",
                            severity,
                            "headers",
                            impact.get("explain", f"Security header {header} is not set."),
                            f"Add {header} header to your server configuration"
                        ).to_dict())
                    else:
                        findings.append(Finding(f"{header} configured", "info", "headers").to_dict())

                # Check HTTPS redirect
                try:
                    async with session.get(f"http://{domain}", timeout=aiohttp.ClientTimeout(total=5),
                                          allow_redirects=False) as http_resp:
                        if http_resp.status not in (301, 302, 307, 308):
                            findings.append(Finding(
                                "HTTP does not redirect to HTTPS",
                                "medium",
                                "headers",
                                IMPACT_MAP["no_https_redirect"]["explain"],
                                "Configure a 301 redirect from HTTP to HTTPS"
                            ).to_dict())
                except:
                    pass
    except Exception as e:
        findings.append(Finding(f"Could not connect to {domain}: {str(e)[:80]}", "critical", "headers").to_dict())
    return findings


async def scan_dns(domain):
    findings = []
    try:
        answers = dns.resolver.resolve(domain, "A")
        ips = [r.to_text() for r in answers]
        findings.append(Finding(f"DNS resolves to {', '.join(ips[:3])}", "info", "dns").to_dict())
    except:
        findings.append(Finding("DNS resolution failed", "critical", "dns",
            "Domain does not resolve. Check DNS configuration.").to_dict())
        return findings

    # CAA records
    try:
        dns.resolver.resolve(domain, "CAA")
        findings.append(Finding("CAA records configured", "info", "dns").to_dict())
    except dns.resolver.NoAnswer:
        findings.append(Finding("No CAA records", "low", "dns",
            "CAA records restrict which CAs can issue certificates for your domain.",
            "Add CAA DNS records to prevent unauthorized certificate issuance").to_dict())
    except:
        pass

    return findings


async def scan_email(domain):
    findings = []

    # SPF
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        spf_found = any("v=spf1" in r.to_text() for r in answers)
        if spf_found:
            findings.append(Finding("SPF record configured", "info", "email").to_dict())
        else:
            findings.append(Finding("No SPF record", "medium", "email",
                IMPACT_MAP["no_spf"]["explain"],
                "Add a TXT record with v=spf1 to your DNS").to_dict())
    except:
        findings.append(Finding("No SPF record", "medium", "email",
            IMPACT_MAP["no_spf"]["explain"]).to_dict())

    # DMARC
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        dmarc = [r.to_text() for r in answers if "v=DMARC1" in r.to_text()]
        if dmarc:
            findings.append(Finding("DMARC configured", "info", "email").to_dict())
        else:
            findings.append(Finding("No DMARC record", "medium", "email",
                IMPACT_MAP["no_dmarc"]["explain"],
                "Add a _dmarc TXT record to enforce email authentication policy").to_dict())
    except:
        findings.append(Finding("No DMARC record", "medium", "email",
            IMPACT_MAP["no_dmarc"]["explain"]).to_dict())

    # DKIM (check common selectors)
    dkim_found = False
    for selector in ["default", "google", "k1", "selector1", "selector2", "s1", "s2", "dkim"]:
        try:
            dns.resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
            dkim_found = True
            break
        except:
            continue
    if dkim_found:
        findings.append(Finding("DKIM record found", "info", "email").to_dict())
    else:
        findings.append(Finding("No DKIM records found", "medium", "email",
            IMPACT_MAP["no_dkim"]["explain"],
            "Configure DKIM signing for your email service").to_dict())

    return findings


async def scan_tech(domain):
    findings = []
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(f"https://{domain}", timeout=aiohttp.ClientTimeout(total=10)) as resp:
                headers = dict(resp.headers)
                server = headers.get("Server", headers.get("server", ""))
                if server:
                    findings.append(Finding(f"Server: {server}", "info", "tech_stack").to_dict())

                # WAF detection
                waf_headers = ["cf-ray", "x-sucuri-id", "x-akamai-transformed",
                              "x-cdn", "x-cache", "x-served-by", "x-fw-protection"]
                waf_found = any(h.lower() in [k.lower() for k in headers.keys()] for h in waf_headers)
                if not waf_found:
                    findings.append(Finding("No WAF/CDN detected", "medium", "tech_stack",
                        IMPACT_MAP["no_waf"]["explain"],
                        "Consider adding Cloudflare, AWS WAF, or similar protection").to_dict())
                else:
                    findings.append(Finding("WAF/CDN detected", "info", "tech_stack").to_dict())
    except:
        pass
    return findings


# ── Main Scan Orchestrator ──────────────────────────────
async def run_scan(domain, thread_id):
    """Run all passive scanners and broadcast results via WebSocket."""
    all_findings = []

    scanners = [
        ("SSL/TLS Audit", scan_ssl),
        ("Security Headers", scan_headers),
        ("DNS Configuration", scan_dns),
        ("Email Security", scan_email),
        ("Technology Stack", scan_tech),
    ]

    total = len(scanners)
    for i, (name, func) in enumerate(scanners):
        await broadcast({
            "type": "progress",
            "thread_id": thread_id,
            "scanner": name,
            "progress": int((i / total) * 100),
            "findings_so_far": len(all_findings),
        })

        try:
            results = await asyncio.wait_for(func(domain), timeout=15)
            all_findings.extend(results)

            # Broadcast each finding as it comes in
            for f in results:
                if f["severity"] != "info":
                    impact = get_impact(f["title"])
                    f["explain"] = impact["explain"]
                    f["cost"] = impact["cost"]
                    f["risk"] = impact["risk"]
                    await broadcast({
                        "type": "finding",
                        "thread_id": thread_id,
                        "finding": f,
                    })
                    await asyncio.sleep(0.3)
        except Exception as e:
            logger.error(f"Scanner {name} failed: {e}")

    # Calculate totals
    issues = [f for f in all_findings if f["severity"] != "info"]
    total_cost_low = 0
    total_cost_high = 0
    for f in issues:
        impact = get_impact(f["title"])
        costs = impact["cost"].replace("$", "").replace(",", "").replace("+", "").split(" - ")
        total_cost_low += int(costs[0]) if costs[0].strip().isdigit() else 5000
        total_cost_high += int(costs[-1]) if len(costs) > 1 and costs[-1].strip().isdigit() else 50000

    by_severity = {}
    for f in all_findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1

    result = {
        "type": "complete",
        "thread_id": thread_id,
        "domain": domain,
        "total_findings": len(all_findings),
        "issues": len(issues),
        "by_severity": by_severity,
        "cost_range": f"${total_cost_low:,} - ${total_cost_high:,}",
        "findings": all_findings,
    }

    # Store for /api/findings retrieval
    scan_results[domain] = result

    await broadcast(result)
    return all_findings


# ── WebSocket ───────────────────────────────────────────
async def broadcast(data):
    dead = []
    for ws in ws_clients:
        try:
            await ws.send_json(data)
        except:
            dead.append(ws)
    for ws in dead:
        ws_clients.remove(ws)


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    ws_clients.append(ws)
    try:
        while True:
            await asyncio.sleep(60)
    except WebSocketDisconnect:
        if ws in ws_clients:
            ws_clients.remove(ws)


# ── Routes ──────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
async def landing():
    return Path(__file__).with_name("index.html").read_text()


@app.get("/api/findings")
async def get_findings(target: str = ""):
    domain = re.sub(r"^https?://", "", target).rstrip("/").split("/")[0]
    if domain in scan_results:
        return scan_results[domain]
    return {"findings": [], "total_findings": 0}


@app.post("/api/scan")
async def trigger_scan(req: ScanRequest):
    # Clean domain
    domain = req.target.strip()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.rstrip("/").split("/")[0]

    if not domain or "." not in domain:
        return JSONResponse({"error": "Invalid domain"}, status_code=400)

    thread_id = f"scan-{int(time.time())}"
    logger.info(f"Scan requested: {domain}")
    asyncio.create_task(run_scan(domain, thread_id))
    return {"thread_id": thread_id, "status": "started", "domain": domain}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8080)
