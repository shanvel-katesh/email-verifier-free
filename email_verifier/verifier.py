"""
Email Verifier — Direct SMTP port 25 verification. No external APIs.

Connects directly to mail servers via SMTP to verify if an email address
is deliverable. Works on any network where outbound port 25 is open
(cloud VPS, dedicated servers, some ISPs).

Verification pipeline:
  1. Syntax check (RFC 5322)
  2. DNS MX lookup
  3. SMTP handshake (EHLO -> MAIL FROM -> RCPT TO)
  4. Catch-all detection (optional)
  5. Disposable domain detection
  6. Role-based address detection

Usage:
    from email_verifier import verify_email

    result = verify_email("john@stripe.com")
    print(result["verdict"])  # "deliverable" / "undeliverable" / "risky" / "unknown"

CLI:
    python -m email_verifier.verifier verify john@stripe.com
    python -m email_verifier.verifier bulk emails.csv --col email --out results.csv
"""

import re
import sys
import csv
import time
import socket
import smtplib
import argparse
import uuid
import logging
from typing import Dict, List, Optional
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import dns.resolver
except ImportError:
    print("ERROR: dnspython is required. Install it: pip install dnspython")
    sys.exit(1)

logger = logging.getLogger("email_verifier")

# ── Configuration ────────────────────────────────────────────────────────────

SMTP_TIMEOUT = 10           # seconds per SMTP connection
SMTP_HELO_DOMAIN = "mail-verify.local"
MAIL_FROM_ADDRESS = "verify@mail-verify.local"
MAX_RETRIES = 2
RETRY_DELAY = 1.0
MX_CACHE: Dict[str, List[str]] = {}
CATCHALL_CACHE: Dict[str, Optional[bool]] = {}

# ── Disposable domains (top 80) ─────────────────────────────────────────────

DISPOSABLE_DOMAINS = {
    "10minutemail.com", "guerrillamail.com", "guerrillamail.info",
    "guerrillamail.net", "guerrillamail.org", "guerrillamail.de",
    "grr.la", "sharklasers.com", "guerrillamailblock.com",
    "tempmail.com", "temp-mail.org", "temp-mail.io",
    "throwaway.email", "mailinator.com", "maildrop.cc",
    "dispostable.com", "yopmail.com", "yopmail.fr",
    "trashmail.com", "trashmail.net", "trashmail.me",
    "mailnesia.com", "mailcatch.com", "fakeinbox.com",
    "tempail.com", "tempr.email", "discard.email",
    "mailsac.com", "mohmal.com", "getnada.com",
    "emailondeck.com", "33mail.com",
    "harakirimail.com", "jetable.org", "meltmail.com",
    "mytemp.email", "spamgourmet.com", "tmail.ws",
    "tmpmail.net", "tmpmail.org", "boun.cr",
    "bccto.me", "chacuo.net", "crazymailing.com",
    "deadaddress.com", "despammed.com", "devnullmail.com",
    "dodgit.com", "einrot.de", "emailigo.de",
    "emailmiser.com", "emailsensei.com", "emailtemporario.com.br",
    "ephemail.net", "etranquil.com", "filzmail.com",
    "flashmail.co", "flitmail.com", "freemail.ms",
    "getairmail.com", "getonemail.com", "getonemail.net",
    "girlsundertheinfluence.com", "goldtoolbox.com",
    "gowikibooks.com", "gowikicampus.com", "gowikicars.com",
    "grandmamail.com", "greensloth.com", "haltospam.com",
    "hotpop.com", "hulapla.de", "ichimail.com",
    "imgof.com", "imstations.com", "inboxclean.com",
    "inboxclean.org", "incognitomail.com", "incognitomail.net",
    "ipoo.org", "irish2me.com", "iwi.net",
}

# ── Role-based prefixes ─────────────────────────────────────────────────────

ROLE_PREFIXES = {
    "info", "admin", "support", "contact", "sales", "help",
    "office", "billing", "accounts", "hr", "jobs", "careers",
    "marketing", "press", "media", "webmaster", "postmaster",
    "abuse", "noreply", "no-reply", "mailer-daemon", "root",
    "security", "compliance", "legal", "feedback", "general",
    "hello", "team", "staff", "enquiries", "inquiries",
    "reception", "service", "customerservice", "cs",
}

# ── Free email providers ────────────────────────────────────────────────────

FREE_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "live.com", "aol.com", "icloud.com", "me.com", "mac.com",
    "protonmail.com", "proton.me", "zoho.com", "mail.com",
    "yandex.com", "gmx.com", "gmx.net", "fastmail.com",
    "tutanota.com", "tuta.io", "hey.com",
}

# ── ESP detection patterns ──────────────────────────────────────────────────

ESP_PATTERNS = [
    ("google.com",              "Google Workspace"),
    ("aspmx.l.google",          "Google Workspace"),
    ("googlemail.com",          "Google Workspace"),
    ("outlook.com",             "Microsoft 365"),
    ("protection.outlook",      "Microsoft 365"),
    ("zoho.com",                "Zoho Mail"),
    ("zohomail.com",            "Zoho Mail"),
    ("pphosted.com",            "Proofpoint"),
    ("mimecast.com",            "Mimecast"),
    ("barracudanetworks.com",   "Barracuda"),
    ("secureserver.net",        "GoDaddy"),
    ("emailsrvr.com",           "Rackspace"),
    ("yahoodns.net",            "Yahoo Mail"),
    ("icloud.com",              "Apple iCloud"),
    ("mailgun.org",             "Mailgun"),
    ("sendgrid.net",            "SendGrid"),
    ("amazonaws.com",           "Amazon SES"),
    ("protonmail.ch",           "Proton Mail"),
    ("fastmail.com",            "Fastmail"),
    ("titan.email",             "Titan"),
    ("migadu.com",              "Migadu"),
]


# ── Core verification ────────────────────────────────────────────────────────

EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,}$"
)


def _check_syntax(email: str) -> bool:
    """RFC 5322 basic syntax check."""
    return bool(EMAIL_REGEX.match(email))


def _get_mx_records(domain: str) -> List[str]:
    """Resolve MX records for domain, sorted by priority. Cached."""
    if domain in MX_CACHE:
        return MX_CACHE[domain]

    try:
        answers = dns.resolver.resolve(domain, "MX")
        mx_list = sorted(answers, key=lambda r: r.preference)
        hosts = [str(r.exchange).rstrip(".") for r in mx_list]
        MX_CACHE[domain] = hosts
        return hosts
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        MX_CACHE[domain] = []
        return []
    except Exception:
        MX_CACHE[domain] = []
        return []


def _detect_esp(mx_hosts: List[str]) -> Optional[str]:
    """Detect email service provider from MX records."""
    for host in mx_hosts:
        host_lower = host.lower()
        for pattern, esp_name in ESP_PATTERNS:
            if pattern in host_lower:
                return esp_name
    return None


def _smtp_check(email: str, mx_host: str, timeout: int = SMTP_TIMEOUT) -> Dict:
    """
    Perform SMTP RCPT TO check against a single MX host.

    Returns dict with:
      - code: SMTP response code (250, 550, etc.)
      - message: SMTP response message
      - success: whether we got a definitive answer
      - tls: whether server supports STARTTLS
    """
    result = {"code": 0, "message": "", "success": False, "tls": False, "host": mx_host}

    try:
        smtp = smtplib.SMTP(timeout=timeout)
        smtp.connect(mx_host, 25)

        # EHLO
        code, msg = smtp.ehlo(SMTP_HELO_DOMAIN)
        if code != 250:
            smtp.helo(SMTP_HELO_DOMAIN)

        # Check TLS support
        try:
            if smtp.has_extn("STARTTLS"):
                smtp.starttls()
                smtp.ehlo(SMTP_HELO_DOMAIN)
                result["tls"] = True
        except (smtplib.SMTPNotSupportedError, smtplib.SMTPException):
            pass

        # MAIL FROM
        code, msg = smtp.mail(MAIL_FROM_ADDRESS)
        if code not in (250, 251):
            result["code"] = code
            result["message"] = msg.decode("utf-8", errors="replace")
            smtp.quit()
            return result

        # RCPT TO -- this is the actual verification
        code, msg = smtp.rcpt(email)
        result["code"] = code
        result["message"] = msg.decode("utf-8", errors="replace")
        result["success"] = True

        smtp.quit()
    except smtplib.SMTPServerDisconnected:
        result["message"] = "Server disconnected"
    except smtplib.SMTPConnectError as e:
        result["message"] = f"Connection failed: {e}"
    except socket.timeout:
        result["message"] = "Connection timed out"
    except ConnectionRefusedError:
        result["message"] = "Connection refused (port 25 blocked?)"
    except OSError as e:
        result["message"] = f"Network error: {e}"
    except Exception as e:
        result["message"] = f"SMTP error: {e}"

    return result


def _check_catch_all(domain: str, mx_hosts: List[str], timeout: int = SMTP_TIMEOUT) -> Optional[bool]:
    """
    Test if domain is catch-all by sending RCPT TO for a random address.
    Returns True (catch-all), False (not catch-all), or None (could not determine).
    """
    if domain in CATCHALL_CACHE:
        return CATCHALL_CACHE[domain]

    if not mx_hosts:
        return None

    fake_local = f"emailverify-test-{uuid.uuid4().hex[:12]}"
    fake_email = f"{fake_local}@{domain}"

    result = _smtp_check(fake_email, mx_hosts[0], timeout)

    if result["success"]:
        is_catchall = result["code"] in (250, 251)
        CATCHALL_CACHE[domain] = is_catchall
        return is_catchall

    CATCHALL_CACHE[domain] = None
    return None


# ── Public API ───────────────────────────────────────────────────────────────

class EmailVerifier:
    """
    SMTP email verifier using direct port 25 connections.

    Args:
        timeout: SMTP connection timeout in seconds (default: 10)
        check_catch_all: Whether to detect catch-all domains (default: True)
        max_workers: Max parallel verifications for bulk mode (default: 5)

    Example:
        verifier = EmailVerifier()
        result = verifier.verify("john@stripe.com")
        print(result["verdict"])  # "deliverable"
    """

    def __init__(self, timeout: int = SMTP_TIMEOUT, check_catch_all: bool = True,
                 max_workers: int = 5):
        self.timeout = timeout
        self.check_catch_all = check_catch_all
        self.max_workers = max_workers

    def verify(self, email: str) -> Dict:
        """
        Verify a single email address.

        Returns:
            {
                "email": "john@stripe.com",
                "verdict": "deliverable" | "undeliverable" | "risky" | "unknown",
                "score": 0-100,
                "smtp_code": 250,
                "smtp_message": "2.1.5 OK",
                "mx_host": "aspmx.l.google.com",
                "esp": "Google Workspace",
                "is_disposable": False,
                "is_role": False,
                "is_free_provider": False,
                "is_catch_all": False,
                "duration_ms": 1234
            }
        """
        return verify_email(email, timeout=self.timeout,
                            check_catch_all=self.check_catch_all)

    def verify_bulk(self, emails: List[str], callback=None) -> List[Dict]:
        """
        Verify a list of emails in parallel.

        Args:
            emails: List of email addresses
            callback: Optional function called with (done_count, total, result) after each

        Returns:
            List of verification results in same order as input
        """
        results = [None] * len(emails)
        total = len(emails)

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_idx = {
                executor.submit(self.verify, email): i
                for i, email in enumerate(emails)
            }
            for future in as_completed(future_to_idx):
                idx = future_to_idx[future]
                try:
                    result = future.result()
                except Exception as e:
                    result = {
                        "email": emails[idx], "verdict": "unknown", "score": 0,
                        "error": str(e)
                    }
                results[idx] = result
                if callback:
                    done = sum(1 for r in results if r is not None)
                    callback(done, total, result)

        return results


def verify_email(email: str, timeout: int = SMTP_TIMEOUT,
                 check_catch_all: bool = True) -> Dict:
    """
    Verify a single email address via direct SMTP.

    This is the main entry point. For bulk verification, use EmailVerifier.verify_bulk().
    """
    t0 = time.time()
    email = email.strip().lower()

    result = {
        "email": email,
        "verdict": "unknown",
        "score": 0,
        "smtp_code": 0,
        "smtp_message": "",
        "mx_host": "",
        "esp": None,
        "is_disposable": False,
        "is_role": False,
        "is_free_provider": False,
        "is_catch_all": False,
        "duration_ms": 0,
    }

    # Step 1: Syntax
    if not _check_syntax(email):
        result["verdict"] = "undeliverable"
        result["smtp_message"] = "Invalid email syntax"
        result["duration_ms"] = int((time.time() - t0) * 1000)
        return result

    local_part, domain = email.rsplit("@", 1)

    # Step 2: Flag checks
    result["is_disposable"] = domain in DISPOSABLE_DOMAINS
    result["is_role"] = local_part.split("+")[0] in ROLE_PREFIXES
    result["is_free_provider"] = domain in FREE_PROVIDERS

    if result["is_disposable"]:
        result["verdict"] = "undeliverable"
        result["score"] = 0
        result["smtp_message"] = "Disposable email domain"
        result["duration_ms"] = int((time.time() - t0) * 1000)
        return result

    # Step 3: MX lookup
    mx_hosts = _get_mx_records(domain)
    if not mx_hosts:
        result["verdict"] = "undeliverable"
        result["smtp_message"] = "No MX records found"
        result["duration_ms"] = int((time.time() - t0) * 1000)
        return result

    result["mx_host"] = mx_hosts[0]
    result["esp"] = _detect_esp(mx_hosts)

    # Step 4: SMTP verification (try up to 2 MX hosts)
    smtp_result = None
    for mx in mx_hosts[:2]:
        for attempt in range(MAX_RETRIES):
            smtp_result = _smtp_check(email, mx, timeout)
            if smtp_result["success"]:
                break
            if attempt < MAX_RETRIES - 1:
                time.sleep(RETRY_DELAY)

        if smtp_result and smtp_result["success"]:
            result["mx_host"] = mx
            break

    if not smtp_result or not smtp_result["success"]:
        result["verdict"] = "unknown"
        result["smtp_message"] = smtp_result["message"] if smtp_result else "All MX hosts failed"
        result["score"] = 20
        result["duration_ms"] = int((time.time() - t0) * 1000)
        return result

    result["smtp_code"] = smtp_result["code"]
    result["smtp_message"] = smtp_result["message"]

    # Step 5: Interpret SMTP response
    code = smtp_result["code"]

    if code in (250, 251):
        # Server accepted -- but could be catch-all
        if check_catch_all:
            is_catchall = _check_catch_all(domain, mx_hosts, timeout)
            if is_catchall:
                result["is_catch_all"] = True
                result["verdict"] = "risky"
                result["score"] = 40
                result["duration_ms"] = int((time.time() - t0) * 1000)
                return result

        result["verdict"] = "deliverable"
        result["score"] = 95 if not result["is_role"] else 70
        if result["is_free_provider"]:
            result["score"] = min(result["score"], 80)

    elif code in (550, 551, 553):
        result["verdict"] = "undeliverable"
        result["score"] = 0

    elif code == 552:
        result["verdict"] = "risky"
        result["score"] = 50

    elif code in (450, 451, 452):
        result["verdict"] = "unknown"
        result["score"] = 30

    elif code == 421:
        result["verdict"] = "unknown"
        result["score"] = 25

    else:
        result["verdict"] = "unknown"
        result["score"] = 20

    result["duration_ms"] = int((time.time() - t0) * 1000)
    return result


# ── Verdict display ──────────────────────────────────────────────────────────

VERDICT_ICONS = {
    "deliverable":   "\u2713",
    "undeliverable": "\u2717",
    "risky":         "\u26a0",
    "unknown":       "?",
}


def _print_result(result: Dict):
    verdict = result.get("verdict", "unknown")
    icon = VERDICT_ICONS.get(verdict, "?")
    email = result.get("email", "")

    print(f"\n{'='*55}")
    print(f"  {icon} {verdict.upper()}  |  Score: {result.get('score', 0)}/100")
    print(f"  Email: {email}")
    print(f"{'-'*55}")

    if result.get("mx_host"):
        print(f"  MX:         {result['mx_host']}")
    if result.get("esp"):
        print(f"  ESP:        {result['esp']}")
    if result.get("smtp_code"):
        print(f"  SMTP:       {result['smtp_code']} -- {result.get('smtp_message', '')}")

    flags = []
    if result.get("is_disposable"):    flags.append("disposable")
    if result.get("is_role"):          flags.append("role-based")
    if result.get("is_free_provider"): flags.append("free-provider")
    if result.get("is_catch_all"):     flags.append("catch-all")
    if flags:
        print(f"  Flags:      {', '.join(flags)}")

    print(f"  Duration:   {result.get('duration_ms', 0)}ms")
    print(f"{'='*55}")


def _print_summary(results: List[Dict]):
    total = len(results)
    if not total:
        return
    deliverable   = sum(1 for r in results if r.get("verdict") == "deliverable")
    undeliverable = sum(1 for r in results if r.get("verdict") == "undeliverable")
    risky         = sum(1 for r in results if r.get("verdict") == "risky")
    unknown       = sum(1 for r in results if r.get("verdict") == "unknown")

    print(f"\n{'='*55}")
    print(f"  VERIFICATION SUMMARY")
    print(f"{'-'*55}")
    print(f"  Total:           {total}")
    print(f"  \u2713 Deliverable:   {deliverable}  ({deliverable*100//total}%)")
    print(f"  \u2717 Undeliverable: {undeliverable}  ({undeliverable*100//total}%)")
    print(f"  \u26a0 Risky:         {risky}  ({risky*100//total}%)")
    print(f"  ? Unknown:       {unknown}  ({unknown*100//total}%)")
    print(f"{'='*55}")


# ── CLI ──────────────────────────────────────────────────────────────────────

def _cmd_verify(email: str, timeout: int):
    print(f"Verifying: {email} ...")
    result = verify_email(email, timeout=timeout)
    _print_result(result)


def _cmd_bulk(filepath: str, email_col: Optional[str], out_path: Optional[str],
              timeout: int, workers: int):
    path = Path(filepath)
    if not path.exists():
        print(f"ERROR: File not found: {filepath}")
        sys.exit(1)

    emails = []
    rows = []
    is_csv = path.suffix.lower() == ".csv"

    if is_csv:
        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            fieldnames = reader.fieldnames or []

            if not email_col:
                candidates = ["email", "Email", "EMAIL", "email_address", "contact_email"]
                for c in candidates:
                    if c in fieldnames:
                        email_col = c
                        break
                if not email_col:
                    print(f"ERROR: Could not detect email column. Use --col COLUMN_NAME")
                    print(f"Available columns: {', '.join(fieldnames)}")
                    sys.exit(1)

            for row in reader:
                rows.append(dict(row))
                emails.append(row.get(email_col, "").strip())
    else:
        with open(path, encoding="utf-8") as f:
            emails = [line.strip() for line in f if line.strip() and "@" in line]
        rows = [{"email": e} for e in emails]

    total = len(emails)
    if total == 0:
        print("No emails found in file.")
        sys.exit(1)

    print(f"Loaded {total} emails from {path.name}")
    print(f"Workers: {workers} | Timeout: {timeout}s\n")

    verifier = EmailVerifier(timeout=timeout, max_workers=workers)
    t0 = time.time()

    def on_progress(done, total, result):
        v = result.get("verdict", "?")
        e = result.get("email", "")
        icon = VERDICT_ICONS.get(v, "?")
        elapsed = time.time() - t0
        rate = done / elapsed if elapsed > 0 else 0
        print(f"  [{done}/{total}] {icon} {e:40} {v:15} ({rate:.1f}/sec)")

    results = verifier.verify_bulk(emails, callback=on_progress)
    _print_summary(results)

    if out_path or is_csv:
        out_file = Path(out_path) if out_path else path.with_stem(path.stem + "_verified")
        result_map = {r["email"]: r for r in results if r}

        extra_cols = ["verdict", "score", "esp", "smtp_code",
                      "is_disposable", "is_role", "is_free_provider", "is_catch_all"]

        base_fields = list(rows[0].keys()) if rows else []
        with open(out_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=base_fields + extra_cols,
                                    extrasaction="ignore")
            writer.writeheader()

            col = email_col or "email"
            for row in rows:
                email = row.get(col, "").strip().lower()
                res = result_map.get(email, {})
                row["verdict"]          = res.get("verdict", "unknown")
                row["score"]            = res.get("score", 0)
                row["esp"]              = res.get("esp", "")
                row["smtp_code"]        = res.get("smtp_code", 0)
                row["is_disposable"]    = res.get("is_disposable", False)
                row["is_role"]          = res.get("is_role", False)
                row["is_free_provider"] = res.get("is_free_provider", False)
                row["is_catch_all"]     = res.get("is_catch_all", False)
                writer.writerow(row)

        print(f"\nResults saved to: {out_file}")


def _cmd_check_port():
    """Check if outbound port 25 is open by connecting to a known mail server."""
    print("Checking outbound port 25...")
    test_servers = [
        ("aspmx.l.google.com", "Google"),
        ("mx1.improvmx.com", "ImprovMX"),
    ]
    for host, name in test_servers:
        try:
            sock = socket.create_connection((host, 25), timeout=10)
            banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
            sock.close()
            print(f"  \u2713 {name} ({host}) -- Port 25 OPEN")
            print(f"    Banner: {banner[:80]}")
            return
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            print(f"  \u2717 {name} ({host}) -- {e}")
    print("\n  Port 25 appears BLOCKED on your network.")
    print("  Email verification requires outbound port 25 access.")
    print("  This typically works on cloud VPS (DigitalOcean, Hetzner, RackNerd)")
    print("  but is blocked by most residential ISPs and some cloud providers (AWS, GCP).")


def main():
    parser = argparse.ArgumentParser(
        description="Email Verifier -- Direct SMTP port 25 verification"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Verify a single email")
    p_verify.add_argument("email", help="Email address to verify")
    p_verify.add_argument("--timeout", type=int, default=SMTP_TIMEOUT)

    p_bulk = sub.add_parser("bulk", help="Verify emails from a file (CSV or TXT)")
    p_bulk.add_argument("file", help="Path to CSV or TXT file")
    p_bulk.add_argument("--col", help="CSV column name containing emails")
    p_bulk.add_argument("--out", help="Output CSV file path")
    p_bulk.add_argument("--timeout", type=int, default=SMTP_TIMEOUT)
    p_bulk.add_argument("--workers", type=int, default=5,
                        help="Parallel workers (default: 5, max recommended: 10)")

    sub.add_parser("check-port", help="Check if outbound port 25 is open")

    args = parser.parse_args()

    if args.command == "verify":
        _cmd_verify(args.email, args.timeout)
    elif args.command == "bulk":
        _cmd_bulk(args.file, args.col, args.out, args.timeout, args.workers)
    elif args.command == "check-port":
        _cmd_check_port()


if __name__ == "__main__":
    main()
