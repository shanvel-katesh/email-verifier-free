# email-verifier-free

Verify email addresses via direct SMTP (port 25). No API keys, no paid services, no rate limits.

Connects directly to the recipient's mail server and checks if the mailbox exists — the same method paid services like ZeroBounce and NeverBounce use under the hood.

## How it works

```
Email → Syntax Check → DNS MX Lookup → SMTP Handshake → Verdict

                                SMTP Pipeline:
                                EHLO → MAIL FROM → RCPT TO
                                              ↓
                                250 = deliverable
                                550 = mailbox not found
                                catch-all detected = risky
```

## Features

- **Direct SMTP verification** — no third-party API, your machine talks to the mail server
- **Catch-all detection** — identifies domains that accept all addresses
- **Disposable email detection** — flags throwaway email services (80+ domains)
- **Role-based detection** — flags generic addresses (info@, admin@, support@)
- **ESP identification** — detects Google Workspace, Microsoft 365, Zoho, Proofpoint, etc.
- **Free provider detection** — flags Gmail, Yahoo, Outlook, ProtonMail, etc.
- **Bulk verification** — parallel processing with configurable workers
- **CSV support** — read from CSV, auto-detect email column, write results back
- **Zero dependencies beyond dnspython** — no API keys, no accounts, no external services

## Installation

```bash
pip install email-verifier-free
```

Or from source:

```bash
git clone https://github.com/shanvel-katesh/email-verifier-free.git
cd email-verifier-free
pip install -e .
```

## Quick start

### Python

```python
from email_verifier import verify_email

result = verify_email("john@stripe.com")
print(result["verdict"])     # "deliverable"
print(result["score"])       # 95
print(result["esp"])         # "Google Workspace"
print(result["smtp_code"])   # 250
```

### CLI

```bash
# Single email
python -m email_verifier.verifier verify john@stripe.com

# Bulk from CSV
python -m email_verifier.verifier bulk leads.csv --col email --out verified.csv

# Bulk from text file (one email per line)
python -m email_verifier.verifier bulk emails.txt

# Check if port 25 is open on your network
python -m email_verifier.verifier check-port
```

## Bulk verification

```python
from email_verifier import EmailVerifier

verifier = EmailVerifier(timeout=10, max_workers=5)

results = verifier.verify_bulk([
    "john@stripe.com",
    "fake@nonexistent-domain-xyz.com",
    "ceo@hubspot.com",
])

for r in results:
    print(f"{r['email']:30} {r['verdict']:15} score={r['score']}")
```

## Response format

```json
{
    "email": "john@stripe.com",
    "verdict": "deliverable",
    "score": 95,
    "smtp_code": 250,
    "smtp_message": "2.1.5 OK",
    "mx_host": "aspmx.l.google.com",
    "esp": "Google Workspace",
    "is_disposable": false,
    "is_role": false,
    "is_free_provider": false,
    "is_catch_all": false,
    "duration_ms": 1847
}
```

## Verdicts

| Verdict | SMTP Code | Meaning | Action |
|---------|-----------|---------|--------|
| `deliverable` | 250 | Mailbox exists | Safe to send |
| `undeliverable` | 550/553 | Mailbox not found | Remove from list |
| `risky` | 250 (catch-all) | Domain accepts everything | Don't trust |
| `unknown` | 421/450/timeout | Temporary failure | Retry later |

## Score system

| Score | Meaning |
|-------|---------|
| 95 | Deliverable, business email |
| 80 | Deliverable, free provider (Gmail, etc.) |
| 70 | Deliverable, role-based (info@, admin@) |
| 50 | Risky (mailbox full) |
| 40 | Risky (catch-all domain) |
| 20-30 | Unknown (temporary failure) |
| 0 | Undeliverable |

## Port 25 requirement

Email verification requires **outbound port 25** access. Run the check:

```bash
python -m email_verifier.verifier check-port
```

**Works on:**
- Most VPS providers (DigitalOcean, Hetzner, Linode, RackNerd, Vultr)
- Dedicated servers
- Some business ISPs

**Blocked on:**
- Most residential ISPs (Comcast, AT&T, Spectrum)
- AWS EC2 (default — can request unblock via support ticket)
- Google Cloud (blocked entirely, no unblock)
- Azure (blocked by default)

If port 25 is blocked, deploy on a $3-5/month VPS where it's open.

## Comparison with paid tools

| Tool | Price per email | Method |
|------|----------------|--------|
| ZeroBounce | $0.008 | SMTP |
| NeverBounce | $0.008 | SMTP |
| Hunter.io | $0.01 | SMTP |
| EmailListVerify | $0.004 | SMTP |
| **email-verifier-free** | **$0** | **Direct SMTP** |

They all do the same thing. This one just doesn't charge you for it.

## Concurrency guidelines

Keep parallel workers reasonable to avoid getting your IP flagged:

| Target | Recommended workers |
|--------|-------------------|
| Mixed domains | 5 (default) |
| Same domain (Google) | 3 |
| Same domain (Microsoft) | 3 |
| Maximum safe | 10 |

## Limitations

- **Port 25 required** — won't work on networks that block outbound SMTP
- **Gmail/Outlook** — these providers don't confirm individual mailboxes via SMTP, results may show as "unknown"
- **Catch-all domains** — detected and marked "risky", but individual mailbox existence can't be confirmed
- **IP reputation** — high-volume verification from a single IP can trigger temporary blocks

## License

MIT
