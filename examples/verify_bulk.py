"""Example: Verify a list of emails in parallel."""

from email_verifier import EmailVerifier

emails = [
    "test@gmail.com",
    "fake@nonexistent-domain-xyz.com",
    "info@stripe.com",
    "noreply@github.com",
]

verifier = EmailVerifier(timeout=10, max_workers=3)
results = verifier.verify_bulk(emails)

print(f"{'Email':40} {'Verdict':15} {'Score':6} {'ESP'}")
print("-" * 80)
for r in results:
    print(f"{r['email']:40} {r['verdict']:15} {r['score']:>3}/100 {r.get('esp') or ''}")
