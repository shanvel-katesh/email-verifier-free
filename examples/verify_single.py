"""Example: Verify a single email address."""

from email_verifier import verify_email

result = verify_email("test@gmail.com")

print(f"Email:    {result['email']}")
print(f"Verdict:  {result['verdict']}")
print(f"Score:    {result['score']}/100")
print(f"ESP:      {result['esp']}")
print(f"MX Host:  {result['mx_host']}")
print(f"SMTP:     {result['smtp_code']} {result['smtp_message']}")
