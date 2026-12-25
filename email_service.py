"""
Outbound email — forgot-password links today, the one place in the app
that has to reach a real inbox. Plain SMTP (smtplib), not a provider SDK,
so any real mailbox works via .env config alone, no code change.

settings.SMTP_HOST empty (the default on a fresh checkout) means "not
configured" — send_email() then prints the message to the server console
instead of actually sending it, so the forgot-password flow is fully
testable with zero setup (the reset link is right there in the backend
log) and wiring up a real mailbox later is a .env change, not a code
change. This mirrors github_oauth.py's own "empty Client ID -> not
configured, not a silent footgun" pattern.
"""
import smtplib
from email.mime.text import MIMEText

from config import settings


def send_email(to_address: str, subject: str, body: str) -> bool:
    """Returns True if the message was actually handed to an SMTP server,
    False if it was only logged (not configured, or the send failed).
    Callers must not let this return value change what they tell the
    end user — see server/routers/auth.py's /forgot-password, which
    always returns the same generic response either way, so a failed or
    skipped send can never be used to tell whether an email address has
    an account."""
    if not settings.SMTP_HOST:
        print(f"[Email] SMTP not configured — would have sent to {to_address}:\n"
              f"  Subject: {subject}\n"
              f"  {body}")
        return False

    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = settings.SMTP_FROM_ADDRESS
    msg["To"] = to_address

    try:
        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=15) as server:
            if settings.SMTP_USE_TLS:
                server.starttls()
            if settings.SMTP_USERNAME:
                server.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
            server.sendmail(settings.SMTP_FROM_ADDRESS, [to_address], msg.as_string())
        return True
    except Exception as e:
        print(f"[Email] Send to {to_address} failed: {e}")
        return False


def send_otp_email(to_address: str, code: str, purpose: str) -> bool:
    """`purpose` is "signup" or "password-reset" — just changes the
    wording, the code itself (otp.py) already keys on it separately."""
    if purpose == "signup":
        subject = "Verify your PenScan account"
        action = "finish creating your account"
    else:
        subject = "Your PenScan password reset code"
        action = "reset your password"
    body = (
        f"Use this code to {action} — it expires in "
        f"{settings.OTP_TTL_SECONDS // 60} minutes:\n\n"
        f"    {code}\n\n"
        "If you didn't request this, you can safely ignore this email."
    )
    return send_email(to_address, subject, body)
