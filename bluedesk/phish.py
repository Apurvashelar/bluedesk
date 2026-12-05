"""Phish Agent: link check and the report-phishing inbox. Vendor names only when called."""

from __future__ import annotations

import email
import imaplib
import os
import smtplib
from email.message import EmailMessage

from bluedesk.logic import EmailVerdict, UrlVerdict, check_email, check_links

NAME = "Phish Agent"


class MissingMailbox(RuntimeError):
    pass


class Phish:
    name = NAME

    def check(self, text: str) -> UrlVerdict:
        return check_links(text)

    def report(self, text: str) -> str:
        return f"{self.name}:\n{format_verdict(self.check(text))}"

    def check_message(self, raw_email: str) -> EmailVerdict:
        return check_email(raw_email)

    def report_email(self, raw_email: str) -> str:
        verdict = self.check_message(raw_email)
        return (
            f"{self.name}: {verdict.verdict}\n"
            f"Sender: {verdict.sender}\n"
            + format_verdict(verdict.links)
        )

    def deep_scan_notice(self) -> str:
        return (
            f"{self.name}: a deep scan is 0.1 FET on Dorado (stable-testnet, denom atestfet). "
            "Lead Agent sends the payment card. VirusTotal Public API and urlscan.io run only after "
            "that payment verifies, and only if those keys are set. This notice is not a vendor verdict."
        )

    def poll_once(self) -> list[str]:
        user = os.environ.get("GMAIL_ADDRESS", "").strip()
        password = os.environ.get("GMAIL_APP_PASSWORD", "").strip()
        if not user or not password:
            raise MissingMailbox(
                "Set GMAIL_ADDRESS and GMAIL_APP_PASSWORD. "
                "If Google will not issue an app password, this inbox cannot send."
            )
        replies: list[str] = []
        imap = imaplib.IMAP4_SSL("imap.gmail.com")
        imap.login(user, password)
        try:
            imap.select("INBOX")
            _typ, data = imap.search(None, "UNSEEN")
            for mid in (data[0] or b"").split()[:5]:
                _typ, msgdata = imap.fetch(mid, "(RFC822)")
                raw = msgdata[0][1]
                message = email.message_from_bytes(raw)
                verdict = self.check(_message_text(message))
                reply = format_verdict(verdict)
                _smtp_reply(user, password, message.get("Reply-To") or message.get("From") or user, reply)
                imap.store(mid, "+FLAGS", "\\Seen")
                replies.append(reply)
        finally:
            imap.logout()
        return replies


def format_verdict(verdict: UrlVerdict) -> str:
    lines = [f"Verdict: {verdict.label}", *([f"- {line}" for line in verdict.evidence])]
    for source in verdict.sources:
        state = "called" if source.called else "not called"
        lines.append(f"{source.name}: {state}. {source.detail}")
    return "\n".join(lines)


def _message_text(message: email.message.Message) -> str:
    parts = [message.get("Subject") or "", message.get("From") or ""]
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True) or b""
                parts.append(payload.decode(errors="replace"))
    else:
        payload = message.get_payload(decode=True) or b""
        parts.append(payload.decode(errors="replace"))
    return "\n".join(parts)


def _smtp_reply(user: str, password: str, to_addr: str, body: str) -> None:
    mail = EmailMessage()
    mail["From"] = user
    mail["To"] = to_addr
    mail["Subject"] = "Phish Agent link check"
    mail.set_content(body)
    with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as smtp:
        smtp.starttls()
        smtp.login(user, password)
        smtp.send_message(mail)


def main() -> None:
    phish = Phish()
    try:
        replies = phish.poll_once()
    except MissingMailbox as exc:
        print(exc)
        return
    print(f"Phish Agent sent {len(replies)} repl" + ("y" if len(replies) == 1 else "ies"))


if __name__ == "__main__":
    main()
