"""Phish Agent: link check, full email triage, and the report-phishing inbox.

Vendor names appear only when a vendor was actually called. ``Phish.analyze`` runs the offline
engine in ``bluedesk.skills.phish_analysis`` (eml_analyzer-style parsing, Sublime-style rules,
MITRE ATT&CK T1566 mapping, lexicon-based lure analysis)."""

from __future__ import annotations

import email
import imaplib
import os
import smtplib
from email.message import EmailMessage
from typing import Callable

from bluedesk.logic import EmailVerdict, UrlVerdict, check_email, check_links
from bluedesk.skills.phish_analysis import analyze as analyze_email
from bluedesk.skills.phish_analysis import format_report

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

    def analyze(
        self,
        raw: str | bytes,
        enrich: Callable[[list[str]], list[str]] | None = None,
        detail: str = "full",
    ) -> str:
        """Full triage of a raw .eml, headers+body, HTML, text, or URL. Never raises."""
        return format_report(analyze_email(raw, enrich=enrich), detail)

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
                result = analyze_email(raw)
                reply = format_report(result)
                _smtp_reply(user, password, _reply_target(message, result.verdict, user), reply)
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


def _reply_target(message: email.message.Message, verdict: str, user: str) -> str:
    """Answer the employee who reported, never an attacker's Reply-To.

    A forwarded report (message/rfc822 attached) goes back to the outer sender. A phish that
    landed directly in the desk inbox is answered to the desk mailbox itself unless it is clean.
    """
    forwarded = any(part.get_content_type() == "message/rfc822" for part in message.walk())
    if forwarded:
        return message.get("From") or user
    if verdict == "clean":
        return message.get("Reply-To") or message.get("From") or user
    return user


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
    mail["Subject"] = "Phish Agent email analysis"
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
