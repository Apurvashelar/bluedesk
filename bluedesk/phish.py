"""Phish Agent: link check, full email triage, and the report-phishing inbox.

Vendor names appear only when a vendor was actually called. ``Phish.analyze`` runs the offline
engine in ``bluedesk.skills.phish_analysis`` (eml_analyzer-style parsing, Sublime-style rules,
MITRE ATT&CK T1566 mapping, lexicon-based lure analysis) plus ``bluedesk.skills.phish_rules``
(callback/TOAD, payroll and bank-change BEC, VIP urgency, HTML smuggling, fake voicemail/fax/shared-doc,
free-host and IPFS links, open redirects, fake threads, zero-width and confusable characters, ported
from Sublime Security open rules, MIT) and a Classification plus SOC playbook per attack type."""

from __future__ import annotations

import email
import imaplib
import os
import smtplib
from email.message import EmailMessage
from email.utils import parseaddr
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

    def poll_once(
        self,
        enrich: Callable[[list[str]], list[str]] | None = None,
        max_messages: int = 5,
    ) -> list[str]:
        """Report-phishing inbox: read UNSEEN mail, triage it, and email the verdict back.

        Accepts a forward as an attachment (message/rfc822), an inline forward
        ("---------- Forwarded message ----------"), or a phish that landed directly.
        Never answers its own mail, and caps each reporter at MAILBOX_DAILY_LIMIT per day.
        """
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
            for mid in (data[0] or b"").split()[:max_messages]:
                _typ, msgdata = imap.fetch(mid, "(RFC822)")
                raw = msgdata[0][1]
                message = email.message_from_bytes(raw)
                imap.store(mid, "+FLAGS", "\\Seen")
                reporter = parseaddr(message.get("From") or "")[1].lower()
                if not reporter or reporter == user.lower() or "mailer-daemon" in reporter:
                    continue
                if not _within_daily_limit(reporter):
                    continue
                result = analyze_email(_analysis_input(message, raw), enrich=enrich)
                reply = format_report(result) + MAILBOX_FOOTER
                subject = f"[{result.verdict.upper()} {result.score}/100] " + (result.subject or message.get("Subject") or "your report")[:120]
                _smtp_reply(user, password, _reply_target(message, result.verdict, user), reply, subject)
                replies.append(reply)
        finally:
            imap.logout()
        return replies


MAILBOX_FOOTER = (
    "\n\n-- BlueDesk Phish Agent (Fetch.ai Agentverse). Forward any suspicious email to this address "
    "for a verdict. First 5 per day are free; deeper investigations are 0.005 testnet FET each via the BlueDesk Lead agent."
)
_INLINE_FORWARD_MARKERS = (
    "---------- forwarded message ---------",
    "-----original message-----",
    "begin forwarded message:",
)
_daily: dict[str, tuple[str, int]] = {}


def _within_daily_limit(reporter: str) -> bool:
    from datetime import date

    limit = int(os.environ.get("MAILBOX_DAILY_LIMIT", "20") or 20)
    today = date.today().isoformat()
    day, count = _daily.get(reporter, (today, 0))
    if day != today:
        count = 0
    if count >= limit:
        return False
    _daily[reporter] = (today, count + 1)
    return True


def _analysis_input(message: email.message.Message, raw: bytes) -> bytes | str:
    """Pick what to triage: the attached original, the inline-forwarded original, or the mail itself."""
    if any(part.get_content_type() == "message/rfc822" for part in message.walk()):
        return raw
    text = _body_text(message)
    lowered = text.lower()
    for marker in _INLINE_FORWARD_MARKERS:
        index = lowered.find(marker)
        if index != -1:
            inner = text[index + len(marker):].lstrip("- \r\n")
            if inner.strip():
                return inner
    return raw


def _body_text(message: email.message.Message) -> str:
    for part in message.walk() if message.is_multipart() else [message]:
        if part.get_content_type() in {"text/plain", "text/html"} and not part.is_multipart():
            payload = part.get_payload(decode=True) or b""
            return payload.decode(part.get_content_charset() or "utf-8", errors="replace")
    return ""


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


def _smtp_reply(user: str, password: str, to_addr: str, body: str, subject: str = "Phish Agent email analysis") -> None:
    mail = EmailMessage()
    mail["From"] = user
    mail["To"] = to_addr
    mail["Subject"] = subject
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
