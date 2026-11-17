from __future__ import annotations

from ..models import Collector
from ..parser import ParsedEmail

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".js", ".vbs", ".msi", ".scr", ".com",
    ".jar", ".apk", ".hta", ".lnk"
}
OFFICE_MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".ppam"}


def analyze_attachments(email: ParsedEmail, c: Collector) -> None:
    for attachment in email.attachments:
        name = (attachment.get("filename") or "").lower()
        if not name:
            continue
        ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if ext in EXECUTABLE_EXTENSIONS:
            c.hit("ATTACH_EXECUTABLE", "attachment", name, f"attachment extension {ext}")
        elif ext in OFFICE_MACRO_EXTENSIONS:
            c.hit("ATTACH_MACRO_OFFICE", "attachment", name, f"attachment extension {ext}")
