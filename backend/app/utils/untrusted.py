"""Text that a stranger may have written, made safe to show on one line."""
import logging
import unicodedata

# Control, format (zero-width, text direction), surrogate, line and paragraph separators: they hide or rearrange text.
_HIDDEN = {"Cc", "Cf", "Cs", "Zl", "Zp"}


def visible(text: str, limit: int = 0) -> str:
    """Hidden characters are written out (a newline becomes \\x0a), so nobody can start a new line or fake another name.
    limit: at most so many characters, with "..." at the end if something is missing."""
    if limit and len(text) > limit:
        return visible(text[:limit], 0)[:limit - 3] + "..."
    if text.isprintable():
        return text
    shown = "".join(_escape(ch) if unicodedata.category(ch) in _HIDDEN else ch for ch in text)
    return shown[:limit - 3] + "..." if limit and len(shown) > limit else shown


def _escape(ch: str) -> str:
    code = ord(ch)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"


class OneEntryPerRecord(logging.Filter):
    """Stops forged log entries: a message stays on one line, and every line of a traceback is marked as a continuation."""
    _traceback = logging.Formatter()

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg, record.args = visible(record.getMessage()), None
        if record.exc_info and not record.exc_text:
            record.exc_text = self._traceback.formatException(record.exc_info)
        if record.exc_text and not record.exc_text.startswith("    | "):
            record.exc_text = "\n".join("    | " + visible(line.replace("\t", "    ")) for line in record.exc_text.split("\n"))
        return True


def protect_logs() -> None:
    """Called at every start. Our own messages also get a time and a level, which they did not have before."""
    ours = logging.getLogger("bankshield")
    if not ours.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        ours.addHandler(handler)
    # Uvicorn writes the traceback of a crashed request. Its access log already encodes the path.
    for handler in ours.handlers + logging.getLogger("uvicorn").handlers:
        if not any(isinstance(f, OneEntryPerRecord) for f in handler.filters):
            handler.addFilter(OneEntryPerRecord())
