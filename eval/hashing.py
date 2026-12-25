"""Hash of a frozen split that does not depend on the checkout's line endings."""
import hashlib


def split_sha256(path):
    """The splits were frozen on Windows (CRLF), so newlines are normalised to CRLF and the recorded hashes stay valid."""
    data = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return hashlib.sha256(data).hexdigest()
