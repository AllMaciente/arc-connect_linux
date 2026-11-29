"""Small cryptographic helpers shared by pairing and the channel."""

import hashlib
import hmac


def hmac_hex(key: str, *parts: str) -> str:
    """HMAC-SHA256 in hex over the parts joined by '|'."""
    return hmac.new(key.encode(), "|".join(parts).encode(), hashlib.sha256).hexdigest()


def compare(a, b) -> bool:
    """Constant-time comparison (tolerates non-string values)."""
    return hmac.compare_digest(str(a).encode(), str(b).encode())
