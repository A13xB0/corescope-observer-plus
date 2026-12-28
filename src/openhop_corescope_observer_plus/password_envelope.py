"""Opening a guest password Beacon sealed to this observer's key."""

from __future__ import annotations

import hashlib
import hmac

from openhop_core.protocol import CryptoUtils
from openhop_core.protocol.identity import Identity, LocalIdentity

from .models import JsonDict

LABEL = "beacon-poll-pw/v1|"
MAX_PASSWORD = 15


class EnvelopeError(Exception):
    """The envelope was not sealed to this observer, or was changed. Never says why."""


def open_envelope(observer: LocalIdentity, target: bytes, envelope: JsonDict) -> bytes:
    try:
        epk = bytes.fromhex(envelope["epk"])
        ct = bytes.fromhex(envelope["ct"])
        tag = bytes.fromhex(envelope["tag"])
        ver = int(envelope["ver"])
        if len(epk) != 32 or len(ct) != 16 or len(tag) != 32:
            raise ValueError
        secret = Identity(epk).calc_shared_secret(observer.get_private_key())
    except Exception:  # noqa: BLE001 - any bad field or key means it doesn't open
        raise EnvelopeError("the password does not open") from None
    line = "|".join((observer.get_public_key().hex(), target.hex(), epk.hex(), str(ver)))
    keys = hmac.new(secret, (LABEL + line).encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(hmac.new(keys[16:], ct, hashlib.sha256).digest(), tag):
        raise EnvelopeError("the password does not open")
    plain = bytes(CryptoUtils._aes_decrypt(keys[:16], ct))
    password = plain.rstrip(b"\0")
    if not 1 <= len(password) <= MAX_PASSWORD or b"\0" in password:
        raise EnvelopeError("the password does not open")
    return password
