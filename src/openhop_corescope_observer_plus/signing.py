"""The lines a Beacon-mode station signs, so Beacon knows who sent a claim or a reading.

Each is built from the message's own fields, in the order of Beacon's API contract.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from .models import JsonDict

CLAIM_PREFIX = "corescope-claim/v2"
READING_PREFIX = "corescope-reading/v2"


def stamp(ts: float) -> str:
    """The one time format a signed message may use."""
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


def poll_host(url: str) -> str:
    """The server's host, with its port when the address has one."""
    return urlsplit(url).netloc.rpartition("@")[2].lower()


def _flag(value: Any) -> str:
    return "true" if value else "false"


def _scaled(value: Any, scale: int) -> str:
    return "" if value is None else str(round(float(value) * scale))


def _plain(value: Any) -> str:
    return "" if value is None else str(value)


def claim_line(claim: JsonDict) -> bytes:
    targets = sorted(
        ":".join(
            (
                n["node_id"].lower(),
                n["state"],
                str(n["misses"]),
                "1" if n.get("requested") else "0",
                n["key"],
                n.get("access") or "",
            )
        )
        for n in claim["nodes"]
    )
    parts = (
        CLAIM_PREFIX,
        claim["origin_id"].lower(),
        claim["poll_url"],
        claim["timestamp"],
        _flag(claim["community"]),
        _flag(claim["accepts_requests"]),
        str(claim["request_slots"]),
        str(claim["max_slots"]),
        (claim.get("poll_key") or "").lower(),
        ",".join(targets),
    )
    return "|".join(parts).encode()


def _stats(stats: JsonDict) -> str:
    return ",".join(
        f"{k}={_scaled(stats[k], 100) if k == 'last_snr' else _plain(stats[k])}"
        for k in sorted(stats)
    )


def reading_line(message: JsonDict) -> bytes:
    """A signed message holds exactly one reading."""
    (r,) = message["readings"]
    requested = r.get("requested")
    parts = (
        READING_PREFIX,
        str(message["v"]),
        message["origin_id"].lower(),
        message["timestamp"],
        r["node_id"].lower(),
        r["method"],
        r["sampled_at"],
        _plain(r.get("battery_mv")),
        _scaled(r.get("temperature_c"), 10),
        _scaled(r.get("snr"), 10),
        _plain(r.get("rssi")),
        _plain(r.get("reply_hops")),
        _plain(r.get("tag")),
        (r.get("packet_hash") or "").lower(),
        (r.get("lpp") or "").lower(),
        _stats(r.get("stats") or {}),
        "" if requested is None else "1" if requested else "0",
        (r.get("poll_key") or "").lower(),
        r.get("access") or "",
        r.get("key") or "",
    )
    return "|".join(parts).encode()
