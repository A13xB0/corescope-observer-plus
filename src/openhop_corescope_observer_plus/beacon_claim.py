"""The claim a Beacon-mode station sends: what it polls, how that is going, and its free seats."""

from __future__ import annotations

from .models import Claim, JsonDict
from .poll_result import (
    ADMIN_STOP,
    ERROR,
    NEEDS_PASSWORD,
    NO_BATTERY,
    NO_REPLY,
    NOT_DIRECT,
    OK,
    PASSWORD_REJECTED,
)
from .polling_keys import PollingKeys
from .signing import poll_host, stamp
from .station import Station

MAX_NODES = 32  # Beacon drops a longer claim whole
MAX_MISSES = 255
STATES = {
    OK: "ok",
    NO_BATTERY: "ok",
    NO_REPLY: "no_reply",
    ERROR: "no_reply",
    NEEDS_PASSWORD: "login_failed",
    PASSWORD_REJECTED: "login_failed",
    ADMIN_STOP: "admin_stop",
    NOT_DIRECT: "not_direct",
    "not_heard": "not_direct",
}


class BeaconClaim:
    def __init__(self, station: Station, keys: PollingKeys):
        self.station = station
        self.keys = keys

    def _node(self, claim: Claim, requested: bool) -> JsonDict:
        st = self.station.state.node(claim["node_id"])
        stopped = self.station.requested.stopped(claim["node_id"]) if requested else ""
        out: JsonDict = {
            **claim,
            # "shared" means the public key CoreScope hands out, which Beacon mode never uses.
            "key": "own" if claim["key"] == "shared" else claim["key"],
            "state": stopped or STATES.get(st.get("code") or "", "pending"),
            "misses": min(int(st.get("no_reply_count") or 0), MAX_MISSES),
            "last_attempt": stamp(st["last_attempt"]) if st.get("last_attempt") else None,
            "last_ok": stamp(st["last_success"]) if st.get("last_success") else None,
        }
        if requested:
            out["requested"] = True
        if out["key"] == "own" and st.get("access"):
            out["access"] = st["access"]
        return out

    def _requested(self) -> list[JsonDict]:
        station = self.station
        out = []
        for node_id, request in sorted(station.requested.nodes.items()):
            n = station.neighbour(node_id)
            routes = station.routes_for(n) if n else []
            claim: Claim = {
                "node_id": node_id,
                "reply_hops": 0,
                "via": None,
                "key": "password" if request.password else "own",
                "snr": routes[0].snr if routes else None,
            }
            if claim["snr"] is not None:
                claim["snr"] = round(claim["snr"], 1)
            node = self._node(claim, True)
            if not routes and node["state"] == "pending":
                node["state"] = "not_direct"
            out.append(node)
        return out

    def build(self, own: list[Claim]) -> JsonDict:
        """Everything but who and when, which the publisher adds as it signs."""
        settings = self.station.settings
        nodes = [self._node(c, False) for c in own[:MAX_NODES]]
        limit = min(settings.request_limit, MAX_NODES - len(nodes))
        limit = limit if settings.takes_requests else 0
        requested = self._requested()[:limit]
        return {
            "policy_version": self.station.community.policy()[0]["version"],
            "community": settings.community,
            "accepts_requests": settings.takes_requests,
            "request_slots": limit - len(requested),
            "max_slots": len(nodes) + limit,
            "poll_interval": settings.interval_minutes,
            "poll_url": poll_host(settings.beacon_url),
            "poll_key": self.keys.own_key().public_key.hex(),
            "nodes": nodes + requested,
        }

    @staticmethod
    def signature(claim: JsonDict) -> list[object]:
        """What makes a claim worth sending before the half hour is up."""
        nodes = [[n["node_id"], n["reply_hops"], n["via"], n["state"]] for n in claim["nodes"]]
        return [claim["poll_url"], claim["accepts_requests"], claim["max_slots"], sorted(nodes)]
