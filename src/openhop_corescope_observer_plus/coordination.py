"""Working with the other observers through CoreScope or Beacon: policy, owners, roles, startup."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import TypedDict

from openhop_core import LocalIdentity

from . import __version__, corescope
from .community import timings
from .models import JsonDict
from .station import Station

LOG = logging.getLogger("openhop.corescope_observer_plus")


class Role(TypedDict, total=False):
    """This observer's part for a repeater: poller, standby, excluded, paused or disabled."""

    role: str
    independent: bool
    by: str
    owner_hops: int | None
    rank: int


@dataclass
class OwnersCache:
    url: str = ""  # the site it came from
    at: float = 0.0  # last asked
    ok_at: float = 0.0  # last answered
    nodes: dict[str, JsonDict] = field(default_factory=dict)


class Coordinator:
    def __init__(self, station: Station):
        self.station = station
        self.owners_cache = OwnersCache()
        self.started_at = time.time()
        self.claims_sent_at = 0.0  # when this run last published a claim
        self.gated_at = 0.0  # when CoreScope last had this observer stopped
        self.policy_tried = 0.0

    def owners(self, now: float) -> dict[str, JsonDict]:
        """The site's choice of poller per repeater, refreshed every 10 min.

        Empty (poll everything ourselves) when it hasn't answered for 30 min or
        community polling is off. The answer carries the policy too.
        """
        station = self.station
        settings = station.settings
        if self.owners_cache.url != settings.server_url:
            self.owners_cache = OwnersCache(url=settings.server_url)
        cache = self.owners_cache
        if not settings.community:
            self._follow_requests({})
            return {}
        t = timings()
        if station.ohcfg and settings.server_url and now - cache.at >= t.refresh_s:
            cache.at = now
            body = corescope.owners(
                settings.server_url, station.observer_id, plugin_version=__version__
            )
            if body is not None:
                cache.nodes, cache.ok_at = body.get("nodes") or {}, now
                if isinstance(body.get("policy"), dict):
                    station.community.apply(body["policy"], now)
                    station.state.save()
            elif now - cache.ok_at > t.owners_stale_s:
                cache.nodes = {}
        self._follow_requests(cache.nodes)
        return cache.nodes

    def _follow_requests(self, nodes: dict[str, JsonDict]) -> None:
        station = self.station
        settings = station.settings
        if station.ohcfg is None or not settings.takes_requests:
            station.requested.nodes = {}
            return
        if nodes or station.requested.nodes:
            observer = LocalIdentity(station.ohcfg.identity_key)
            station.requested.update(nodes, settings.targets, settings.request_limit, observer)

    def refresh_policy(self, now: float, max_age: float | None = None) -> None:
        """Pull the policy if the saved copy is older than max_age.

        A failure keeps the saved copy and its switches, and is retried no
        sooner than max_age.
        """
        station = self.station
        url = station.settings.server_url
        if not url:
            return
        max_age = timings().refresh_s if max_age is None else max_age
        community = station.community
        if now - max(self.policy_tried, community.fetched_at) < max_age:
            return
        self.policy_tried = now
        status, body = corescope.policy(url, station.observer_id, __version__)
        if status == 200 and isinstance(body, dict):
            community.apply(body, now)
        else:
            community.note_failure(status, now)
            if status != 404:
                kept = "saved policy" if community.has_policy else "built-in defaults"
                LOG.warning(
                    "%s policy: %s; keeping the %s",
                    station.settings.server_name,
                    community.last_error,
                    kept,
                )
        station.state.save()

    def role_for(self, node_id: str, now: float, *, fetch: bool = True) -> Role:
        """Community off, or nothing from CoreScope about it: poller."""
        if not self.station.settings.community:
            return {"role": "poller", "independent": True}
        nodes = self.owners(now) if fetch else self.owners_cache.nodes
        owner = nodes.get(node_id)
        if not isinstance(owner, dict):
            return {"role": "poller"}
        role = owner.get("role")
        if role == "excluded" or owner.get("excluded"):
            return {"role": "excluded"}
        if role == "paused":
            return {"role": "paused"}
        if role == "disabled":
            return {"role": "disabled"}
        if role in ("polling", "independent") or (role is None and owner.get("mine")):
            return {"role": "poller", "independent": role == "independent"}
        if not owner.get("mine"):
            return {
                "role": "standby",
                "by": str(owner.get("owner_name") or str(owner.get("owner") or "")[:8]),
                "owner_hops": owner.get("owner_hops"),
                "rank": max(1, int(owner.get("standby_rank") or 1)),
            }
        return {"role": "poller"}

    def standby_hold_from(self) -> float:
        return max(self.started_at, self.gated_at)

    def startup_hold_s(self) -> float:
        return 2 * timings().refresh_s + 60

    def starting(self, now: float) -> bool:
        """Whether scheduled polls still wait after a start.

        Until CoreScope holds this observer's claim and has said who polls what
        since, or the hold runs out (CoreScope unreachable). Community only.
        """
        settings = self.station.settings
        if not settings.community or not settings.server_url:
            return False
        if now - self.started_at >= self.startup_hold_s():
            return False
        claims_at = float(self.station.state.value.get("claims_at") or 0)
        claimed = self.claims_sent_at > 0 or now - claims_at < timings().claims_every_s
        heard = self.owners_cache.ok_at > max(self.started_at, self.claims_sent_at)
        return not (claimed and heard)

    def note_claim_sent(self, now: float) -> None:
        self.claims_sent_at = now
        self.owners_cache.at = 0.0  # ask who polls what again now CoreScope has the claim
