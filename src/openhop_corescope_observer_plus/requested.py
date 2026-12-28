"""Repeaters Beacon users asked for and Beacon gave to this observer.

Kept in memory only: a guest password is never written to disk, the log or the page.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from openhop_core import LocalIdentity

from .models import KEY_RE, JsonDict, NodeState
from .password_envelope import EnvelopeError, open_envelope
from .poll_result import ADMIN_STOP
from .storage import State

LOG = logging.getLogger("openhop.corescope_observer_plus")

# A repeater never answers a wrong password, so this many unanswered polls in a
# row without one login ever answered is reported as a failed login.
LOGIN_FAILED_AFTER = 3


@dataclass(frozen=True)
class Request:
    password: str | None = field(default=None, repr=False)  # None: blank, then "hello"
    ver: int = 0


class Requested:
    def __init__(self, state: State):
        self.state = state
        self.nodes: dict[str, Request] = {}

    def update(
        self, answer: dict[str, JsonDict], own: list[str], limit: int, observer: LocalIdentity
    ) -> None:
        """Follow Beacon's list. One it leaves out is withdrawn; one the operator
        already polls stays the operator's."""
        now: dict[str, Request] = {}
        for node_id, entry in answer.items():
            if not (isinstance(entry, dict) and entry.get("requested") is True):
                continue
            if not KEY_RE.match(node_id) or node_id in own or entry.get("excluded"):
                continue
            if len(now) >= limit and node_id not in self.nodes:
                continue
            request = self._read(node_id, entry.get("pw"), observer)
            if request is not None:
                now[node_id] = request
        for node_id, request in now.items():
            before = self.nodes.get(node_id)
            if before is None:
                LOG.info("Beacon asked for %s to be polled", node_id[:8])
            st = self.state.node(node_id)
            if st.get("request_ver") != request.ver:
                self._start_over(st, request.ver)
        for node_id in self.nodes.keys() - now.keys():
            LOG.info("%s is no longer requested", node_id[:8])
            self.state.node(node_id).pop("request_ver", None)
        self.nodes = now

    def _read(self, node_id: str, envelope: object, observer: LocalIdentity) -> Request | None:
        if envelope is None:
            return Request()
        try:
            if not isinstance(envelope, dict):
                raise EnvelopeError("no envelope")
            password = open_envelope(observer, bytes.fromhex(node_id), envelope).decode()
            return Request(password, int(envelope["ver"]))
        except (EnvelopeError, UnicodeDecodeError):
            LOG.warning("the password for %s could not be opened; not polling it", node_id[:8])
            return None

    @staticmethod
    def _start_over(st: NodeState, ver: int) -> None:
        """A new request or a new password: forget how the last one went."""
        for k in (
            "code",
            "detail",
            "no_reply_count",
            "logged_in_at",
            "key_login_fails",
            "shared_admin_seen",
            "last_attempt",
            "next_due_at",
        ):
            st.pop(k, None)
        st["request_ver"] = ver

    def stopped(self, node_id: str) -> str:
        """ "admin_stop" or "login_failed" once this request is not to be tried again."""
        if node_id not in self.nodes:
            return ""
        st = self.state.node(node_id)
        if st.get("code") == ADMIN_STOP or st.get("shared_admin_seen"):
            return "admin_stop"
        if not st.get("logged_in_at") and int(st.get("no_reply_count") or 0) >= LOGIN_FAILED_AFTER:
            return "login_failed"
        return ""

    def to_poll(self) -> list[str]:
        return [n for n in sorted(self.nodes) if not self.stopped(n)]
