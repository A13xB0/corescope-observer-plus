"""Ready-made network settings, so a new station needs no addresses typed in."""

from __future__ import annotations

from dataclasses import dataclass

CUSTOM = "custom"
DEFAULT_NETWORK = "scotmesh"


@dataclass(frozen=True)
class Preset:
    server: str  # who shares out the polling: "beacon" or "corescope"
    beacon_url: str
    corescope_url: str
    broker_host: str  # published to when the operator has picked no broker
    accept_requests: bool  # unless the operator chose otherwise


# While a preset is chosen its values win over the saved ones, so a network that
# moves can be followed with a plugin update.
PRESETS = {
    "scotmesh": Preset(
        server="beacon",
        beacon_url="https://beacon.scotmesh.net",
        corescope_url="https://corescope.scotmesh.net",
        broker_host="mqtt.scotmesh.net",
        accept_requests=True,
    ),
}
