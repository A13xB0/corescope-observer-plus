"""Which route a poll tries first: direct, unless it keeps going unanswered."""

from openhop_corescope_observer_plus.models import Route
from openhop_corescope_observer_plus.poll_common import (
    DIRECT_MISSES,
    DIRECT_REST_S,
    ordered_routes,
)
from openhop_corescope_observer_plus.poll_result import OK, PollResult
from openhop_corescope_observer_plus.poll_state import note_route_result, record

DIRECT = Route(adverts=2, snr=-4.5)
GARVALD = Route(relay_id="41" * 32, relay_name="Garvald", adverts=9, snr=-1.0)
MARKINCH = Route(relay_id="f2" * 32, relay_name="Markinch", adverts=5, snr=-4.8)
ROUTES = [GARVALD, MARKINCH, DIRECT]
NOW = 2_000_000.0


def keys(state, now=NOW, routes=ROUTES):
    return [r.key for r in ordered_routes(routes, state, now)]


def test_direct_goes_first_even_when_a_relay_answered_last():
    assert keys({"last_route": MARKINCH.key}) == ["direct", MARKINCH.key, GARVALD.key]


def test_one_miss_uses_the_relay_once_then_direct_again():
    st = {}
    note_route_result(st, "direct", False, NOW)
    record(st, PollResult(OK, battery_mv=4000, route=GARVALD), False, NOW)
    assert keys(st, NOW + 3600)[0] == "direct"


def test_direct_rests_after_three_missed_polls_then_gets_one_try():
    st = {"last_route": GARVALD.key}
    for i in range(DIRECT_MISSES):
        assert keys(st, NOW + i * 3600)[0] == "direct"
        note_route_result(st, "direct", False, NOW + i * 3600)
        note_route_result(st, "direct", False, NOW + i * 3600 + 30)  # the same poll again
    last = NOW + (DIRECT_MISSES - 1) * 3600
    assert keys(st, last + 3600) == [GARVALD.key, MARKINCH.key, "direct"]
    after = last + DIRECT_REST_S
    assert keys(st, after)[0] == "direct"
    note_route_result(st, "direct", False, after)
    assert keys(st, after + 3600)[0] == GARVALD.key
    note_route_result(st, "direct", True, after + 7200)
    assert keys(st, after + 7200)[0] == "direct"


def test_a_repeater_not_heard_direct_lately_keeps_its_relay():
    old = [GARVALD, Route(adverts=0, snr=-12.0)]
    assert keys({"last_route": GARVALD.key}, routes=old)[0] == GARVALD.key
