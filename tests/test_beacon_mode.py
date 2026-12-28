"""Beacon mode: presets, signed messages, requests and their passwords."""

import json
import os
import time

import pytest
from openhop_core import LocalIdentity
from openhop_core.protocol.identity import Identity

from openhop_corescope_observer_plus import corescope, guest_key, outbox, publisher, signing
from openhop_corescope_observer_plus import shared_key as sk
from openhop_corescope_observer_plus.app import App
from openhop_corescope_observer_plus.models import Neighbour, Route
from openhop_corescope_observer_plus.openhop_config import load_openhop_config
from openhop_corescope_observer_plus.password_envelope import EnvelopeError, open_envelope
from openhop_corescope_observer_plus.poll_result import ADMIN_STOP, NO_REPLY, OK, PollResult
from openhop_corescope_observer_plus.poll_state import record
from openhop_corescope_observer_plus.settings import DEFAULTS, parse
from openhop_corescope_observer_plus.settings_intake import load_settings
from test_app import write_openhop_config

OWN = "02f1" + "ab" * 30
HOP = "05f1" + "cd" * 30
ASKED = "f3bc" + "12" * 30

# From Beacon's own testdata/pw_vectors.json, made by the observer firmware's generator.
VECTOR = {
    "prv": "e8887fed4d191593ce72a8fb75da0286e632f2234e5409c40bf65d8dfd15df7a"
    "05358ae3b4a79f37897d245caf6e6d39f431b3cf86b9419204fa87c8ccc19ed1",
    "target": "04089a7f8c325b387cf26c3477c735ba723ba9fc83715852eed16315df5f376d",
    "envelope": {
        "epk": "392dded85b1b7798b6ee6f432df0be957a8358659a7f5cfdebe1af0ccc744b11",
        "ct": "79ac17c54a84967a81cc4d14055656be",
        "tag": "c6278b1983697660938098e83c99b81ccb78b9142bfac3dd126fc454069401d6",
        "ver": 10,
    },
}


@pytest.fixture
def app(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    cfg = write_openhop_config(tmp_path, 5003)
    conf = {"network": "scotmesh", "openhop_config_path": str(cfg), "targets": [OWN, HOP]}
    (data / "config.json").write_text(json.dumps({**conf, "max_hops": 1}))
    a = App(data)
    load_settings(a.station)
    a.station.ohcfg = load_openhop_config(cfg)
    a.station.ohcfg.brokers[0].host = "mqtt.scotmesh.net"
    a.station.check = {"publish": {"ok": True, "message": ""}}
    a.station.candidates = [
        Neighbour(OWN, "West Lomond", -5.0, -119, 0, True),
        Neighbour(HOP, "Lucklaw", None, None, 0, False, [Route("41" * 32, "Garvald", snr=-2.0)]),
        Neighbour(ASKED, "Asked for", 3.0, -90, 0, True),
    ]
    return a


def ask(app, monkeypatch, nodes):
    monkeypatch.setattr(corescope, "owners", lambda url, obs, **k: {"nodes": nodes})
    app.coordinator.owners_cache.at = 0
    app.coordinator.owners(time.time())


def claim_of(app):
    return app.claims.beacon.build(app.claims.entries())


# -- settings ----------------------------------------------------------------


def test_new_installs_get_the_scotmesh_preset():
    s = parse(dict(DEFAULTS))
    assert (s.network, s.server, s.server_url) == (
        "scotmesh",
        "beacon",
        "https://beacon.scotmesh.net",
    )
    assert s.corescope_url == "https://corescope.scotmesh.net" and s.check_corescope
    assert s.takes_requests and s.request_limit == 2


def test_settings_saved_before_presets_stay_on_corescope():
    s = parse({"corescope_url": "https://cs.example", "targets": [OWN]})
    assert (s.network, s.server, s.server_url) == ("custom", "corescope", "https://cs.example")
    assert not s.takes_requests


def test_requests_can_be_switched_off_under_the_preset():
    assert not parse({"network": "scotmesh", "accept_requests": False}).takes_requests


def test_requests_need_https():
    raw = {"server": "beacon", "beacon_url": "http://b.example", "accept_requests": True}
    s = parse(raw)
    assert s.beacon and not s.takes_requests


def test_the_preset_broker_is_used_only_when_none_is_picked(app):
    assert app.station.publish_brokers() == ["ScotMesh"]
    app.station.settings.brokers = ["Other"]
    assert app.station.publish_brokers() == ["Other"]


# -- keys --------------------------------------------------------------------


def test_the_polling_key_is_never_uploaded(app, monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a key was sent")

    monkeypatch.setattr(corescope, "register_guest_key", refuse)
    monkeypatch.setattr(corescope, "shared_guest_key", refuse)
    assert app.keys.polling_key() == app.keys.own_key()


def test_a_private_key_cannot_be_registered_and_alone_may_carry_a_password(tmp_path):
    private = guest_key.load_or_create(tmp_path, guest_key.REQUEST_KEY_FILE, private=True)
    with pytest.raises(ValueError):
        guest_key.registration_body(LocalIdentity(), private)
    repeater = LocalIdentity().get_public_key()
    sk.build_login(private, repeater, b"", 0, "secret")
    with pytest.raises(sk.UnsafeSharedPassword):
        sk.build_login(guest_key.load_or_create(tmp_path), repeater, b"", 0, "secret")


# -- the password envelope -----------------------------------------------------


def test_opens_the_firmware_vector():
    observer = LocalIdentity(bytes.fromhex(VECTOR["prv"]))
    target = bytes.fromhex(VECTOR["target"])
    assert open_envelope(observer, target, VECTOR["envelope"]) == b"0123456789abcde"


@pytest.mark.parametrize("change", [{"ver": 11}, {"ct": "00" * 16}, {"epk": "zz"}, {"tag": None}])
def test_a_changed_envelope_does_not_open(change):
    observer = LocalIdentity(bytes.fromhex(VECTOR["prv"]))
    with pytest.raises(EnvelopeError):
        open_envelope(observer, bytes.fromhex(VECTOR["target"]), {**VECTOR["envelope"], **change})


# -- claims --------------------------------------------------------------------


def test_the_claim_says_how_each_repeater_is_going_and_its_free_seats(app, monkeypatch):
    st = app.station.state.node(OWN)
    record(st, PollResult(OK, battery_mv=4000), False, time.time())
    ask(app, monkeypatch, {ASKED: {"requested": True, "role": "polling", "mine": True}})
    claim = claim_of(app)
    nodes = {n["node_id"]: n for n in claim["nodes"]}
    assert nodes[OWN]["state"] == "ok" and nodes[OWN]["last_ok"]
    assert nodes[HOP]["reply_hops"] == 1 and nodes[HOP]["state"] == "pending"
    assert nodes[ASKED]["requested"] is True and "requested" not in nodes[OWN]
    assert claim["accepts_requests"] and claim["request_slots"] == 1 and claim["max_slots"] == 4
    assert claim["poll_url"] == "beacon.scotmesh.net"


def test_an_empty_claim_goes_out_when_there_are_seats_to_offer(app, monkeypatch):
    sent = []
    monkeypatch.setattr(publisher.Publisher, "publish_signed_claim", lambda s, b, c: sent.append(c))
    app.station.settings.targets = []
    app.claims.publish(time.time())
    assert sent and sent[0]["nodes"] == [] and sent[0]["request_slots"] == 2


def test_a_change_of_state_is_claimed_at_once(app, monkeypatch):
    sent = []
    monkeypatch.setattr(publisher.Publisher, "publish_signed_claim", lambda s, b, c: sent.append(c))
    now = time.time()
    app.claims.publish(now)
    app.claims.publish(now + 120)
    assert len(sent) == 1
    record(app.station.state.node(OWN), PollResult(NO_REPLY), False, now)
    app.claims.publish(now + 240)
    assert len(sent) == 2


# -- requests -------------------------------------------------------------------


def test_requests_are_followed_limited_and_dropped(app, monkeypatch):
    entry = {"requested": True}
    others = {f"{i:02x}" * 32: entry for i in range(1, 4)}
    ask(app, monkeypatch, {OWN: entry, **others})
    held = app.station.requested.nodes
    assert len(held) == 2 and OWN not in held
    ask(app, monkeypatch, {})
    assert app.station.requested.nodes == {}


def test_a_requested_repeater_is_only_asked_direct(app, monkeypatch):
    ask(app, monkeypatch, {ASKED: {"requested": True}})
    n = app.station.neighbour(ASKED)
    n.routes.append(Route("41" * 32, "Garvald"))
    assert [r.hops for r in app.station.routes_for(n)] == [0]
    assert ASKED in app.station.poll_ids()


def test_a_request_stops_on_admin_and_after_three_unanswered_logins(app, monkeypatch):
    ask(app, monkeypatch, {ASKED: {"requested": True}})
    st = app.station.state.node(ASKED)
    for _ in range(3):
        assert app.station.requested.stopped(ASKED) == ""
        record(st, PollResult(NO_REPLY), False, time.time())
    assert app.station.requested.stopped(ASKED) == "login_failed"
    assert ASKED not in app.station.poll_ids()
    record(st, PollResult(ADMIN_STOP), False, time.time())
    states = {n["node_id"]: n["state"] for n in claim_of(app)["nodes"]}
    assert states[ASKED] == "admin_stop"


def test_the_password_stays_in_memory(app, monkeypatch):
    observer = LocalIdentity(bytes.fromhex(VECTOR["prv"]))
    monkeypatch.setattr(
        "openhop_corescope_observer_plus.coordination.LocalIdentity", lambda k: observer
    )
    target = VECTOR["target"]
    ask(app, monkeypatch, {target: {"requested": True, "pw": VECTOR["envelope"]}})
    assert app.station.requested.nodes[target].password == "0123456789abcde"
    assert "0123456789abcde" not in repr(app.station.requested.nodes)
    app.station.state.save()
    app.runtime.write()
    for f in app.station.data_dir.iterdir():
        assert "0123456789abcde" not in f.read_text(), f.name


def test_a_password_that_does_not_open_is_not_polled(app, monkeypatch):
    ask(app, monkeypatch, {ASKED: {"requested": True, "pw": VECTOR["envelope"]}})
    assert app.station.requested.nodes == {}


# -- readings --------------------------------------------------------------------


def _verifies(message, line):
    key = Identity(bytes.fromhex(message["origin_id"]))
    return key.verify(line, bytes.fromhex(message["sig"]))


def _result(app, now, **over):
    fields = {
        "battery_mv": 3940,
        "temperature_c": 31.5,
        "method": "telemetry",
        "lpp": "0174018a0167013b",
        "tag": int(now),
        "packet_hash": "0123456789abcdef",
        "reply_snr": -4.75,
        "reply_rssi": -118,
        "poll_key": app.keys.own_key().public_key.hex(),
        "access": "guest",
        "key_mode": "shared",
        "route": Route(),
    }
    return PollResult(OK, **{**fields, **over})


def test_a_guest_key_reading_is_published_signed(app):
    now = time.time()
    n = app.station.neighbour(OWN)
    reading = app.cycle._finish_node(n, app.station.state.node(OWN), _result(app, now), True)
    assert reading["sampled_at"] == signing.stamp(int(now)) and reading["snr"] == -4.8
    assert reading["key"] == "own" and reading["requested"] is False
    cfg = app.station.ohcfg
    message = publisher.signed_reading(cfg, LocalIdentity(cfg.identity_key), reading)
    assert message["v"] == 1 and _verifies(message, signing.reading_line(message))


def test_a_reading_through_a_relay_keeps_the_relay_and_no_rssi(app):
    now = time.time()
    n = app.station.neighbour(HOP)
    r = outbox.beacon_reading(n, _result(app, now, route=n.routes[0]), now, requested=False)
    assert r["reply_hops"] == 1 and r["via"] == "41" * 32 and r["snr"] == -2.0 and "rssi" not in r


def test_corescope_mode_still_leaves_guest_key_readings_to_corescope(app):
    app.station.settings.server = "corescope"
    n = app.station.neighbour(OWN)
    result = _result(app, time.time())
    assert app.cycle._finish_node(n, app.station.state.node(OWN), result, True) is None


def test_messages_for_beacons_own_parser(app, monkeypatch):
    """With BEACON_VECTORS set, also writes them out for Beacon's code to read."""
    now = time.time()
    st = app.station.state.node(OWN)
    st["access"] = "guest"
    record(st, PollResult(OK, battery_mv=4000), False, now)
    ask(app, monkeypatch, {ASKED: {"requested": True}})
    sent = []
    monkeypatch.setattr(
        publisher.Publisher,
        "_send",
        lambda s, b, topic, *p, **k: sent.extend((topic, x) for x in p),
    )
    n = app.station.neighbour(OWN)
    stats = {"uptime_secs": 788089, "noise_floor": -116, "last_snr": 1.25, "tx_queue": 0}
    status = _result(app, now, method="status", lpp="", temperature_c=None, stats=stats)
    private = _result(app, now, poll_key="")
    observers_copy = _result(app, now, reply_snr=None, reply_rssi=None, access="")
    readings = [
        outbox.beacon_reading(n, r, now, requested=q)
        for r, q in ((_result(app, now), False), (status, True), (private, True))
    ]
    readings.append(outbox.beacon_reading(n, observers_copy, now, requested=False))
    readings.append(outbox.beacon_reading(n, PollResult(OK, battery_mv=0), now, requested=False))
    p = publisher.Publisher(app.station.ohcfg)
    broker = app.station.ohcfg.brokers[0]
    p.publish_signed_claim(broker, claim_of(app))
    p.publish_signed(broker, readings)
    messages = [json.loads(x) for _, x in sent]
    assert sent[0][0].endswith("/polling") and sent[1][0].endswith("/battery") and len(sent) == 6
    assert _verifies(messages[0], signing.claim_line(messages[0]))
    assert all(_verifies(m, signing.reading_line(m)) for m in messages[1:])
    if os.environ.get("BEACON_VECTORS"):
        with open(os.environ["BEACON_VECTORS"], "w") as f:
            json.dump([x for _, x in sent], f)
