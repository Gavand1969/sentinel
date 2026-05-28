"""Tests for the SecurityEvent dataclass and severity contract."""
from __future__ import annotations

from src.core.event import EventType, SecurityEvent, Severity


def test_severity_ordering():
    assert Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL


def test_event_to_dict_round_trip():
    ev = SecurityEvent(
        event_type  = EventType.NEW_PERSISTENCE,
        description = "test",
        severity    = Severity.HIGH,
        source      = "unit_test",
        data        = {"k": "v"},
    )
    d = ev.to_dict()
    assert d["event_type"]      == EventType.NEW_PERSISTENCE
    assert d["severity"]        == int(Severity.HIGH) == 3
    assert d["severity_label"]  == "HIGH"
    assert d["source"]          == "unit_test"
    assert d["data"]            == {"k": "v"}
    assert isinstance(d["id"], str) and len(d["id"]) > 0
    assert isinstance(d["timestamp"], str)


def test_event_default_id_unique():
    a = SecurityEvent("x", "x", Severity.LOW, "s")
    b = SecurityEvent("x", "x", Severity.LOW, "s")
    assert a.id != b.id


def test_event_types_are_strings():
    # Guard against someone making them into an Enum and breaking JSON
    assert isinstance(EventType.PEGASUS_INDICATOR, str)
    assert isinstance(EventType.C2_BEACON,         str)
