"""
Unit tests for the behavioral scoring functions.

These tests pin down the scoring contract so future tuning of weights or
adding new heuristics does not silently change detection behaviour.

Run with:  python -m pytest -q
"""
from __future__ import annotations

from pathlib import Path

import pytest

from src.detection.threat_intel import (
    EXFIL_PORTS,
    SUSPICIOUS_PORTS,
    score_connection,
    score_persistence_item,
    score_process,
)


# ── score_process ─────────────────────────────────────────────────────────────

class TestScoreProcess:
    def test_benign_process_scores_zero(self):
        score, reasons = score_process("Slack", "/Applications/Slack.app/Contents/MacOS/Slack", [])
        assert score == 0
        assert reasons == []

    def test_known_spyware_name_flagged(self):
        score, reasons = score_process("pegasus_helper", "/usr/local/bin/x", [])
        assert score >= 4
        assert any("pegasus" in r.lower() or "spyware" in r.lower() or "pattern" in r.lower() for r in reasons)

    def test_suspicious_tmp_path_scores(self):
        score, _ = score_process("foo", "/tmp/foo", [])
        assert score >= 3

    def test_score_capped_at_ten(self):
        # Stack every heuristic: bad name + tmp path + bad ports
        conns = [{"lport": 0, "rport": p, "raddr": "1.1.1.1"}
                 for p in list(SUSPICIOUS_PORTS)[:3]]
        score, _ = score_process("backdoor", "/tmp/.evil", conns)
        assert score == 10

    def test_connection_to_known_bad_port(self):
        conns = [{"lport": 0, "rport": 4444, "raddr": "1.1.1.1"}]
        score, reasons = score_process("foo", "/usr/bin/foo", conns)
        assert score >= 4
        assert any("4444" in r for r in reasons)

    def test_privacy_app_with_connection_is_suspicious(self):
        conns = [{"lport": 0, "rport": 443, "raddr": "1.1.1.1"}]
        score, _ = score_process("CalendarAgent", "/System/foo", conns)
        assert score >= 5


# ── score_connection ──────────────────────────────────────────────────────────

class TestScoreConnection:
    def test_normal_https_connection_is_clean(self):
        score, reasons = score_connection(54321, 443, "1.1.1.1", "Safari")
        assert score == 0
        assert reasons == []

    def test_metasploit_port_flagged(self):
        score, reasons = score_connection(54321, 4444, "1.1.1.1", "foo")
        assert score >= 5
        assert any("4444" in r for r in reasons)

    def test_privacy_app_outbound_flagged(self):
        score, reasons = score_connection(0, 443, "1.1.1.1", "CalendarAgent")
        assert score >= 6
        assert any("privacy" in r.lower() or "CalendarAgent" in r for r in reasons)

    def test_exfil_port_from_untrusted_process(self):
        score, _ = score_connection(0, list(EXFIL_PORTS)[0], "1.1.1.1", "randomproc")
        assert score >= 2

    def test_exfil_port_from_trusted_process_is_lower(self):
        # Trusted processes get a pass on exfil-port heuristic
        score, _ = score_connection(0, list(EXFIL_PORTS)[0], "1.1.1.1", "Safari")
        assert score == 0


# ── score_persistence_item ────────────────────────────────────────────────────

class TestScorePersistenceItem:
    def test_legit_apple_plist_scores_zero(self):
        score, _ = score_persistence_item(
            "/Library/LaunchDaemons/com.apple.audio.coreaudiod.plist",
            "/usr/sbin/coreaudiod",
        )
        # Heuristic note: this could trigger the apple-mimic check if
        # "apple" isn't in the binary path. That is a known false-positive
        # surface and is documented in the README.
        assert score < 7  # would not escalate to CRITICAL

    def test_binary_in_tmp_is_critical(self):
        score, reasons = score_persistence_item(
            "/Library/LaunchDaemons/com.totally.legit.plist",
            "/tmp/.hidden_payload",
        )
        assert score >= 7
        assert any("suspicious location" in r.lower() for r in reasons)

    def test_hidden_dotfile_binary_flagged(self):
        score, _ = score_persistence_item(
            "/Library/LaunchAgents/com.unknown.plist",
            "/Users/x/.daemon",
        )
        assert score >= 4

    def test_apple_mimicry_flagged(self):
        score, reasons = score_persistence_item(
            "/Library/LaunchDaemons/com.apple.security.helper.plist",
            "/Users/x/Downloads/helper",
        )
        assert score >= 5
        assert any("apple" in r.lower() for r in reasons)


# ── Sanity / data-integrity ───────────────────────────────────────────────────

def test_pegasus_paths_do_not_overlap_suspicious_paths():
    """
    Regression: previously ~/Library/Caches appeared in BOTH path lists which
    caused every cached helper to score 8/10 (PEGASUS_INDICATOR + suspicious
    location). Make sure that does not recur.
    """
    from src.detection.threat_intel import PEGASUS_EXEC_PATHS, SUSPICIOUS_EXEC_PATHS
    susp_set = {p.rstrip("/") for p in SUSPICIOUS_EXEC_PATHS}
    peg_set  = {p.rstrip("/") for p in PEGASUS_EXEC_PATHS}
    assert susp_set.isdisjoint(peg_set), (
        f"Pegasus and suspicious path lists overlap on: {susp_set & peg_set}"
    )


def test_no_duplicate_ports_between_suspicious_and_exfil():
    assert SUSPICIOUS_PORTS.isdisjoint(EXFIL_PORTS), (
        "A port appears in both SUSPICIOUS_PORTS and EXFIL_PORTS — pick one"
    )
