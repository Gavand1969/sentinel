"""
Core event types for Sentinel.
Every detection across all monitors produces a SecurityEvent.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    LOW      = 1   # informational — new process, normal variance
    MEDIUM   = 2   # worth watching — unusual port, elevated resource use
    HIGH     = 3   # likely malicious — known-bad pattern, persistence added
    CRITICAL = 4   # act now — Pegasus signature, rootkit indicator, data exfil pattern


class EventType:
    # Process
    NEW_PROCESS         = "new_process"
    SUSPICIOUS_PROCESS  = "suspicious_process"
    PROCESS_INJECTION   = "process_injection"
    # Network
    SUSPICIOUS_CONN     = "suspicious_connection"
    C2_BEACON           = "c2_beacon_pattern"
    BAD_PORT            = "known_bad_port"
    # File system
    FILE_CHANGED        = "file_integrity_violation"
    NEW_PERSISTENCE     = "new_persistence_item"
    SUSPICIOUS_FILE     = "suspicious_file_location"
    # System
    HIGH_CPU            = "high_cpu_usage"
    HIGH_MEMORY         = "high_memory_usage"
    PRIVILEGE_ESCALATION= "privilege_escalation"
    # ML
    ANOMALY             = "ml_anomaly_detected"
    # Spyware-specific
    PEGASUS_INDICATOR   = "pegasus_behavioral_indicator"
    CAMERA_MIC_ACCESS   = "camera_microphone_access"


@dataclass
class SecurityEvent:
    event_type:  str
    description: str
    severity:    Severity
    source:      str
    data:        dict[str, Any] = field(default_factory=dict)
    id:          str            = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp:   datetime       = field(default_factory=datetime.now)

    def to_dict(self) -> dict:
        return {
            "id":          self.id,
            "timestamp":   self.timestamp.isoformat(),
            "event_type":  self.event_type,
            "description": self.description,
            "severity":    int(self.severity),
            "severity_label": self.severity.name,
            "source":      self.source,
            "data":        self.data,
        }
