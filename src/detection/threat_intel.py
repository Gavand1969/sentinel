"""
Threat intelligence — behavioral signatures and known indicators.

Sources:
  - Citizen Lab / Amnesty International public Pegasus research
  - MITRE ATT&CK macOS techniques
  - NSA/CISA public advisories
  - Known commercial spyware behavioral patterns (FinFisher, Candiru, Predator)

This module scores processes, connections, and files 0–10.
Score ≥ 4 → MEDIUM alert. ≥ 7 → HIGH. ≥ 9 → CRITICAL.

Note: For iPhone Pegasus detection, use Amnesty's MVT tool:
  pip install mvt && mvt-ios check-backup <path>
"""
from __future__ import annotations

import re
from pathlib import Path


# ── Suspicious TCP/UDP ports ──────────────────────────────────────────────────
# Known C2, RAT, and backdoor ports from public threat intel
SUSPICIOUS_PORTS: set[int] = {
    4444,   # Metasploit default
    1337,   # leet / generic backdoor
    31337,  # Back Orifice
    5554,   # Android ADB over network
    9999,   # common RAT
    6667,   # IRC (used for C2 botnets)
    6666,
    6668,
    8888,   # common reverse shell
    2222,   # alternate SSH (sometimes malicious)
    12345,  # NetBus RAT
    27374,  # SubSeven RAT
    65535,  # often used to evade filtering
    4899,   # Radmin
    1080,   # SOCKS proxy (used by malware)
}

# Ports Pegasus and commercial spyware commonly use for exfiltration
# (HTTPS on unusual ports to bypass firewall rules)
EXFIL_PORTS: set[int] = {8443, 8080, 9443, 4443, 2053, 2083, 2087, 2096}


# ── macOS persistence locations ───────────────────────────────────────────────
# Spyware MUST persist somewhere. These are the only real options on macOS.
PERSISTENCE_PATHS: list[Path] = [
    Path("/Library/LaunchDaemons"),
    Path("/Library/LaunchAgents"),
    Path.home() / "Library/LaunchAgents",
    Path("/Library/StartupItems"),
    Path("/System/Library/LaunchDaemons"),   # legitimate but worth watching
    Path.home() / "Library/Application Support/com.apple.TCC",
]

CRON_PATHS: list[Path] = [
    Path("/etc/crontab"),
    Path("/var/at/tabs"),
    Path.home() / ".ssh/authorized_keys",
]

# Sensitive files — changes here are high-severity
INTEGRITY_FILES: list[Path] = [
    Path("/etc/hosts"),
    Path("/etc/passwd"),
    Path("/etc/sudoers"),
    Path.home() / ".ssh/authorized_keys",
    Path.home() / ".bashrc",
    Path.home() / ".zshrc",
    Path.home() / ".profile",
]


# ── Suspicious process name patterns ─────────────────────────────────────────
# Pegasus and commercial spyware disguise themselves as system processes.
# These patterns (regex) flag names that look like system processes but aren't.
SUSPICIOUS_NAME_PATTERNS: list[re.Pattern] = [
    re.compile(r"(crypto|miner|xmrig|monero)", re.I),
    re.compile(r"(keylog|keystroke)", re.I),
    re.compile(r"(backdoor|rootkit|exploit|shellcode)", re.I),
    re.compile(r"(netcat|ncat|socat|nc\.traditional)", re.I),
    re.compile(r"^(sh|bash|zsh|python\d?|perl|ruby)\s+-[ci]", re.I),  # shell with cmd injection flags
    re.compile(r"(pegasus|finspy|finfisher|predator|candiru)", re.I),  # known spyware names
    re.compile(r"bpftrace|dtrace.*-c", re.I),   # kernel tracing (often used by spyware for persistence probing)
]

# Processes that should NEVER be making outbound network connections
SHOULD_NOT_HAVE_NETWORK: set[str] = {
    "AddressBookManager",
    "contacts",
    "CalendarAgent",
    "remindd",
    "NotificationCenter",
}

# Trusted Apple system processes — reduces false positives
TRUSTED_PROCESSES: set[str] = {
    "kernel_task", "launchd", "logd", "notifyd", "cfprefsd",
    "distnoted", "UserEventAgent", "SystemUIServer", "Finder",
    "WindowServer", "loginwindow", "coreaudiod", "airportd",
    "mDNSResponder", "configd", "symptomsd", "rapportd",
    "trustd", "securityd", "secd", "sharingd", "bluetoothd",
    "locationd", "timed", "watchdogd", "powerd", "hidd",
    "com.apple.WebKit", "Safari", "Google Chrome", "firefox",
    "Python", "python3", "uvicorn",   # sentinel itself
}


# ── Suspicious file locations ─────────────────────────────────────────────────
# Spyware on macOS often drops files here
SUSPICIOUS_EXEC_PATHS: list[str] = [
    "/tmp/",
    "/var/tmp/",
    "/private/tmp/",
    "/var/folders/",          # macOS temp sandbox — legit apps use it but so does malware
    str(Path.home() / "Library/Caches"),
    str(Path.home() / "Library/Containers"),
    str(Path.home() / ".local/share"),
]

# Pegasus-specific: paths that are strongly suspicious if seen on macOS.
# We deliberately exclude generic caches/containers here — those are in
# SUSPICIOUS_EXEC_PATHS at a lower score. Stacking both produced too many
# false positives for legitimately cached helper binaries.
PEGASUS_EXEC_PATHS: list[str] = [
    "/private/var/mobile/",         # iOS path — if seen on macOS, serious problem
    str(Path.home() / "Library/Application Support/.hidden"),
    "/private/tmp/.",               # hidden dotfile executables in tmp
]


# ── Behavioral scoring ────────────────────────────────────────────────────────

def score_process(name: str, exe_path: str, connections: list[dict]) -> tuple[int, list[str]]:
    """
    Score a process 0–10 for suspiciousness.
    Returns (score, reasons).
    """
    score   = 0
    reasons = []

    # Running from suspicious location
    for path in SUSPICIOUS_EXEC_PATHS:
        if exe_path.startswith(path):
            score += 3
            reasons.append(f"Running from suspicious location: {exe_path}")
            break

    for path in PEGASUS_EXEC_PATHS:
        if exe_path.startswith(path):
            score += 5
            reasons.append(f"PEGASUS-PATTERN: executable in spyware drop location: {exe_path}")
            break

    # Suspicious name
    for pattern in SUSPICIOUS_NAME_PATTERNS:
        if pattern.search(name):
            score += 4
            reasons.append(f"Suspicious process name matches pattern: {pattern.pattern}")
            break

    # Trusted process making suspicious connections
    if name in SHOULD_NOT_HAVE_NETWORK and connections:
        score += 5
        reasons.append(f"{name} is making network connections — it should not")

    # Connections to suspicious ports
    for conn in connections:
        port = conn.get("rport", 0)
        if port in SUSPICIOUS_PORTS:
            score += 4
            reasons.append(f"Connection to known-bad port {port}")
        elif port in EXFIL_PORTS:
            score += 2
            reasons.append(f"Connection to common exfil port {port}")

    return min(score, 10), reasons


def score_connection(lport: int, rport: int, raddr: str, process_name: str) -> tuple[int, list[str]]:
    """Score a network connection 0–10."""
    score   = 0
    reasons = []

    if rport in SUSPICIOUS_PORTS:
        score += 5
        reasons.append(f"Known-bad destination port {rport}")

    if rport in EXFIL_PORTS and process_name not in TRUSTED_PROCESSES:
        score += 2
        reasons.append(f"Untrusted process using common exfil port {rport}")

    # Connections to private RFC1918 addresses are usually fine
    # Connections to unusual public IPs from address-book apps are suspicious
    if process_name in SHOULD_NOT_HAVE_NETWORK:
        score += 6
        reasons.append(f"Privacy-sensitive process {process_name} making outbound connection")

    return min(score, 10), reasons


def score_persistence_item(plist_path: str, binary_path: str) -> tuple[int, list[str]]:
    """Score a launch daemon/agent item 0–10."""
    score   = 0
    reasons = []

    for path in SUSPICIOUS_EXEC_PATHS:
        if binary_path.startswith(path):
            score += 6
            reasons.append(f"Persistence binary in suspicious location: {binary_path}")
            break

    # Hidden binary (starts with dot)
    binary_name = Path(binary_path).name
    if binary_name.startswith("."):
        score += 4
        reasons.append(f"Persistence binary is hidden file: {binary_name}")

    # Plist name mimicking system service
    plist_name = Path(plist_path).stem
    if re.match(r"^com\.apple\.", plist_name) and "apple" not in binary_path.lower():
        score += 5
        reasons.append(f"Plist pretends to be Apple service but binary is not Apple: {plist_name}")

    return min(score, 10), reasons
