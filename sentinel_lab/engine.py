"""Small, deterministic detector for synthetic examples (not a Sentinel runtime)."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

THRESHOLD_SIGNIN = 5
THRESHOLD_WINDOWS = 5
THRESHOLD_PORTS = 15
ENCODED_RE = re.compile(r"(?i)(?:^|\s)[-/](?:enc|encodedcommand)\b")
REGISTRY_RUN_RE = re.compile(r"(?i)\\software\\microsoft\\windows\\currentversion\\run(?:once)?(?:\\|$)")

RULES = {
    "SENT-001": ("Entra failed sign-in burst", "Medium", "T1110"),
    "SENT-002": ("Repeated Windows authentication failures", "Medium", "T1110"),
    "SENT-003": ("PowerShell encoded command", "High", "T1059.001"),
    "SENT-004": ("Cloud directory role assignment", "High", "T1098"),
    "SENT-005": ("Registry Run key persistence", "Medium", "T1547.001"),
    "SENT-006": ("Multi-port network probing", "Medium", "T1046"),
}


def timestamp(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not result.tzinfo or result.utcoffset() is None:
        raise ValueError("Timestamp must include UTC offset")
    return result.astimezone(timezone.utc)


def load_events(path: str | Path) -> list[dict]:
    events = []
    for line_number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            if not isinstance(event, dict) or not event.get("table") or not event.get("ts"):
                raise ValueError("event requires table and ts")
            timestamp(event["ts"])
            events.append(event)
        except (ValueError, json.JSONDecodeError, TypeError) as exc:
            raise ValueError(f"Invalid event line {line_number}: {exc}") from exc
    return sorted(events, key=lambda e: timestamp(e["ts"]))


def bucket(ts: str, minutes: int) -> str:
    dt = timestamp(ts)
    rounded = dt.replace(minute=(dt.minute // minutes) * minutes, second=0, microsecond=0)
    return rounded.isoformat()


def alert(rule_id: str, when: str, entities: dict, evidence: dict) -> dict:
    title, severity, technique = RULES[rule_id]
    return {"rule_id": rule_id, "title": title, "severity": severity,
            "mitre_attack": technique, "timestamp_utc": when,
            "entities": entities, "evidence": evidence,
            "scope": "synthetic replay"}


def detect(events: list[dict]) -> list[dict]:
    """Evaluate six documented test rules against an in-memory event stream."""
    for e in events:
        timestamp(e["ts"])

    findings: list[dict] = []
    signins: dict[tuple, list[dict]] = defaultdict(list)
    logons: dict[tuple, list[dict]] = defaultdict(list)
    ports: dict[tuple, list[dict]] = defaultdict(list)

    for e in events:
        table = e["table"]
        ts = e["ts"]
        if table == "SigninLogs" and str(e.get("ResultType", "0")) != "0" and e.get("IPAddress"):
            signins[(e["IPAddress"], bucket(ts, 15))].append(e)
        elif table == "SecurityEvent" and str(e.get("EventID")) == "4625" and e.get("IpAddress") not in (None, "", "-"):
            logons[(e["IpAddress"], e.get("Computer", "unknown"), bucket(ts, 15))].append(e)
        elif table == "DeviceProcessEvents":
            name = str(e.get("FileName", "")).casefold()
            cmd = str(e.get("ProcessCommandLine", ""))
            if name in {"powershell.exe", "pwsh.exe"} and ENCODED_RE.search(cmd):
                findings.append(alert("SENT-003", ts,
                    {"device": e.get("DeviceName", "unknown")},
                    {"process_name": name, "command_flag": "EncodedCommand"}))
        elif table == "AuditLogs":
            operation = str(e.get("OperationName", "")).casefold()
            success = str(e.get("Result", "")).casefold() == "success"
            if "add member to role" in operation and success:
                findings.append(alert("SENT-004", ts,
                    {"activity": e.get("OperationName", "unknown")},
                    {"result": e.get("Result", "") }))
        elif table == "DeviceRegistryEvents":
            registry_key = str(e.get("RegistryKey", ""))
            action_type = str(e.get("ActionType", "")).casefold()
            if REGISTRY_RUN_RE.search(registry_key) and action_type in {"registryvalueset", "registrykeycreated"}:
                findings.append(alert("SENT-005", ts,
                    {"device": e.get("DeviceName", "unknown")},
                    {"registry_location": "Run/RunOnce", "action_type": e.get("ActionType", "")}))
        elif table == "CommonSecurityLog" and e.get("SourceIP") and e.get("DestinationIP"):
            try:
                port = int(e.get("DestinationPort", -1))
            except (TypeError, ValueError):
                continue
            if 1 <= port <= 65535:
                ports[(e["SourceIP"], e["DestinationIP"], bucket(ts, 10))].append(e)

    for (ip, t), chunk in sorted(signins.items()):
        if len(chunk) >= THRESHOLD_SIGNIN:
            findings.append(alert("SENT-001", t,
                {"ip_address": ip}, {"failures": len(chunk),
                "distinct_test_accounts": len({e.get("UserPrincipalName") for e in chunk})}))
    for (ip, host, t), chunk in sorted(logons.items()):
        if len(chunk) >= THRESHOLD_WINDOWS:
            findings.append(alert("SENT-002", t,
                {"source_ip": ip, "host": host}, {"failed_logons": len(chunk)}))
    for (source, destination, t), chunk in sorted(ports.items()):
        distinct = len({int(e["DestinationPort"]) for e in chunk})
        if distinct >= THRESHOLD_PORTS:
            findings.append(alert("SENT-006", t,
                {"source_ip": source, "destination_ip": destination},
                {"distinct_destination_ports": distinct}))

    return sorted(findings, key=lambda f: (f["rule_id"], f["timestamp_utc"]))


def summary(events: list[dict]) -> dict:
    findings = detect(events)
    return {"source": "SYNTHETIC EVENT REPLAY ONLY",
            "events_processed": len(events), "findings_total": len(findings),
            "rules_exercised": sorted({f["rule_id"] for f in findings}),
            "findings": findings,
            "note": "KQL was not executed in a connected Sentinel workspace."}
