"""
Log Parser & Normalizer
Parses Windows Security Events, Sysmon events, and auth logs into
a unified format for cross-platform correlation and analysis.

Usage:
  python log_parser.py                          # parse all log files in sample-logs/
  python log_parser.py --input custom_logs.json # parse specific file
  python log_parser.py --format csv             # output as CSV
"""

import json
import csv
import os
import sys
import argparse
from datetime import datetime

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLE_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "sample-logs")
OUTPUT_DIR = SCRIPT_DIR


def normalize_windows_security(event):
    """Normalize Windows Security Event Log to unified format."""
    return {
        "timestamp": event.get("Timestamp", ""),
        "source_type": "windows_security",
        "event_id": event.get("EventID"),
        "event_type": event.get("EventType", ""),
        "computer": event.get("Computer", ""),
        "user": event.get("TargetUserName", ""),
        "domain": event.get("TargetDomainName", ""),
        "source_ip": event.get("IpAddress", ""),
        "logon_type": event.get("LogonType"),
        "status": event.get("Status", ""),
        "sub_status": event.get("SubStatus", ""),
        "failure_reason": event.get("FailureReason", ""),
        "process_name": "",
        "command_line": "",
        "dest_ip": "",
        "dest_port": "",
        "severity": classify_severity(event),
        "_label": event.get("_label", "normal"),
        "_technique": event.get("_technique"),
    }


def normalize_sysmon(event):
    """Normalize Sysmon event to unified format."""
    return {
        "timestamp": event.get("Timestamp", ""),
        "source_type": "sysmon",
        "event_id": event.get("EventID"),
        "event_type": event.get("EventType", ""),
        "computer": event.get("Computer", ""),
        "user": event.get("User", "").replace("YOURLAB\\", ""),
        "domain": "YOURLAB",
        "source_ip": event.get("SourceIp", ""),
        "logon_type": None,
        "status": "",
        "sub_status": "",
        "failure_reason": "",
        "process_name": event.get("Image", ""),
        "command_line": event.get("CommandLine", ""),
        "dest_ip": event.get("DestinationIp", ""),
        "dest_port": event.get("DestinationPort", ""),
        "severity": classify_severity(event),
        "_label": event.get("_label", "normal"),
        "_technique": event.get("_technique"),
    }


def normalize_auth_log(event):
    """Normalize Linux auth log to unified format."""
    return {
        "timestamp": event.get("timestamp", ""),
        "source_type": "linux_auth",
        "event_id": None,
        "event_type": event.get("action", ""),
        "computer": event.get("hostname", ""),
        "user": event.get("user", ""),
        "domain": "",
        "source_ip": event.get("source_ip", ""),
        "logon_type": None,
        "status": event.get("action", ""),
        "sub_status": "",
        "failure_reason": "" if event.get("action") == "accepted" else "Authentication failure",
        "process_name": event.get("service", ""),
        "command_line": "",
        "dest_ip": "",
        "dest_port": "",
        "severity": "LOW" if event.get("action") == "accepted" else "MEDIUM",
        "_label": event.get("_label", "normal"),
        "_technique": event.get("_technique"),
    }


def classify_severity(event):
    """Assign severity based on event characteristics."""
    eid = event.get("EventID")
    cmd = event.get("CommandLine", "")

    # Critical indicators
    if eid == 4625:
        return "MEDIUM"
    if eid == 4698:
        return "HIGH"
    if "encodedcommand" in cmd.lower() or "-enc " in cmd.lower():
        return "CRITICAL"
    if "amsiutils" in cmd.lower():
        return "CRITICAL"
    if "downloadstring" in cmd.lower():
        return "HIGH"
    if eid == 1 and "schtasks.exe" in event.get("Image", "").lower():
        return "HIGH"
    if event.get("LogonType") == 10:
        return "MEDIUM"

    return "LOW"


def parse_all_logs():
    """Parse all sample log files and produce unified output."""
    all_events = []

    # Windows Security Events
    winevt_path = os.path.join(SAMPLE_DIR, "windows_security_events.json")
    if os.path.exists(winevt_path):
        with open(winevt_path) as f:
            data = json.load(f)
        for event in data.get("events", []):
            all_events.append(normalize_windows_security(event))
        print(f"  Parsed {len(data.get('events', []))} Windows Security events")

    # Sysmon Events
    sysmon_path = os.path.join(SAMPLE_DIR, "sysmon_events.json")
    if os.path.exists(sysmon_path):
        with open(sysmon_path) as f:
            data = json.load(f)
        for event in data.get("events", []):
            all_events.append(normalize_sysmon(event))
        print(f"  Parsed {len(data.get('events', []))} Sysmon events")

    # Auth Logs
    auth_path = os.path.join(SAMPLE_DIR, "auth_logs.json")
    if os.path.exists(auth_path):
        with open(auth_path) as f:
            data = json.load(f)
        for event in data.get("events", []):
            all_events.append(normalize_auth_log(event))
        print(f"  Parsed {len(data.get('events', []))} auth log events")

    # Sort by timestamp
    all_events.sort(key=lambda e: e["timestamp"])

    return all_events


def output_json(events, filepath):
    with open(filepath, "w") as f:
        json.dump({"normalized_events": events, "count": len(events)}, f, indent=2)


def output_csv(events, filepath):
    if not events:
        return
    fields = events[0].keys()
    with open(filepath, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(events)


def main():
    parser = argparse.ArgumentParser(description="Log Parser & Normalizer")
    parser.add_argument("--format", choices=["json", "csv"], default="json")
    args = parser.parse_args()

    print("=" * 60)
    print("Log Parser & Normalizer")
    print("=" * 60)
    print(f"\nParsing logs from: {SAMPLE_DIR}\n")

    events = parse_all_logs()

    # Stats
    by_source = {}
    by_severity = {}
    by_technique = {}
    for e in events:
        src = e["source_type"]
        sev = e["severity"]
        tech = e["_technique"]
        by_source[src] = by_source.get(src, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1
        if tech:
            by_technique[tech] = by_technique.get(tech, 0) + 1

    print(f"\nTotal normalized events: {len(events)}")
    print(f"\nBy source:")
    for src, count in by_source.items():
        print(f"  {src}: {count}")
    print(f"\nBy severity:")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        print(f"  {sev}: {by_severity.get(sev, 0)}")
    print(f"\nMalicious events by technique:")
    for tech, count in sorted(by_technique.items()):
        print(f"  {tech}: {count}")

    # Output
    if args.format == "csv":
        outpath = os.path.join(OUTPUT_DIR, "parsed_events.csv")
        output_csv(events, outpath)
    else:
        outpath = os.path.join(OUTPUT_DIR, "parsed_events.json")
        output_json(events, outpath)

    print(f"\nOutput saved to: {outpath}")


if __name__ == "__main__":
    main()
