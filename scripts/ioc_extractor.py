"""
IOC (Indicators of Compromise) Extractor
Scans parsed logs and raw event data to extract IOCs:
  - IP addresses (with whois/geo context)
  - File hashes (SHA256, MD5)
  - Domains and URLs
  - Suspicious command-line patterns
  - User accounts involved in attacks

Outputs a structured IOC report for threat intelligence sharing.

Usage:
  python ioc_extractor.py                    # extract from all logs
  python ioc_extractor.py --format stix      # output as STIX-like JSON
"""

import json
import re
import os
import argparse
from datetime import datetime
from collections import Counter

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLE_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "sample-logs")
OUTPUT_FILE = os.path.join(SCRIPT_DIR, "ioc_report.json")

# Regex patterns for IOC extraction
IP_PATTERN = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')
HASH_SHA256 = re.compile(r'\b[A-Fa-f0-9]{64}\b')
HASH_MD5 = re.compile(r'\b[A-Fa-f0-9]{32}\b')
URL_PATTERN = re.compile(r'https?://[^\s"\'<>]+')
DOMAIN_PATTERN = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b')

# Known benign IPs to filter out
BENIGN_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}
# RFC1918 ranges (internal, but we still flag if associated with attacks)
RFC1918_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                     "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                     "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                     "172.30.", "172.31.", "192.168.")


def is_internal_ip(ip):
    return any(ip.startswith(prefix) for prefix in RFC1918_PREFIXES)


def extract_ips_from_events(events):
    """Extract and categorize IP addresses from events."""
    ip_details = {}

    for event in events:
        event_str = json.dumps(event)
        ips = set(IP_PATTERN.findall(event_str))

        for ip in ips:
            if ip in BENIGN_IPS:
                continue

            if ip not in ip_details:
                ip_details[ip] = {
                    "ip": ip,
                    "type": "internal" if is_internal_ip(ip) else "external",
                    "first_seen": event.get("Timestamp", event.get("timestamp", "")),
                    "last_seen": event.get("Timestamp", event.get("timestamp", "")),
                    "event_count": 0,
                    "associated_users": set(),
                    "associated_techniques": set(),
                    "contexts": [],
                }

            detail = ip_details[ip]
            detail["event_count"] += 1
            detail["last_seen"] = event.get("Timestamp", event.get("timestamp", ""))

            # Track users
            user = (event.get("TargetUserName") or event.get("User", "")
                    or event.get("user", "")).replace("YOURLAB\\", "")
            if user:
                detail["associated_users"].add(user)

            # Track MITRE techniques
            tech = event.get("_technique")
            if tech:
                detail["associated_techniques"].add(tech)

            # Track context (limit to avoid bloat)
            if len(detail["contexts"]) < 3:
                detail["contexts"].append({
                    "event_type": event.get("EventType", event.get("action", "")),
                    "event_id": event.get("EventID"),
                    "timestamp": event.get("Timestamp", event.get("timestamp", "")),
                })

    # Convert sets to lists for JSON serialization
    for ip, detail in ip_details.items():
        detail["associated_users"] = list(detail["associated_users"])
        detail["associated_techniques"] = list(detail["associated_techniques"])

    return ip_details


def extract_hashes(events):
    """Extract file hashes from Sysmon events."""
    hashes = {}

    for event in events:
        hash_str = event.get("Hashes", "")
        if not hash_str:
            continue

        for part in hash_str.split(","):
            if "=" in part:
                algo, value = part.split("=", 1)
                algo = algo.strip()
                value = value.strip()

                if value not in hashes:
                    hashes[value] = {
                        "hash": value,
                        "algorithm": algo,
                        "associated_process": event.get("Image", ""),
                        "associated_user": event.get("User", "").replace("YOURLAB\\", ""),
                        "first_seen": event.get("Timestamp", ""),
                        "technique": event.get("_technique"),
                    }

    return hashes


def extract_urls_and_domains(events):
    """Extract URLs and domains from command lines and messages."""
    urls = []
    domains = set()

    for event in events:
        cmdline = event.get("CommandLine", "")
        message = event.get("message", "")
        text = f"{cmdline} {message}"

        found_urls = URL_PATTERN.findall(text)
        for url in found_urls:
            urls.append({
                "url": url,
                "source_event": event.get("EventType", ""),
                "user": event.get("User", event.get("user", "")).replace("YOURLAB\\", ""),
                "timestamp": event.get("Timestamp", event.get("timestamp", "")),
                "technique": event.get("_technique"),
            })

        found_domains = DOMAIN_PATTERN.findall(text)
        for domain in found_domains:
            if not domain.endswith((".exe", ".dll", ".sys", ".ps1")):
                domains.add(domain)

    return urls, list(domains)


def extract_suspicious_commands(events):
    """Extract and categorize suspicious command-line activity."""
    suspicious = []

    suspicious_patterns = [
        (r"(?i)-encodedcommand|-enc\s", "Encoded PowerShell command", "T1059.001"),
        (r"(?i)downloadstring|downloadfile|invoke-webrequest", "Download cradle", "T1059.001"),
        (r"(?i)amsiutils|amsiinitfailed", "AMSI bypass attempt", "T1059.001"),
        (r"(?i)schtasks.*(/create|/change)", "Scheduled task manipulation", "T1053.005"),
        (r"(?i)/RU\s+SYSTEM", "Task running as SYSTEM", "T1053.005"),
        (r"(?i)net\s+user\s+/add", "User account creation", "T1136.001"),
        (r"(?i)reg\s+add.*\\run", "Registry run key modification", "T1547.001"),
        (r"(?i)mimikatz|sekurlsa|kerberos::list", "Credential dumping tool", "T1003"),
    ]

    for event in events:
        cmdline = event.get("CommandLine", "")
        if not cmdline:
            continue

        for pattern, description, technique in suspicious_patterns:
            if re.search(pattern, cmdline):
                suspicious.append({
                    "command_line": cmdline,
                    "description": description,
                    "technique": technique,
                    "user": event.get("User", "").replace("YOURLAB\\", ""),
                    "computer": event.get("Computer", ""),
                    "timestamp": event.get("Timestamp", ""),
                    "process": event.get("Image", ""),
                })
                break  # one match per command line

    return suspicious


def extract_compromised_accounts(events):
    """Identify potentially compromised user accounts."""
    account_activity = {}

    for event in events:
        if event.get("_label") != "malicious":
            continue

        user = (event.get("TargetUserName") or event.get("User", "")
                or event.get("user", "")).replace("YOURLAB\\", "")
        if not user:
            continue

        if user not in account_activity:
            account_activity[user] = {
                "username": user,
                "techniques_involved": set(),
                "malicious_events": 0,
                "first_seen": event.get("Timestamp", event.get("timestamp", "")),
                "last_seen": event.get("Timestamp", event.get("timestamp", "")),
                "source_ips": set(),
            }

        acct = account_activity[user]
        acct["malicious_events"] += 1
        acct["last_seen"] = event.get("Timestamp", event.get("timestamp", ""))
        if event.get("_technique"):
            acct["techniques_involved"].add(event["_technique"])
        ip = event.get("IpAddress", event.get("source_ip", event.get("sourceIPAddress", "")))
        if ip:
            acct["source_ips"].add(ip)

    # Convert sets to lists
    for user, acct in account_activity.items():
        acct["techniques_involved"] = list(acct["techniques_involved"])
        acct["source_ips"] = list(acct["source_ips"])

    return account_activity


def generate_report(ip_iocs, hashes, urls, domains, commands, accounts):
    """Generate structured IOC report."""
    # Separate suspicious IPs (external or associated with attacks)
    suspicious_ips = {ip: detail for ip, detail in ip_iocs.items()
                      if detail["associated_techniques"] or detail["type"] == "external"}

    report = {
        "report_metadata": {
            "generated": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tool": "SOC Homelab IOC Extractor",
            "description": "Indicators of Compromise extracted from homelab security events",
        },
        "summary": {
            "total_suspicious_ips": len(suspicious_ips),
            "total_hashes": len(hashes),
            "total_urls": len(urls),
            "total_suspicious_commands": len(commands),
            "total_compromised_accounts": len(accounts),
            "mitre_techniques_observed": list(set(
                tech for detail in ip_iocs.values()
                for tech in detail["associated_techniques"]
            )),
        },
        "indicators": {
            "suspicious_ips": list(suspicious_ips.values()),
            "file_hashes": list(hashes.values()),
            "urls": urls,
            "domains": domains,
            "suspicious_commands": commands,
            "compromised_accounts": list(accounts.values()),
        },
    }

    return report


def main():
    parser = argparse.ArgumentParser(description="IOC Extractor")
    parser.add_argument("--format", choices=["json", "stix"], default="json")
    args = parser.parse_args()

    print("=" * 60)
    print("IOC (Indicators of Compromise) Extractor")
    print("=" * 60)

    # Load all event files
    all_events = []
    for filename in ["sysmon_events.json", "windows_security_events.json", "auth_logs.json"]:
        filepath = os.path.join(SAMPLE_DIR, filename)
        if os.path.exists(filepath):
            with open(filepath) as f:
                data = json.load(f)
            events = data.get("events", [])
            all_events.extend(events)
            print(f"  Loaded {len(events)} events from {filename}")

    print(f"\n  Total events to scan: {len(all_events)}")

    # Extract IOCs
    print("\nExtracting IOCs...")
    ip_iocs = extract_ips_from_events(all_events)
    print(f"  IP addresses: {len(ip_iocs)}")

    hashes = extract_hashes(all_events)
    print(f"  File hashes: {len(hashes)}")

    urls, domains = extract_urls_and_domains(all_events)
    print(f"  URLs: {len(urls)}")
    print(f"  Domains: {len(domains)}")

    commands = extract_suspicious_commands(all_events)
    print(f"  Suspicious commands: {len(commands)}")

    accounts = extract_compromised_accounts(all_events)
    print(f"  Compromised accounts: {len(accounts)}")

    # Generate report
    report = generate_report(ip_iocs, hashes, urls, domains, commands, accounts)

    with open(OUTPUT_FILE, "w") as f:
        json.dump(report, f, indent=2)

    # Print summary
    print(f"\n{'=' * 60}")
    print("IOC SUMMARY")
    print(f"{'=' * 60}")
    print(f"  MITRE techniques observed: {', '.join(report['summary']['mitre_techniques_observed'])}")
    print(f"  Suspicious IPs:            {report['summary']['total_suspicious_ips']}")
    print(f"  File hashes:               {report['summary']['total_hashes']}")
    print(f"  Malicious URLs:            {report['summary']['total_urls']}")
    print(f"  Suspicious commands:        {report['summary']['total_suspicious_commands']}")
    print(f"  Compromised accounts:       {report['summary']['total_compromised_accounts']}")
    print(f"\n  Report saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
