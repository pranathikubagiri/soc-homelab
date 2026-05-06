"""
Alert Enrichment Script
Takes IOC report output and enriches IPs/hashes with threat intelligence
from VirusTotal and AbuseIPDB APIs.

Usage:
  python alert_enrichment.py                              # enrich all IOCs
  python alert_enrichment.py --vt-key YOUR_VT_API_KEY     # with VirusTotal
  python alert_enrichment.py --abuse-key YOUR_ABUSE_KEY   # with AbuseIPDB
  python alert_enrichment.py --demo                       # demo mode (no API keys)
"""

import json
import os
import sys
import time
import argparse
from datetime import datetime

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
IOC_FILE = os.path.join(SCRIPT_DIR, "ioc_report.json")
OUTPUT_FILE = os.path.join(SCRIPT_DIR, "enriched_alerts.json")


# ── VirusTotal Enrichment ───────────────────────────────────────────

def enrich_ip_virustotal(ip, api_key):
    """Query VirusTotal for IP reputation."""
    try:
        import urllib.request
        import urllib.error

        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        req = urllib.request.Request(url, headers={"x-apikey": api_key})

        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "source": "VirusTotal",
            "malicious_detections": stats.get("malicious", 0),
            "suspicious_detections": stats.get("suspicious", 0),
            "harmless_detections": stats.get("harmless", 0),
            "total_engines": sum(stats.values()),
            "reputation_score": data.get("data", {}).get("attributes", {}).get("reputation", 0),
            "country": data.get("data", {}).get("attributes", {}).get("country", "unknown"),
            "as_owner": data.get("data", {}).get("attributes", {}).get("as_owner", "unknown"),
        }
    except Exception as e:
        return {"source": "VirusTotal", "error": str(e)}


def enrich_hash_virustotal(file_hash, api_key):
    """Query VirusTotal for file hash reputation."""
    try:
        import urllib.request

        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        req = urllib.request.Request(url, headers={"x-apikey": api_key})

        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        attrs = data.get("data", {}).get("attributes", {})
        return {
            "source": "VirusTotal",
            "malicious_detections": stats.get("malicious", 0),
            "total_engines": sum(stats.values()),
            "file_type": attrs.get("type_description", "unknown"),
            "file_name": attrs.get("meaningful_name", "unknown"),
            "first_submission": attrs.get("first_submission_date", ""),
        }
    except Exception as e:
        return {"source": "VirusTotal", "error": str(e)}


# ── AbuseIPDB Enrichment ───────────────────────────────────────────

def enrich_ip_abuseipdb(ip, api_key):
    """Query AbuseIPDB for IP abuse history."""
    try:
        import urllib.request
        import urllib.parse

        url = f"https://api.abuseipdb.com/api/v2/check?{urllib.parse.urlencode({'ipAddress': ip, 'maxAgeInDays': 90})}"
        req = urllib.request.Request(url, headers={
            "Key": api_key,
            "Accept": "application/json",
        })

        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())

        report = data.get("data", {})
        return {
            "source": "AbuseIPDB",
            "abuse_confidence_score": report.get("abuseConfidenceScore", 0),
            "total_reports": report.get("totalReports", 0),
            "country": report.get("countryCode", "unknown"),
            "isp": report.get("isp", "unknown"),
            "domain": report.get("domain", ""),
            "is_tor": report.get("isTor", False),
        }
    except Exception as e:
        return {"source": "AbuseIPDB", "error": str(e)}


# ── Demo Mode (simulated enrichment) ───────────────────────────────

DEMO_IP_DATA = {
    "external": {
        "source": "VirusTotal (DEMO)",
        "malicious_detections": 12,
        "suspicious_detections": 3,
        "harmless_detections": 55,
        "total_engines": 70,
        "reputation_score": -15,
        "country": "RU",
        "as_owner": "Demo Hosting LLC",
        "abuse_confidence_score": 87,
        "total_reports": 234,
        "is_tor": False,
        "risk_level": "HIGH",
    },
    "internal_malicious": {
        "source": "Internal Analysis (DEMO)",
        "note": "Internal IP associated with attack activity",
        "risk_level": "MEDIUM",
        "recommendation": "Investigate host for compromise indicators",
    },
    "internal_clean": {
        "source": "Internal Analysis (DEMO)",
        "note": "Normal internal traffic",
        "risk_level": "LOW",
    },
}


def demo_enrich_ip(ip, associated_techniques):
    """Simulated enrichment for demo mode."""
    if not ip.startswith(("10.", "192.168.", "172.")):
        return DEMO_IP_DATA["external"]
    elif associated_techniques:
        return DEMO_IP_DATA["internal_malicious"]
    else:
        return DEMO_IP_DATA["internal_clean"]


# ── Main Enrichment Pipeline ───────────────────────────────────────

def enrich_iocs(ioc_report, vt_key=None, abuse_key=None, demo=False):
    """Enrich all IOCs with threat intelligence."""
    enriched = {
        "enrichment_metadata": {
            "timestamp": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sources": [],
            "mode": "demo" if demo else "live",
        },
        "enriched_ips": [],
        "enriched_hashes": [],
        "risk_summary": {
            "critical_ips": [],
            "high_risk_ips": [],
            "compromised_accounts": [],
        },
    }

    if demo:
        enriched["enrichment_metadata"]["sources"].append("Demo (simulated)")
    if vt_key:
        enriched["enrichment_metadata"]["sources"].append("VirusTotal")
    if abuse_key:
        enriched["enrichment_metadata"]["sources"].append("AbuseIPDB")

    # Enrich IPs
    suspicious_ips = ioc_report.get("indicators", {}).get("suspicious_ips", [])
    print(f"\n  Enriching {len(suspicious_ips)} suspicious IPs...")

    for ip_data in suspicious_ips:
        ip = ip_data["ip"]
        enrichment = {"ip": ip, "original_data": ip_data, "threat_intel": []}

        if demo:
            result = demo_enrich_ip(ip, ip_data.get("associated_techniques", []))
            enrichment["threat_intel"].append(result)
            enrichment["risk_level"] = result.get("risk_level", "UNKNOWN")
        else:
            if vt_key:
                vt_result = enrich_ip_virustotal(ip, vt_key)
                enrichment["threat_intel"].append(vt_result)
                time.sleep(15)  # VT free tier: 4 requests/min

            if abuse_key:
                abuse_result = enrich_ip_abuseipdb(ip, abuse_key)
                enrichment["threat_intel"].append(abuse_result)
                time.sleep(1)

            # Calculate risk level from enrichment data
            risk = "LOW"
            for intel in enrichment["threat_intel"]:
                if intel.get("malicious_detections", 0) >= 5:
                    risk = "CRITICAL"
                elif intel.get("abuse_confidence_score", 0) >= 50:
                    risk = "HIGH"
                elif intel.get("malicious_detections", 0) >= 1:
                    risk = "MEDIUM"
            enrichment["risk_level"] = risk

        enriched["enriched_ips"].append(enrichment)
        print(f"    {ip} -> {enrichment['risk_level']}")

        # Track high-risk IPs
        if enrichment["risk_level"] == "CRITICAL":
            enriched["risk_summary"]["critical_ips"].append(ip)
        elif enrichment["risk_level"] == "HIGH":
            enriched["risk_summary"]["high_risk_ips"].append(ip)

    # Enrich hashes
    hashes = ioc_report.get("indicators", {}).get("file_hashes", [])
    if hashes and vt_key:
        print(f"\n  Enriching {len(hashes)} file hashes...")
        for hash_data in hashes[:5]:  # limit to avoid rate limits
            h = hash_data["hash"]
            result = enrich_hash_virustotal(h, vt_key)
            enriched["enriched_hashes"].append({
                "hash": h,
                "original_data": hash_data,
                "threat_intel": result,
            })
            time.sleep(15)

    # Add compromised accounts to summary
    accounts = ioc_report.get("indicators", {}).get("compromised_accounts", [])
    enriched["risk_summary"]["compromised_accounts"] = [
        a["username"] for a in accounts
    ]

    return enriched


def main():
    parser = argparse.ArgumentParser(description="Alert Enrichment with Threat Intelligence")
    parser.add_argument("--vt-key", help="VirusTotal API key")
    parser.add_argument("--abuse-key", help="AbuseIPDB API key")
    parser.add_argument("--demo", action="store_true", help="Run in demo mode (simulated enrichment)")
    args = parser.parse_args()

    print("=" * 60)
    print("Alert Enrichment Pipeline")
    print("=" * 60)

    if not os.path.exists(IOC_FILE):
        print(f"ERROR: IOC report not found at {IOC_FILE}")
        print("Run ioc_extractor.py first.")
        sys.exit(1)

    with open(IOC_FILE) as f:
        ioc_report = json.load(f)

    print(f"\n  Loaded IOC report: {ioc_report['summary']['total_suspicious_ips']} IPs, "
          f"{ioc_report['summary']['total_hashes']} hashes")

    if not args.vt_key and not args.abuse_key and not args.demo:
        print("\n  No API keys provided. Running in demo mode.")
        print("  For live enrichment, use: --vt-key KEY or --abuse-key KEY")
        args.demo = True

    enriched = enrich_iocs(ioc_report, args.vt_key, args.abuse_key, args.demo)

    with open(OUTPUT_FILE, "w") as f:
        json.dump(enriched, f, indent=2)

    # Print summary
    print(f"\n{'=' * 60}")
    print("ENRICHMENT SUMMARY")
    print(f"{'=' * 60}")
    print(f"  Mode:                {enriched['enrichment_metadata']['mode']}")
    print(f"  Sources:             {', '.join(enriched['enrichment_metadata']['sources'])}")
    print(f"  IPs enriched:        {len(enriched['enriched_ips'])}")
    print(f"  Hashes enriched:     {len(enriched['enriched_hashes'])}")
    print(f"  Critical IPs:        {len(enriched['risk_summary']['critical_ips'])}")
    print(f"  High-risk IPs:       {len(enriched['risk_summary']['high_risk_ips'])}")
    print(f"  Compromised accounts: {', '.join(enriched['risk_summary']['compromised_accounts'])}")
    print(f"\n  Report saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
