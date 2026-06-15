from pathlib import Path
import csv
import json

SUPPORTED_EXTENSIONS = {".csv", ".log", ".json", ".txt", ".xlsx", ".xml", ".syslog", ".tsv"}

SOURCE_SIGNALS = {
    "meraki": [
        "meraki", "mx250", "mx84", "cisco", "ssid", "vlan", "dhcp",
        "client_mac", "content_filtering", "wan", "uplink", "appliance",
    ],
    "sophos": [
        "sophos", "endpoint", "pua", "malware", "threat", "detection",
        "sophos_central", "av", "intercept", "ips_alert",
    ],
    "m365": [
        "microsoft", "exchange", "office365", "m365", "sharepoint",
        "onedrive", "teams", "tls", "inbound_mail", "mail_flow",
        "azure_ad", "entra",
    ],
    "activedirectory": [
        "active_directory", "activedirectory", "ad_", "ldap", "domain_controller",
        "group_policy", "gpo", "kerberos", "ntlm", "logon",
    ],
    "syslog": [
        "syslog", "kern.", "auth.", "daemon.", "facility",
    ],
    "firewall": [
        "firewall", "iptables", "pfsense", "fortigate", "checkpoint",
        "permit", "deny", "inbound", "outbound", "src_ip", "dst_ip",
    ],
}


def _sniff_source(path: Path) -> str:
    name_lower = path.stem.lower()

    for source, signals in SOURCE_SIGNALS.items():
        if any(s in name_lower for s in signals):
            return source

    try:
        if path.suffix in {".csv", ".tsv", ".log", ".txt", ".syslog"}:
            sep = "\t" if path.suffix == ".tsv" else ","
            with open(path, newline="", encoding="utf-8", errors="ignore") as f:
                sample = f.read(4096).lower()
            for source, signals in SOURCE_SIGNALS.items():
                hits = sum(1 for s in signals if s in sample)
                if hits >= 2:
                    return source

        elif path.suffix == ".json":
            with open(path, encoding="utf-8", errors="ignore") as f:
                sample = f.read(4096).lower()
            for source, signals in SOURCE_SIGNALS.items():
                hits = sum(1 for s in signals if s in sample)
                if hits >= 2:
                    return source

    except Exception:
        pass

    return "generic"


def _read_rows(path: Path) -> list[dict]:
    try:
        if path.suffix in {".csv", ".tsv"}:
            sep = "\t" if path.suffix == ".tsv" else ","
            with open(path, newline="", encoding="utf-8", errors="ignore") as f:
                reader = csv.DictReader(f, delimiter=sep)
                return [row for row in reader]

        if path.suffix in {".log", ".txt", ".syslog"}:
            with open(path, encoding="utf-8", errors="ignore") as f:
                lines = [l.rstrip() for l in f if l.strip()]
            return [{"raw": line} for line in lines]

        if path.suffix == ".json":
            with open(path, encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
            if isinstance(data, list):
                return data if data and isinstance(data[0], dict) else [{"value": str(v)} for v in data]
            if isinstance(data, dict):
                for v in data.values():
                    if isinstance(v, list) and v and isinstance(v[0], dict):
                        return v
                return [data]

    except Exception:
        pass

    return []


def detect_logs(directory: Path) -> list[dict]:
    found = []
    for path in sorted(directory.iterdir()):
        if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        if path.stem.startswith(("ICT_Dashboard", "~$")):
            continue

        source = _sniff_source(path)
        rows = _read_rows(path)

        found.append({
            "file": path,
            "source": source,
            "rows": len(rows),
            "data": rows,
            "ext": path.suffix.lower(),
        })

    return found
