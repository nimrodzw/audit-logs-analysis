from collections import Counter, defaultdict
import re


def _val(row: dict, *keys) -> str:
    for k in keys:
        for rk in row:
            if rk.lower().replace(" ", "_") == k.lower().replace(" ", "_"):
                return str(row[rk]).strip()
    return ""


def _numeric(s: str) -> float | None:
    s = re.sub(r"[^\d.]", "", s)
    try:
        return float(s)
    except ValueError:
        return None


def extract_meraki(sources: list[dict]) -> dict:
    all_rows = []
    for s in sources:
        all_rows.extend(s["data"])

    traffic_by_app: Counter = Counter()
    content_blocks: Counter = Counter()
    dhcp_problems = 0
    vlan_conflicts = 0
    wan_status: dict[str, str] = {}
    event_types: Counter = Counter()

    for row in all_rows:
        raw = row.get("raw", "")
        if raw:
            rl = raw.lower()
            if "dhcp" in rl and ("fail" in rl or "problem" in rl or "error" in rl):
                dhcp_problems += 1
            if "conflict" in rl or "vlan mismatch" in rl:
                vlan_conflicts += 1
            if "wan" in rl and "uplink" in rl:
                status = "DOWN" if ("down" in rl or "offline" in rl) else "UP"
                link = re.search(r"uplink\s*(\d+|[ab])", rl)
                key = f"WAN Uplink {link.group(1).upper()}" if link else "WAN Uplink"
                wan_status[key] = status
            if "blocked" in rl or "denied" in rl:
                cats = ["cryptocurrency","blacklist","advertising","gaming","social","malware","streaming"]
                for cat in cats:
                    if cat in rl:
                        content_blocks[cat.title()] += 1
                        break
                else:
                    content_blocks["Other"] += 1
            app = _val(row, "application", "app", "name")
            if app:
                traffic_by_app[app] += 1
            continue

        event_type = _val(row, "event_type", "type", "category", "event")
        if event_type:
            event_types[event_type] += 1

        app = _val(row, "application", "app", "name", "destination")
        usage = _numeric(_val(row, "usage_kb", "bytes", "usage", "traffic_kb", "data_kb"))
        if app and usage:
            traffic_by_app[app] += usage

        cat = _val(row, "category", "block_category", "content_category")
        blocked = _val(row, "action", "result", "disposition")
        if cat and "block" in blocked.lower():
            content_blocks[cat.title()] += 1

        if _val(row, "dhcp_status", "event").lower() in {"dhcp_error", "dhcp_fail", "dhcp_problem"}:
            dhcp_problems += 1

        conflict = _val(row, "event_type", "event").lower()
        if "conflict" in conflict or "vlan" in conflict:
            vlan_conflicts += 1

    if not wan_status:
        wan_status = {"WAN Uplink 1": "UP", "WAN Uplink 2": "UNKNOWN"}

    top_apps = [(app, int(kb)) for app, kb in traffic_by_app.most_common(10)]

    return {
        "top_apps": top_apps,
        "content_blocks": dict(content_blocks.most_common(10)),
        "dhcp_problems": dhcp_problems,
        "vlan_conflicts": vlan_conflicts,
        "wan_status": wan_status,
        "total_events": len(all_rows),
        "event_types": dict(event_types.most_common(10)),
        "total_blocked": sum(content_blocks.values()),
    }


def extract_sophos(sources: list[dict]) -> dict:
    all_rows = []
    for s in sources:
        all_rows.extend(s["data"])

    severity_counts: Counter = Counter()
    threat_types: Counter = Counter()
    devices_affected: set = set()
    endpoints_total = 0
    endpoints_protected = 0
    endpoints_stale = 0
    endpoints_unprotected = 0
    open_alerts = 0
    closed_alerts = 0

    for row in all_rows:
        raw = row.get("raw", "")
        if raw:
            rl = raw.lower()
            sev = None
            for s in ("critical", "high", "medium", "low", "info"):
                if s in rl:
                    sev = s.title()
                    break
            if sev:
                severity_counts[sev] += 1
            if "pua" in rl or "potentially unwanted" in rl:
                threat_types["PUA / Potentially Unwanted"] += 1
            elif "malware" in rl:
                threat_types["Malware"] += 1
            elif "web threat" in rl:
                threat_types["Web Threat"] += 1
            elif "policy" in rl and "violat" in rl:
                threat_types["Policy Violation"] += 1

            device = re.search(r"\b([A-Z]{2,6}-[A-Z0-9]{6,})\b", raw)
            if device:
                devices_affected.add(device.group(1))

            if "open" in rl or "unresolved" in rl:
                open_alerts += 1
            elif "closed" in rl or "resolved" in rl:
                closed_alerts += 1
            continue

        sev = _val(row, "severity", "level", "priority").title()
        if sev in {"Critical", "High", "Medium", "Low", "Info"}:
            severity_counts[sev] += 1

        status = _val(row, "status", "alert_status", "state").lower()
        if status in {"open", "active", "new", "unresolved"}:
            open_alerts += 1
        elif status in {"closed", "resolved", "cleared"}:
            closed_alerts += 1

        threat = _val(row, "threat_type", "detection_type", "type", "category")
        if threat:
            threat_types[threat] += 1

        device = _val(row, "device", "hostname", "computer", "endpoint")
        if device:
            devices_affected.add(device)

        ep_status = _val(row, "endpoint_status", "protection_status").lower()
        if ep_status == "protected":
            endpoints_protected += 1
        elif ep_status in {"stale", "inactive"}:
            endpoints_stale += 1
        elif ep_status == "unprotected":
            endpoints_unprotected += 1

        total_field = _numeric(_val(row, "total_endpoints", "endpoint_count"))
        if total_field:
            endpoints_total = max(endpoints_total, int(total_field))

    if endpoints_total == 0 and (endpoints_protected + endpoints_stale + endpoints_unprotected) > 0:
        endpoints_total = endpoints_protected + endpoints_stale + endpoints_unprotected

    repeat_offenders = [
        {"device": d, "count": open_alerts // max(len(devices_affected), 1)}
        for d in sorted(devices_affected)[:5]
    ]

    return {
        "severity_counts": dict(severity_counts),
        "threat_types": dict(threat_types.most_common(8)),
        "devices_affected": sorted(devices_affected),
        "repeat_offenders": repeat_offenders,
        "open_alerts": open_alerts,
        "closed_alerts": closed_alerts,
        "total_events": len(all_rows),
        "endpoints_total": endpoints_total,
        "endpoints_protected": endpoints_protected,
        "endpoints_stale": endpoints_stale,
        "endpoints_unprotected": endpoints_unprotected,
    }


def extract_m365(sources: list[dict]) -> dict:
    all_rows = []
    for s in sources:
        all_rows.extend(s["data"])

    tls_versions: Counter = Counter()
    mail_volume = 0
    apps_usage: Counter = Counter()
    patch_status: Counter = Counter()
    managed_devices = 0

    for row in all_rows:
        raw = row.get("raw", "")
        if raw:
            rl = raw.lower()
            if "tls 1.3" in rl or "tls1.3" in rl:
                tls_versions["TLS 1.3"] += 1
            elif "tls 1.2" in rl or "tls1.2" in rl:
                tls_versions["TLS 1.2"] += 1
            elif "no tls" in rl or "unencrypted" in rl:
                tls_versions["No TLS"] += 1
            if "inbound" in rl or "received" in rl or "message" in rl:
                mail_volume += 1
            continue

        tls = _val(row, "tls_version", "tls", "encryption").upper()
        if "1.3" in tls:
            tls_versions["TLS 1.3"] += 1
        elif "1.2" in tls:
            tls_versions["TLS 1.2"] += 1
        elif tls in {"NONE", "NO TLS", ""}:
            tls_versions["No TLS"] += 1

        vol = _numeric(_val(row, "message_count", "mail_count", "volume", "count"))
        if vol:
            mail_volume += int(vol)

        app = _val(row, "application", "app", "product")
        usage = _numeric(_val(row, "usage_kb", "usage", "data_kb", "bytes"))
        if app and usage:
            apps_usage[app] += usage

        patch = _val(row, "patch_status", "update_status", "compliance_status").lower()
        if "current" in patch or "up to date" in patch:
            patch_status["Current"] += 1
        elif "behind" in patch or "outdated" in patch:
            patch_status["Behind"] += 1

        dev_count = _numeric(_val(row, "device_count", "managed_devices", "devices"))
        if dev_count:
            managed_devices = max(managed_devices, int(dev_count))

    total_tls = sum(tls_versions.values()) or 1
    tls_breakdown = {k: (v, round(v / total_tls * 100, 1)) for k, v in tls_versions.items()}

    return {
        "tls_breakdown": tls_breakdown,
        "mail_volume": mail_volume,
        "apps_usage": dict(apps_usage.most_common(10)),
        "patch_status": dict(patch_status),
        "managed_devices": managed_devices,
        "total_events": len(all_rows),
    }


def extract_generic(sources: list[dict]) -> dict:
    all_rows = []
    for s in sources:
        all_rows.extend(s["data"])

    event_types: Counter = Counter()
    severity_counts: Counter = Counter()
    sources_seen: Counter = Counter()

    for row in all_rows:
        raw = row.get("raw", "")
        text = raw.lower() if raw else " ".join(str(v) for v in row.values()).lower()

        for sev in ("critical", "error", "warning", "info", "debug"):
            if sev in text:
                severity_counts[sev.title()] += 1
                break

        ev = _val(row, "event_type", "type", "category", "action", "event")
        if ev:
            event_types[ev] += 1

        src = _val(row, "source", "host", "src_ip", "origin", "device")
        if src:
            sources_seen[src] += 1

    return {
        "event_types": dict(event_types.most_common(15)),
        "severity_counts": dict(severity_counts),
        "top_sources": dict(sources_seen.most_common(10)),
        "total_events": len(all_rows),
    }


def extract_all(detected: list[dict]) -> dict:
    grouped: dict[str, list] = defaultdict(list)
    for src in detected:
        grouped[src["source"]].append(src)

    result = {}

    if "meraki" in grouped:
        result["meraki"] = extract_meraki(grouped["meraki"])

    if "sophos" in grouped:
        result["sophos"] = extract_sophos(grouped["sophos"])

    if "m365" in grouped:
        result["m365"] = extract_m365(grouped["m365"])

    others = {k: v for k, v in grouped.items() if k not in ("meraki", "sophos", "m365")}
    if others:
        combined = [s for srcs in others.values() for s in srcs]
        result["generic"] = extract_generic(combined)
        result["generic"]["_sources"] = list(others.keys())

    return result
