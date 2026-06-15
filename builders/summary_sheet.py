from .style import (
    NAVY, BLUE, COBALT, GREEN, AMBER, RED, LGREY, MGREY, WHITE, OFFWHT,
    hide_gridlines, freeze, set_widths, section_title, subtitle,
    kpi_tile, header, write, color_tag, row_bg,
)


def build_summary(wb, all_data: dict, detected: list, period: str):
    ws = wb.active
    ws.title = "Summary"
    hide_gridlines(ws)
    ws.sheet_properties.tabColor = NAVY

    write(ws, 1, 1, f"ICT Log Analysis - Executive Summary", bold=True, color=NAVY, sz=16, border=False)
    subtitle(ws, 2, 1, f"Period: {period}  |  Generated from {len(detected)} log file(s)  |  KPMG Advisory Services")

    section_title(ws, 4, 1, "Files Analysed")
    header(ws, 5, ["File", "Source Type", "Records", "Sheets Generated"])
    sheet_map = {
        "meraki": "Meraki - Network Traffic, Content Filtering, Network Health",
        "sophos": "Sophos - Endpoint Coverage, Alert Backlog",
        "m365": "M365 - Email & Compliance",
        "activedirectory": "Other Logs",
        "firewall": "Other Logs",
        "syslog": "Other Logs",
        "generic": "Other Logs",
    }
    for r, src in enumerate(detected, 6):
        bg = row_bg(r)
        write(ws, r, 1, src["file"].name, bold=True, bg=bg)
        color_tag(ws, r, 2, src["source"].upper(),
                  {s.upper(): c for s, c in [("MERAKI", NAVY), ("SOPHOS", RED), ("M365", BLUE),
                                              ("ACTIVEDIRECTORY", COBALT), ("FIREWALL", AMBER),
                                              ("SYSLOG", MGREY), ("GENERIC", MGREY)]})
        write(ws, r, 3, src["rows"], align="center", bg=bg)
        write(ws, r, 4, sheet_map.get(src["source"], "Other Logs"), bg=bg)

    finding_start = 7 + len(detected)
    section_title(ws, finding_start, 1, "Key Findings")
    header(ws, finding_start + 1, ["Area", "Finding", "Severity", "Action"])

    findings = []

    meraki = all_data.get("meraki", {})
    if meraki:
        if meraki.get("dhcp_problems", 0) > 0:
            findings.append(("Network", f"{meraki['dhcp_problems']} DHCP client address failures detected", "High",
                              "Review DHCP scope and lease settings"))
        if meraki.get("vlan_conflicts", 0) > 0:
            findings.append(("Network", f"{meraki['vlan_conflicts']} IP/VLAN conflicts in event log", "High",
                              "Audit VLAN assignments and IP allocations"))
        if "DOWN" in meraki.get("wan_status", {}).values():
            findings.append(("Network", "WAN uplink showing down status - redundancy at risk", "Critical",
                              "Restore uplink; confirm failover is operational"))
        if meraki.get("total_blocked", 0) > 0:
            findings.append(("Security", f"{meraki['total_blocked']} URLs blocked by content filtering policy",
                              "Info", "Policy working as intended - review crypto traffic sources"))

    sophos = all_data.get("sophos", {})
    if sophos:
        if sophos.get("open_alerts", 0) > 0:
            findings.append(("Endpoint", f"{sophos['open_alerts']} open alerts in Sophos - backlog not cleared",
                              "High", "Triage alerts by severity; prioritise High/Critical"))
        if sophos.get("endpoints_unprotected", 0) > 0:
            findings.append(("Endpoint", f"{sophos['endpoints_unprotected']} endpoints have no Sophos protection",
                              "Critical", "Reinstall agent immediately on unprotected devices"))
        if sophos.get("endpoints_stale", 0) > 0:
            findings.append(("Endpoint", f"{sophos['endpoints_stale']} endpoints stale - no check-in for 14+ days",
                              "High", "Reconnect or decommission stale endpoints"))

    m365 = all_data.get("m365", {})
    if m365:
        if m365.get("patch_status", {}).get("Behind", 0) > 0:
            findings.append(("Compliance", f"{m365['patch_status']['Behind']} devices running outdated M365 Apps builds",
                              "High", "Enforce update channel; address 52+ known CVEs"))

    if not findings:
        findings.append(("General", "Log data parsed - refer to individual sheets for detailed analysis",
                         "Info", "Review each tab for source-specific findings"))

    sev_colors = {"Critical": RED, "High": AMBER, "Medium": COBALT, "Low": GREEN, "Info": COBALT}
    for r, (area, finding, sev, action) in enumerate(findings, finding_start + 2):
        bg = row_bg(r)
        write(ws, r, 1, area, bold=True, bg=bg)
        write(ws, r, 2, finding, bg=bg, wrap=True)
        color_tag(ws, r, 3, sev, sev_colors)
        write(ws, r, 4, action, bg=bg, wrap=True)
        ws.row_dimensions[r].height = 30

    set_widths(ws, {"A": 22, "B": 52, "C": 14, "D": 46})
    freeze(ws, "A3")
