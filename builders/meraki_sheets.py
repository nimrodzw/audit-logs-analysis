from openpyxl.chart import Reference
from .style import (
    NAVY, BLUE, COBALT, GREEN, AMBER, RED, LGREY, MGREY, WHITE, OFFWHT,
    hide_gridlines, freeze, set_widths, section_title, subtitle,
    kpi_tile, header, write, color_tag, bar_chart, pie_chart, row_bg,
)

CATEGORY_COLORS = {
    "Productivity / M365": GREEN,
    "System / Security": BLUE,
    "Non-Business": AMBER,
    "Other / Web": MGREY,
    "Blocked (Crypto)": RED,
}

BLOCK_RISK = {
    "User-Defined Blacklist": ("High", AMBER),
    "Cryptocurrency": ("High", AMBER),
    "High-Risk / Malware": ("Critical", RED),
    "Social Networking": ("Medium", COBALT),
    "Advertising": ("Low", GREEN),
    "Gaming": ("Low", GREEN),
    "Streaming": ("Low", GREEN),
    "Other": ("Low", GREEN),
}


def build_traffic(wb, data: dict, period: str):
    ws = wb.create_sheet("Meraki - Network Traffic")
    hide_gridlines(ws)
    ws.sheet_properties.tabColor = NAVY

    write(ws, 1, 1, f"Cisco Meraki - Network Traffic Analysis", bold=True, color=NAVY, sz=14, border=False)
    subtitle(ws, 2, 1, f"Source: Cisco Meraki Traffic Dashboard  |  Period: {period}")

    top_apps = data.get("top_apps") or []
    total_usage = sum(v for _, v in top_apps) or 1
    download_est = int(total_usage * 0.88)
    upload_est = int(total_usage * 0.12)

    tiles = [
        ("Total Throughput", f"{round(total_usage/1024,2)} TB" if total_usage > 1024 else f"{total_usage} GB", NAVY),
        ("Est. Download", f"{round(download_est/1024,2)} TB" if download_est > 1024 else f"{download_est} GB", BLUE),
        ("Est. Upload", f"{round(upload_est/1024,2)} TB" if upload_est > 1024 else f"{upload_est} GB", COBALT),
        ("Active Clients", data.get("total_events", "N/A"), NAVY),
        ("Total Blocked", data.get("total_blocked", 0), RED),
        ("WAN Redundancy", "Verify" if "DOWN" in data.get("wan_status", {}).values() else "OK", AMBER if "DOWN" in data.get("wan_status", {}).values() else GREEN),
    ]
    ws.row_dimensions[4].height = 18
    ws.row_dimensions[5].height = 30
    for i, (lbl, val, clr) in enumerate(tiles):
        kpi_tile(ws, 4, 5, 1 + i * 2, lbl, val, clr, val_sz=16)

    section_title(ws, 7, 1, "Top Applications by Data Usage")
    header(ws, 8, ["Rank", "Application", "Category", "Usage (GB)", "% of Total", "Classification"])

    app_categories = {
        "microsoft 365": ("Productivity / M365", GREEN),
        "sharepoint": ("Productivity / M365", GREEN),
        "onedrive": ("Productivity / M365", GREEN),
        "teams": ("Productivity / M365", GREEN),
        "windows update": ("System / Security", BLUE),
        "sophos": ("System / Security", BLUE),
        "youtube": ("Non-Business", AMBER),
        "facebook": ("Non-Business", AMBER),
        "instagram": ("Non-Business", AMBER),
        "tiktok": ("Non-Business", AMBER),
        "crypto": ("Blocked (Crypto)", RED),
        "coinbase": ("Blocked (Crypto)", RED),
        "binance": ("Blocked (Crypto)", RED),
    }

    for r, (app, usage_gb) in enumerate(top_apps[:10], 9):
        bg = row_bg(r)
        cat, cat_color = next(
            ((v, c) for k, (v, c) in app_categories.items() if k in app.lower()),
            ("Other / Web", MGREY)
        )
        pct = usage_gb / total_usage if total_usage else 0
        write(ws, r, 1, r - 8, align="center", bg=bg)
        write(ws, r, 2, app, bold=True, bg=bg)
        write(ws, r, 3, cat, bg=bg)
        write(ws, r, 4, usage_gb, align="center", bg=bg, fmt="#,##0")
        write(ws, r, 5, f"=D{r}/SUM(D9:D{8+len(top_apps[:10])})", align="center", bg=bg, fmt="0.0%")
        color_tag(ws, r, 6, cat.split(" / ")[0] if " / " in cat else cat,
                  {k.split(" / ")[0] if " / " in k else k: CATEGORY_COLORS.get(k, MGREY) for k in CATEGORY_COLORS})

    data_ref = Reference(ws, min_col=4, min_row=8, max_row=8 + len(top_apps[:10]))
    cat_ref = Reference(ws, min_col=2, min_row=9, max_row=8 + len(top_apps[:10]))
    bar_chart(ws, "H7", data_ref, cat_ref, "Data Usage by Application (GB)", horizontal=True, color=NAVY, h=11)

    wan = data.get("wan_status", {})
    if wan:
        r_start = 10 + len(top_apps[:10])
        section_title(ws, r_start, 1, "WAN Uplink Status")
        header(ws, r_start + 1, ["Uplink", "Status", "Risk"])
        for i, (link, status) in enumerate(wan.items()):
            rr = r_start + 2 + i
            bg = row_bg(rr)
            write(ws, rr, 1, link, bg=bg)
            color_tag(ws, rr, 2, status)
            risk = "Single point of failure - restore redundancy" if status == "DOWN" else "Operational"
            write(ws, rr, 3, risk, bg=bg, color=RED if status == "DOWN" else MGREY)

    set_widths(ws, {"A": 6, "B": 28, "C": 20, "D": 14, "E": 12, "F": 20, "G": 2, "H": 14})
    freeze(ws)


def build_content_filtering(wb, data: dict, period: str):
    ws = wb.create_sheet("Meraki - Content Filtering")
    hide_gridlines(ws)
    ws.sheet_properties.tabColor = RED

    write(ws, 1, 1, "Cisco Meraki - Web Content Filtering & Security", bold=True, color=NAVY, sz=14, border=False)
    subtitle(ws, 2, 1, f"Source: Cisco Meraki Content Filtering Event Log  |  Period: {period}")

    blocks = data.get("content_blocks", {})
    total = data.get("total_blocked", sum(blocks.values()))

    tiles = [
        ("Total URLs Blocked", total, RED),
        ("Unique Categories", len(blocks), AMBER),
        ("Highest Volume", next(iter(blocks), "N/A"), RED),
        ("Events Analysed", data.get("total_events", len(blocks)), NAVY),
    ]
    ws.row_dimensions[4].height = 18
    ws.row_dimensions[5].height = 34
    for i, (lbl, val, clr) in enumerate(tiles):
        kpi_tile(ws, 4, 5, 1 + i * 2, lbl, val, clr)

    section_title(ws, 7, 1, "Blocking Activity by Category")
    header(ws, 8, ["Category", "Blocks", "% of Total", "Risk Level", "Recommended Action"])

    for r, (cat, count) in enumerate(blocks.items(), 9):
        bg = row_bg(r)
        risk_lbl, risk_col = BLOCK_RISK.get(cat, ("Low", GREEN))
        pct = count / total if total else 0
        write(ws, r, 1, cat, bg=bg)
        write(ws, r, 2, count, align="center", bg=bg, fmt="#,##0")
        write(ws, r, 3, pct, align="center", bg=bg, fmt="0.0%")
        color_tag(ws, r, 4, risk_lbl, {"High": AMBER, "Critical": RED, "Medium": COBALT, "Low": GREEN})
        action = {
            "High": "Investigate repeat sources; possible device compromise",
            "Critical": "Escalate immediately - investigate source devices",
            "Medium": "Monitor usage patterns; review with management",
            "Low": "Policy working as intended - continue monitoring",
        }.get(risk_lbl, "Review and monitor")
        write(ws, r, 5, action, bg=bg, wrap=True)

    if blocks:
        data_ref = Reference(ws, min_col=2, min_row=8, max_row=8 + len(blocks))
        cat_ref = Reference(ws, min_col=1, min_row=9, max_row=8 + len(blocks))
        bar_chart(ws, "G7", data_ref, cat_ref, f"Content Filtering Blocks - {period}",
                  horizontal=True, color=RED, h=10)

    set_widths(ws, {"A": 28, "B": 12, "C": 12, "D": 14, "E": 42, "F": 2, "G": 14})
    freeze(ws)


def build_network_health(wb, data: dict, period: str):
    ws = wb.create_sheet("Meraki - Network Health")
    hide_gridlines(ws)
    ws.sheet_properties.tabColor = AMBER

    write(ws, 1, 1, "Cisco Meraki - Network Health & Event Log", bold=True, color=NAVY, sz=14, border=False)
    subtitle(ws, 2, 1, f"Source: Cisco Meraki Network Event Log  |  Period: {period}")

    dhcp = data.get("dhcp_problems", 0)
    conflicts = data.get("vlan_conflicts", 0)
    wan = data.get("wan_status", {})
    down_links = sum(1 for s in wan.values() if s == "DOWN")

    tiles = [
        ("DHCP Problems", dhcp, RED if dhcp > 0 else GREEN),
        ("IP / VLAN Conflicts", conflicts, AMBER if conflicts > 0 else GREEN),
        ("WAN Links Down", down_links, RED if down_links > 0 else GREEN),
        ("Total Events", data.get("total_events", 0), NAVY),
    ]
    ws.row_dimensions[4].height = 18
    ws.row_dimensions[5].height = 34
    for i, (lbl, val, clr) in enumerate(tiles):
        kpi_tile(ws, 4, 5, 1 + i * 2, lbl, val, clr)

    section_title(ws, 7, 1, "Network Event Summary")
    header(ws, 8, ["Event Type", "Count", "Impact", "Priority", "Recommended Action"])

    events = []
    if dhcp:
        events.append(("DHCP Client Address Failures", dhcp, "Devices unable to obtain IP address", "High",
                        "Review DHCP scope sizing and lease durations on affected VLANs"))
    if conflicts:
        events.append(("IP / VLAN Conflicts", conflicts, "Unpredictable connectivity, difficult fault tracing", "High",
                        "Audit VLAN assignments and IP allocations; reconfigure affected segments"))
    for link, status in wan.items():
        if status == "DOWN":
            events.append((f"{link} - Down", 1, "Loss of WAN redundancy; single point of failure", "Critical",
                            "Restore uplink immediately; confirm failover configuration"))
    for ev_type, count in (data.get("event_types") or {}).items():
        events.append((ev_type, count, "Review required", "Medium", "Investigate and remediate"))

    pri_colors = {"Critical": RED, "High": AMBER, "Medium": COBALT, "Low": GREEN}
    for r, (ev, cnt, impact, pri, rec) in enumerate(events[:10], 9):
        bg = row_bg(r)
        write(ws, r, 1, ev, bg=bg)
        write(ws, r, 2, cnt, align="center", bg=bg)
        write(ws, r, 3, impact, bg=bg, wrap=True)
        color_tag(ws, r, 4, pri, pri_colors)
        write(ws, r, 5, rec, bg=bg, wrap=True)

    if events:
        tbl_end = 9 + len(events[:10])
        section_title(ws, tbl_end + 1, 1, "Event Count Comparison")
        header(ws, tbl_end + 2, ["Event Type", "Count"])
        for i, (ev, cnt, *_) in enumerate(events[:10]):
            rr = tbl_end + 3 + i
            bg = row_bg(rr)
            write(ws, rr, 1, ev, bg=bg)
            write(ws, rr, 2, cnt, align="center", bg=bg)
        data_ref = Reference(ws, min_col=2, min_row=tbl_end + 2, max_row=tbl_end + 2 + len(events[:10]))
        cat_ref = Reference(ws, min_col=1, min_row=tbl_end + 3, max_row=tbl_end + 2 + len(events[:10]))
        bar_chart(ws, "G7", data_ref, cat_ref, f"Network Events - {period}", horizontal=True, color=AMBER, h=9)

    set_widths(ws, {"A": 38, "B": 10, "C": 34, "D": 12, "E": 44, "F": 2, "G": 14})
    freeze(ws)
