from openpyxl.chart import Reference
from .style import (
    NAVY, BLUE, COBALT, GREEN, AMBER, RED, LGREY, MGREY, WHITE, OFFWHT,
    SEVERITY_COLORS, hide_gridlines, freeze, set_widths, section_title,
    subtitle, kpi_tile, header, write, color_tag, bar_chart, donut_chart,
    row_bg,
)


def build_endpoint_coverage(wb, data: dict, period: str):
    ws = wb.create_sheet("Sophos - Endpoint Coverage")
    hide_gridlines(ws)
    ws.sheet_properties.tabColor = RED

    write(ws, 1, 1, "Sophos Central - Endpoint Protection Coverage", bold=True, color=NAVY, sz=14, border=False)
    subtitle(ws, 2, 1, f"Source: Sophos Central Dashboard  |  Period: {period}")

    total = data.get("endpoints_total", 0)
    protected = data.get("endpoints_protected", 0)
    stale = data.get("endpoints_stale", 0)
    unprotected = data.get("endpoints_unprotected", 0)

    if total == 0 and data.get("total_events", 0) > 0:
        total = data["total_events"]

    tiles = [
        ("Total Endpoints", total or "N/A", NAVY),
        ("Actively Protected", protected or "N/A", GREEN),
        ("Stale (>14 days)", stale or "N/A", AMBER),
        ("Unprotected", unprotected or "N/A", RED),
    ]
    ws.row_dimensions[4].height = 18
    ws.row_dimensions[5].height = 34
    for i, (lbl, val, clr) in enumerate(tiles):
        kpi_tile(ws, 4, 5, 1 + i * 2, lbl, val, clr)

    if any([protected, stale, unprotected]):
        ws["J3"] = "Segment"
        ws["K3"] = "Count"
        ws["J3"].font = __import__("openpyxl.styles", fromlist=["Font"]).Font(name="Arial", bold=True)
        from openpyxl.styles import Font as _F; ws["J3"].font = _F(name="Arial", bold=True); ws["K3"].font = _F(name="Arial", bold=True)
        segs = [("Actively Protected", protected), ("Stale / No Check-in", stale), ("Unprotected", unprotected)]
        for i, (seg, cnt) in enumerate(segs):
            ws.cell(4 + i, 10, seg)
            ws.cell(4 + i, 11, cnt)

        data_ref = Reference(ws, min_col=11, min_row=3, max_row=6)
        cat_ref = Reference(ws, min_col=10, min_row=4, max_row=6)
        donut_chart(ws, "A7", data_ref, cat_ref, "Endpoint Coverage Split",
                    colors=[GREEN, AMBER, RED], w=12, h=9)

    section_title(ws, 7, 10, "Detection & Event Summary")
    header(ws, 8, ["Event Type", "Count", "Severity", "Action Required"], bg=NAVY)

    sev = data.get("severity_counts", {})
    threats = data.get("threat_types", {})
    open_a = data.get("open_alerts", 0)
    closed_a = data.get("closed_alerts", 0)

    rows = []
    for threat, cnt in threats.items():
        rows.append((threat, cnt, "Medium", "Clear backlog and remediate affected devices"))
    for s, cnt in sev.items():
        if s in ("High", "Critical"):
            rows.append((f"{s} Severity Alerts", cnt, s, "Prioritise immediate investigation"))
    rows.append(("Open Alerts - Total", open_a, "Mixed", "Work through backlog; triage by severity"))
    rows.append(("Closed / Resolved Alerts", closed_a, "Resolved", "No action required"))

    sev_col_map = {"High": RED, "Critical": RED, "Medium": AMBER, "Low": GREEN,
                   "Mixed": COBALT, "Resolved": LGREY, "Info": COBALT}
    for r, (ev, cnt, s, action) in enumerate(rows[:12], 9):
        bg = row_bg(r)
        write(ws, r, 1, ev, bg=bg)
        write(ws, r, 2, cnt, align="center", bg=bg)
        color_tag(ws, r, 3, s, sev_col_map)
        write(ws, r, 4, action, bg=bg, wrap=True)

    set_widths(ws, {"A": 16, "B": 16, "C": 16, "D": 16, "E": 2,
                    "F": 16, "G": 16, "H": 2, "I": 2, "J": 24, "K": 10})
    freeze(ws)


def build_alert_backlog(wb, data: dict, period: str):
    ws = wb.create_sheet("Sophos - Alert Backlog")
    hide_gridlines(ws)
    ws.sheet_properties.tabColor = AMBER

    write(ws, 1, 1, "Sophos Central - Alert Backlog Analysis", bold=True, color=NAVY, sz=14, border=False)
    subtitle(ws, 2, 1, f"Source: Sophos Central - Alerts  |  Period: {period}")

    open_a = data.get("open_alerts", 0)
    closed_a = data.get("closed_alerts", 0)
    sev = data.get("severity_counts", {})
    high = sev.get("High", 0) + sev.get("Critical", 0)
    medium = sev.get("Medium", 0)

    tiles = [
        ("Open Alerts", open_a, RED if open_a > 0 else GREEN),
        ("High / Critical", high, RED if high > 0 else GREEN),
        ("Medium Severity", medium, AMBER if medium > 0 else GREEN),
        ("Closed / Resolved", closed_a, GREEN),
    ]
    ws.row_dimensions[4].height = 18
    ws.row_dimensions[5].height = 34
    for i, (lbl, val, clr) in enumerate(tiles):
        kpi_tile(ws, 4, 5, 1 + i * 2, lbl, val, clr)

    section_title(ws, 7, 1, "Severity Breakdown")
    header(ws, 8, ["Severity", "Count", "% of Total", "Status"])

    sev_rows = [
        ("Critical", sev.get("Critical", 0)),
        ("High", sev.get("High", 0)),
        ("Medium", sev.get("Medium", 0)),
        ("Low", sev.get("Low", 0)),
        ("Closed / Resolved", closed_a),
    ]
    total_alerts = sum(v for _, v in sev_rows) or 1
    for r, (s, cnt) in enumerate(sev_rows, 9):
        bg = row_bg(r)
        color_tag(ws, r, 1, s, {**SEVERITY_COLORS, "Closed / Resolved": LGREY})
        write(ws, r, 2, cnt, align="center", bg=bg)
        write(ws, r, 3, f"=B{r}/SUM(B9:B{8+len(sev_rows)})", align="center", bg=bg, fmt="0.0%")
        status = "Needs attention" if s in ("Critical", "High") else ("In backlog" if s == "Medium" else "Resolved")
        color_tag(ws, r, 4, status, {"Needs attention": RED, "In backlog": AMBER, "Resolved": GREEN, "Low": GREEN})

    sev_start = 9 + len(sev_rows) + 1
    data_ref = Reference(ws, min_col=2, min_row=8, max_row=8 + len(sev_rows))
    cat_ref = Reference(ws, min_col=1, min_row=9, max_row=8 + len(sev_rows))
    bar_chart(ws, "F7", data_ref, cat_ref, f"Alert Severity Breakdown - {period}",
              horizontal=False, color=RED, w=14, h=9)

    devices = data.get("devices_affected", [])
    if devices:
        section_title(ws, sev_start, 1, "Affected Devices")
        header(ws, sev_start + 1, ["Device", "Est. Alert Count", "Recommended Action"])
        offenders = data.get("repeat_offenders", [])
        shown = offenders if offenders else [{"device": d, "count": "N/A"} for d in devices[:10]]
        for r, item in enumerate(shown[:10], sev_start + 2):
            bg = row_bg(r)
            write(ws, r, 1, item.get("device", ""), bold=True, bg=bg)
            write(ws, r, 2, item.get("count", "N/A"), align="center", bg=bg)
            write(ws, r, 3, "Manual clean or rebuild recommended if alerts persist", bg=bg)

    set_widths(ws, {"A": 24, "B": 14, "C": 14, "D": 20, "E": 2, "F": 14})
    freeze(ws)
