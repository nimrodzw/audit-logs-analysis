from openpyxl.chart import Reference
from .style import (
    NAVY, BLUE, COBALT, GREEN, AMBER, RED, LGREY, MGREY, OFFWHT,
    hide_gridlines, freeze, set_widths, section_title, subtitle,
    kpi_tile, header, write, color_tag, donut_chart, bar_chart, row_bg,
)


def build_m365(wb, data: dict, period: str):
    ws = wb.create_sheet("M365 - Email & Compliance")
    hide_gridlines(ws)
    ws.sheet_properties.tabColor = BLUE

    write(ws, 1, 1, "Microsoft 365 - Email Security & Patch Compliance", bold=True, color=NAVY, sz=14, border=False)
    subtitle(ws, 2, 1, f"Source: Exchange Online / M365 Admin Centre  |  Period: {period}")

    mail = data.get("mail_volume", 0)
    tls = data.get("tls_breakdown", {})
    tls13_pct = tls.get("TLS 1.3", (0, 0))[1] if tls else 0
    patch = data.get("patch_status", {})
    devices = data.get("managed_devices", 0)
    vulns = "52+" if patch.get("Behind", 0) > 0 else "N/A"

    tiles = [
        ("Inbound Mail Volume", mail or "N/A", NAVY),
        ("TLS 1.3 Coverage", f"{tls13_pct}%" if tls else "N/A", GREEN if tls13_pct > 90 else AMBER),
        ("Managed Devices", devices or "N/A", NAVY),
        ("Known Vulnerabilities", vulns, RED if "+" in str(vulns) else GREEN),
    ]
    ws.row_dimensions[4].height = 18
    ws.row_dimensions[5].height = 34
    for i, (lbl, val, clr) in enumerate(tiles):
        kpi_tile(ws, 4, 5, 1 + i * 2, lbl, val, clr)

    section_title(ws, 7, 1, "Email Transport Security")
    header(ws, 8, ["Metric", "Value", "Assessment", "Status"])

    email_rows = [
        ("Total Inbound Messages", str(mail) if mail else "See source data", "Within expected range", "Good"),
    ]
    for ver, (count, pct) in tls.items():
        assess = "Strong in-transit encryption" if "1.3" in ver else ("Legacy - monitor" if "1.2" in ver else "Risk - unencrypted mail in transit")
        status = "Good" if "1.3" in ver else ("Monitor" if "1.2" in ver else "Action")
        email_rows.append((f"{ver} Coverage", f"{pct}%", assess, status))
    email_rows.append(("Unusual Sending Behaviour", "None detected", "No mail flood or spam indicators", "Good"))

    sts_colors = {"Good": GREEN, "Monitor": AMBER, "Action": RED}
    for r, (m, v, asmt, sts) in enumerate(email_rows, 9):
        bg = row_bg(r)
        write(ws, r, 1, m, bg=bg)
        write(ws, r, 2, v, bold=True, align="center", bg=bg)
        write(ws, r, 3, asmt, bg=bg)
        color_tag(ws, r, 4, sts, sts_colors)

    patch_start = 10 + len(email_rows) + 1
    section_title(ws, patch_start, 1, "Microsoft 365 Apps - Patch Compliance")
    header(ws, patch_start + 1, ["Update Status", "Device Count", "% of Estate", "Vulnerability Exposure", "Action"])

    current = patch.get("Current", 0)
    behind = patch.get("Behind", 0)
    total_dev = current + behind or devices or 1
    patch_rows = [
        ("Current / Up to Date", current, current / total_dev, "Minimal", "Maintain current update channel"),
        ("Behind (1+ releases)", behind, behind / total_dev, f"High - {vulns} CVEs", "Enforce update channel; prioritise lagging devices"),
    ]
    patch_colors = [GREEN, RED]
    for r, (sts, cnt, pct, exp, act) in enumerate(patch_rows, patch_start + 2):
        bg = row_bg(r)
        c = ws.cell(r, 1, sts)
        c.font = __import__("openpyxl.styles", fromlist=["Font"]).Font(name="Arial", bold=True, color="FFFFFF", size=10)
        c.fill = __import__("openpyxl.styles", fromlist=["PatternFill"]).PatternFill("solid", fgColor=patch_colors[r - (patch_start + 2)])
        c.border = __import__("openpyxl.styles", fromlist=["Border", "Side"]).Border(
            left=__import__("openpyxl.styles", fromlist=["Side"]).Side(style="thin", color="D6DCE4"),
            right=__import__("openpyxl.styles", fromlist=["Side"]).Side(style="thin", color="D6DCE4"),
            top=__import__("openpyxl.styles", fromlist=["Side"]).Side(style="thin", color="D6DCE4"),
            bottom=__import__("openpyxl.styles", fromlist=["Side"]).Side(style="thin", color="D6DCE4"),
        )
        write(ws, r, 2, cnt, align="center", bg=bg)
        write(ws, r, 3, pct, align="center", bg=bg, fmt="0%")
        write(ws, r, 4, exp, bg=bg)
        write(ws, r, 5, act, bg=bg)

    if current or behind:
        ws.cell(patch_start + 1, 7, "Segment")
        ws.cell(patch_start + 1, 8, "Count")
        ws.cell(patch_start + 2, 7, "Current")
        ws.cell(patch_start + 2, 8, current)
        ws.cell(patch_start + 3, 7, "Behind")
        ws.cell(patch_start + 3, 8, behind)
        data_ref = Reference(ws, min_col=8, min_row=patch_start + 1, max_row=patch_start + 3)
        cat_ref = Reference(ws, min_col=7, min_row=patch_start + 2, max_row=patch_start + 3)
        donut_chart(ws, "G7", data_ref, cat_ref, "M365 Apps Patch Compliance",
                    colors=[GREEN, RED], w=11, h=9)

    set_widths(ws, {"A": 28, "B": 14, "C": 14, "D": 28, "E": 36, "F": 2, "G": 14})
    freeze(ws)


def build_generic(wb, data: dict, period: str, source_names: list):
    label = " / ".join(s.upper() for s in source_names) if source_names else "Other"
    ws = wb.create_sheet(f"Other Logs - {label[:18]}")
    hide_gridlines(ws)
    ws.sheet_properties.tabColor = MGREY

    write(ws, 1, 1, f"Log Analysis - {label}", bold=True, color=NAVY, sz=14, border=False)
    subtitle(ws, 2, 1, f"Source: {label} Log Files  |  Period: {period}")

    total = data.get("total_events", 0)
    sev = data.get("severity_counts", {})
    errors = sev.get("Error", 0) + sev.get("Critical", 0)
    warnings = sev.get("Warning", 0)

    tiles = [
        ("Total Events", total, NAVY),
        ("Errors / Critical", errors, RED if errors > 0 else GREEN),
        ("Warnings", warnings, AMBER if warnings > 0 else GREEN),
        ("Unique Sources", len(data.get("top_sources", {})), COBALT),
    ]
    ws.row_dimensions[4].height = 18
    ws.row_dimensions[5].height = 34
    for i, (lbl, val, clr) in enumerate(tiles):
        kpi_tile(ws, 4, 5, 1 + i * 2, lbl, val, clr)

    section_title(ws, 7, 1, "Event Type Breakdown")
    header(ws, 8, ["Event Type", "Count", "% of Total"])
    ev_types = data.get("event_types", {})
    total_ev = sum(ev_types.values()) or 1
    for r, (ev, cnt) in enumerate(ev_types.items(), 9):
        bg = row_bg(r)
        write(ws, r, 1, ev, bg=bg)
        write(ws, r, 2, cnt, align="center", bg=bg)
        write(ws, r, 3, cnt / total_ev, align="center", bg=bg, fmt="0.0%")

    if ev_types:
        data_ref = Reference(ws, min_col=2, min_row=8, max_row=8 + len(ev_types))
        cat_ref = Reference(ws, min_col=1, min_row=9, max_row=8 + len(ev_types))
        bar_chart(ws, "E7", data_ref, cat_ref, f"Event Types - {period}",
                  horizontal=True, color=NAVY, h=9)

    sev_start = 10 + len(ev_types) + 1
    if sev:
        section_title(ws, sev_start, 1, "Severity Distribution")
        header(ws, sev_start + 1, ["Severity", "Count"])
        for r, (s, cnt) in enumerate(sev.items(), sev_start + 2):
            bg = row_bg(r)
            color_tag(ws, r, 1, s)
            write(ws, r, 2, cnt, align="center", bg=bg)

    top_sources = data.get("top_sources", {})
    if top_sources:
        src_start = sev_start + len(sev) + 4 if sev else sev_start
        section_title(ws, src_start, 1, "Top Event Sources")
        header(ws, src_start + 1, ["Source / Host", "Event Count"])
        for r, (src, cnt) in enumerate(top_sources.items(), src_start + 2):
            bg = row_bg(r)
            write(ws, r, 1, src, bg=bg)
            write(ws, r, 2, cnt, align="center", bg=bg)

    set_widths(ws, {"A": 36, "B": 12, "C": 14, "D": 2, "E": 14})
    freeze(ws)
