from pathlib import Path
from openpyxl import Workbook

from parsers.extractor import extract_all
from builders.summary_sheet import build_summary
from builders.meraki_sheets import build_traffic, build_content_filtering, build_network_health
from builders.sophos_sheets import build_endpoint_coverage, build_alert_backlog
from builders.other_sheets import build_m365, build_generic


def build_workbook(detected: list, period: str, out_path: Path):
    print("  Extracting data from log files...")
    all_data = extract_all(detected)

    wb = Workbook()

    print("  Building Summary sheet...")
    build_summary(wb, all_data, detected, period)

    if "meraki" in all_data:
        print("  Building Meraki dashboards...")
        build_traffic(wb, all_data["meraki"], period)
        build_content_filtering(wb, all_data["meraki"], period)
        build_network_health(wb, all_data["meraki"], period)

    if "sophos" in all_data:
        print("  Building Sophos dashboards...")
        build_endpoint_coverage(wb, all_data["sophos"], period)
        build_alert_backlog(wb, all_data["sophos"], period)

    if "m365" in all_data:
        print("  Building M365 dashboard...")
        build_m365(wb, all_data["m365"], period)

    if "generic" in all_data:
        sources = all_data["generic"].get("_sources", ["other"])
        print(f"  Building generic log sheet ({', '.join(sources)})...")
        build_generic(wb, all_data["generic"], period, sources)

    wb.save(out_path)
    print(f"  Saved → {out_path}")
