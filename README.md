# audit-logs-analysis

ICT log analysis tool for IT auditors and IT teams. Drop your log files in a directory, run the script, get a structured Excel dashboard — no configuration required.

Supports Cisco Meraki, Sophos Central, Microsoft 365, Active Directory, syslog, firewall logs, and generic CSV/JSON/log formats.

---

## Quick start

```bash
pip install openpyxl
python analyse.py
```

The script scans the current directory, detects any recognised log files, asks which month(s) the logs cover, and writes an Excel dashboard.

---

## Usage

```
python analyse.py
python analyse.py --months "April 2026"
python analyse.py --months "April 2026, May 2026"
python analyse.py --dir /path/to/logs
python analyse.py --out my_report.xlsx
python analyse.py --list
python analyse.py -h
```

| Option | Description |
|---|---|
| `--months` | Period label for the report. Prompted interactively if omitted. |
| `--dir` | Directory to scan. Defaults to the current working directory. |
| `--out` | Output filename. Defaults to `ICT_Dashboard_<month>.xlsx`. |
| `--list` | Print detected files and exit without generating a report. |
| `-h / --help` | Show usage and exit. |

---

## Supported file types

`.csv` · `.log` · `.json` · `.txt` · `.xlsx` · `.xml` · `.syslog` · `.tsv`

Files are classified automatically from their name and content. You can mix formats freely — all files in the directory are picked up in one run.

---

## Supported sources

| Source | Detected by |
|---|---|
| Cisco Meraki | `meraki`, `mx`, `cisco`, `dhcp`, `content_filtering`, `wan` in filename or content |
| Sophos Central | `sophos`, `endpoint`, `pua`, `threat`, `detection` in filename or content |
| Microsoft 365 | `microsoft`, `exchange`, `m365`, `mail_flow`, `tls` in filename or content |
| Active Directory | `active_directory`, `gpo`, `domain_controller`, `logon` in filename or content |
| Syslog | `syslog`, `kern.`, `auth.` in filename or content |
| Firewall | `firewall`, `iptables`, `fortigate`, `src_ip`, `dst_ip` in filename or content |
| Generic | Anything else — still processed and charted |

---

## Output sheets

| Sheet | Contents |
|---|---|
| Summary | Files detected, key findings with severity, recommended actions |
| Meraki – Network Traffic | Top apps by data usage, WAN status, bar chart |
| Meraki – Content Filtering | Blocks by category, risk level, recommendations |
| Meraki – Network Health | DHCP/VLAN events, WAN uplink status |
| Sophos – Endpoint Coverage | Protected/stale/unprotected breakdown, donut chart |
| Sophos – Alert Backlog | Open alerts by severity, affected devices |
| M365 – Email & Compliance | TLS coverage, patch compliance, vulnerability exposure |
| Other Logs – [Source] | Event types, severity distribution, top sources |

---

## Sample data

`sample_data/` contains representative log files you can use to test the tool:

```bash
python analyse.py --dir sample_data --months "April 2026"
```

---

## Adding support for a new log source

1. Add detection keywords to `SOURCE_SIGNALS` in `parsers/detector.py`
2. Add an extractor function in `parsers/extractor.py`
3. Add a sheet builder in `builders/` following the pattern of existing sheets
4. Call it from `builders/excel.py`

---

## Requirements

- Python 3.10+
- openpyxl (`pip install openpyxl`)
