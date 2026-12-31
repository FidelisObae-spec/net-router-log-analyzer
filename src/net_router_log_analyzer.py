#!/usr/bin/env python3
"""net-router-log-analyzer: count and filter network device log lines.

Offline only: reads log text files, never connects to a device.

Example:
    python3 src/net_router_log_analyzer.py samples/router.log
    python3 src/net_router_log_analyzer.py samples/router.log --interface GigabitEthernet0/1 --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

# Cisco-style: %LINK-5-CHANGED: Interface GigabitEthernet0/1, changed state to down
CISCO_RE = re.compile(
    r"%([A-Z]+)-(\d+)-([A-Z0-9_]+):\s*(.*)$")
INTERFACE_RE = re.compile(r"\b(GigabitEthernet|FastEthernet|Ethernet|Serial|Loopback|Vlan|TenGigabitEthernet)\s*[\d/.:]*", re.IGNORECASE)
# Generic syslog: "Jan  1 00:00:01 LAB-RTR1 %LINK-5-CHANGED: ..." or "HOST: message"
SYSLOG_PREFIX_RE = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+)?(?P<host>[\w.\-]+)[:\s]+(?P<rest>.*)$")


def parse_line(line: str) -> dict | None:
    """Parse one log line. Returns None for blank/unrecognised lines."""
    text = line.strip()
    if not text:
        return None
    record = {"raw": text, "host": "", "facility": "", "severity": "",
              "mnemonic": "UNPARSED", "interface": "", "message": text}
    m = CISCO_RE.search(text)
    if m:
        record.update(facility=m.group(1), severity=m.group(2),
                      mnemonic=m.group(3), message=m.group(4).strip())
        prefix = text[:m.start()].strip().rstrip(":").strip()
        # Host is the last token before the %FACILITY-... marker, if any.
        tokens = prefix.split()
        record["host"] = tokens[-1] if tokens else ""
    else:
        sm = SYSLOG_PREFIX_RE.match(text)
        if sm and sm.group("host") and sm.group("rest"):
            record["host"] = sm.group("host")
            record["message"] = sm.group("rest").strip()
    iface = INTERFACE_RE.search(record["message"]) or INTERFACE_RE.search(text)
    if iface:
        record["interface"] = re.sub(r"\s+", "", iface.group(0))
    return record


def analyse_lines(lines, *, interface: str = "", keyword: str = "") -> dict:
    """Parse and summarise lines, optionally filtering first.

    `interface` matches case-insensitively as a substring (e.g. 'GigabitEthernet0/1'
    or just '0/1'); `keyword` matches the message case-insensitively.
    """
    records = []
    unparsed = 0
    for line in lines:
        rec = parse_line(line)
        if rec is None:
            continue
        if rec["mnemonic"] == "UNPARSED":
            unparsed += 1
        if interface and interface.lower() not in rec["interface"].lower():
            continue
        if keyword and keyword.lower() not in rec["message"].lower():
            continue
        records.append(rec)
    return {
        "total_parsed": len(records),
        "unparsed_lines": unparsed,
        "by_mnemonic": Counter(r["mnemonic"] for r in records),
        "by_interface": Counter(r["interface"] for r in records if r["interface"]),
        "by_severity": Counter(r["severity"] for r in records if r["severity"]),
        "records": records,
    }


def analyse_file(path, **kwargs) -> dict:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return analyse_lines(text.splitlines(), **kwargs)


def _counter_rows(counter: Counter, limit: int) -> list[tuple[str, int]]:
    return counter.most_common(limit) if limit > 0 else sorted(counter.items())


def format_summary(result: dict, *, top: int = 10) -> str:
    out = [f"Lines analysed: {result['total_parsed']} (unparsed: {result['unparsed_lines']})", ""]
    out.append("By mnemonic:")
    out += [f"  {name:<20} {count}" for name, count in _counter_rows(result["by_mnemonic"], top)] or ["  (none)"]
    out.append("")
    out.append("By interface:")
    out += [f"  {name:<20} {count}" for name, count in _counter_rows(result["by_interface"], top)] or ["  (none)"]
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Offline router/device log analyser (counts by mnemonic and interface).")
    parser.add_argument("path", help="Log file to analyse")
    parser.add_argument("--interface", default="", help="Only lines mentioning this interface, e.g. GigabitEthernet0/1")
    parser.add_argument("--keyword", default="", help="Only lines whose message contains this word/phrase")
    parser.add_argument("--top", type=int, default=10, help="Rows per ranking (default 10; 0 = all)")
    parser.add_argument("--json", action="store_true", help="print summary counts as JSON")
    args = parser.parse_args(argv)
    try:
        result = analyse_file(args.path, interface=args.interface, keyword=args.keyword)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        payload = {k: (dict(v) if isinstance(v, Counter) else v)
                   for k, v in result.items() if k != "records"}
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(format_summary(result, top=args.top))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
