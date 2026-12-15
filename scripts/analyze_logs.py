#!/usr/bin/env python3
"""
analyze_logs.py - read AWS CloudTrail events and surface what matters.

No dependencies. Works with:

  * Console download: CloudTrail > Event history > Download events > JSON
  * S3 trail files:   AWSLogs/.../CloudTrail/.../*.json.gz
  * CLI output:       aws cloudtrail lookup-events

Examples:

  python3 scripts/analyze_logs.py logs/sample-events.json
  python3 scripts/analyze_logs.py logs/events.json
  python3 scripts/analyze_logs.py logs/*.json.gz

The output is a triage aid, not a verdict. Every "signal" below has a
legitimate reason to exist. Your job is to decide which explanations fit.
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

# Events that deserve a second look in a small AWS account.
# name -> (category, why it matters)
RISK_EVENTS = {
    # --- Defense evasion -------------------------------------------------
    "StopLogging": ("Defense evasion", "CloudTrail logging was stopped"),
    "DeleteTrail": ("Defense evasion", "CloudTrail trail was deleted"),
    "UpdateTrail": ("Defense evasion", "CloudTrail trail was modified"),
    "PutEventSelectors": ("Defense evasion", "CloudTrail event selection changed"),
    "DeleteFlowLogs": ("Defense evasion", "VPC flow logs were deleted"),
    # --- Account manipulation / persistence ------------------------------
    "CreateUser": ("Account manipulation", "New IAM user created"),
    "CreateAccessKey": ("Account manipulation", "New access key created"),
    "CreateLoginProfile": ("Account manipulation", "Console password enabled for a user"),
    "UpdateLoginProfile": ("Account manipulation", "Console password changed"),
    "AttachUserPolicy": ("Account manipulation", "Policy attached to a user"),
    "AttachRolePolicy": ("Account manipulation", "Policy attached to a role"),
    "PutUserPolicy": ("Account manipulation", "Inline policy added to a user"),
    "PutRolePolicy": ("Account manipulation", "Inline policy added to a role"),
    "AddUserToGroup": ("Account manipulation", "User added to a group"),
    "CreatePolicyVersion": ("Account manipulation", "IAM policy version replaced"),
    "DeactivateMFADevice": ("Account manipulation", "MFA device deactivated"),
    "UpdateAssumeRolePolicy": ("Account manipulation", "Role trust policy changed"),
    # --- Storage exposure ------------------------------------------------
    "PutBucketAcl": ("Storage exposure", "Bucket ACL changed"),
    "PutObjectAcl": ("Storage exposure", "Object ACL changed"),
    "PutBucketPolicy": ("Storage exposure", "Bucket policy changed"),
    "DeletePublicAccessBlock": ("Storage exposure", "Public access block removed"),
    # --- Reconnaissance / credential access ------------------------------
    "ListUsers": ("Reconnaissance", "IAM users enumerated"),
    "ListRoles": ("Reconnaissance", "IAM roles enumerated"),
    "ListAccessKeys": ("Reconnaissance", "Access keys enumerated"),
    "GenerateCredentialReport": ("Reconnaissance", "Credential report generated"),
    "GetSecretValue": ("Credential access", "Secret value read"),
}

CATEGORY_ORDER = [
    "Defense evasion",
    "Account manipulation",
    "Storage exposure",
    "Credential access",
    "Reconnaissance",
]

MAX_DETAIL_ROWS = 25


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def read_text(path: Path) -> str:
    """Read plain JSON or gzipped CloudTrail log files."""
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b" or path.suffix == ".gz":
        raw = gzip.decompress(raw)
    return raw.decode("utf-8-sig")


def parse_json_or_jsonl(text: str):
    """CloudTrail gives us JSON; some tools give one event per line."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        records = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return records


def extract_records(raw):
    """Unwrap the shapes CloudTrail uses: list, Records, Events."""
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        for key in ("Records", "Events", "events"):
            value = raw.get(key)
            if isinstance(value, list):
                return value
        return [raw]
    return []


def normalize(record):
    """
    Turn one record into a flat event dict.

    Console downloads wrap the real event in a CloudTrailEvent JSON string.
    S3 trail files and lookup-events output do the same.
    """
    if isinstance(record, str):
        try:
            record = json.loads(record)
        except json.JSONDecodeError:
            return None

    if not isinstance(record, dict):
        return None

    nested = record.get("CloudTrailEvent")
    if isinstance(nested, str):
        try:
            nested = json.loads(nested)
        except json.JSONDecodeError:
            nested = None

    if isinstance(nested, dict):
        merged = dict(nested)
        # lookup-events puts a few handy fields next to the nested event
        for key, value in record.items():
            if key != "CloudTrailEvent" and not merged.get(key):
                merged[key] = value
        record = merged

    return record


def load_events(paths):
    files = []
    for value in paths:
        path = Path(value)
        if path.is_dir():
            files.extend(sorted(path.glob("*.json")))
            files.extend(sorted(path.glob("*.jsonl")))
            files.extend(sorted(path.glob("*.gz")))
        elif path.exists():
            files.append(path)
        else:
            print(f"[!] Not found, skipping: {path}", file=sys.stderr)

    events = []
    for path in files:
        try:
            raw = parse_json_or_jsonl(read_text(path))
        except (OSError, ValueError, gzip.BadGzipFile) as exc:
            print(f"[!] Could not read {path}: {exc}", file=sys.stderr)
            continue

        count = 0
        for record in extract_records(raw):
            event = normalize(record)
            if event:
                events.append(event)
                count += 1

        print(f"[+] {path}: {count} event(s)", file=sys.stderr)

    return events


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def parse_time(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def event_time(event):
    return parse_time(event.get("eventTime") or event.get("EventTime"))


def show_time(event):
    when = event_time(event)
    return when.strftime("%Y-%m-%d %H:%M:%S") if when else "unknown time"


def identity(event):
    # lookup-events sometimes only fills the top-level Username field
    value = event.get("userName") or event.get("Username")
    if value:
        return str(value)

    info = event.get("userIdentity") or {}
    if info.get("type") == "Root":
        return "root"
    return (
        info.get("arn")
        or info.get("principalId")
        or info.get("type")
        or "unknown"
    )


def short_identity(event, width=30):
    value = identity(event)
    if len(value) <= width:
        return value
    return "..." + value[-(width - 3):]


def source_ip(event):
    return str(event.get("sourceIPAddress") or "unknown")


def mfa_used(event):
    additional = event.get("additionalEventData") or {}
    value = additional.get("MFAUsed")
    if value is None:
        context = (event.get("userIdentity") or {}).get("sessionContext") or {}
        attributes = context.get("attributes") or {}
        if attributes.get("mfaAuthenticated") == "true":
            value = "Yes"
    return value or "unknown"


def login_status(event):
    response = event.get("responseElements") or {}
    status = response.get("ConsoleLogin")
    if status:
        return str(status)
    return "Failure" if event.get("errorMessage") else "Unknown"


def unique(values):
    seen = []
    for value in values:
        if value and value not in seen:
            seen.append(value)
    return seen


def print_heading(title):
    print(f"\n--- {title} ---")


def print_capped(rows, total):
    """Print table-ish rows, then say how many were hidden."""
    for row in rows:
        print(row)
    if total > len(rows):
        print(f"  ... and {total - len(rows)} more")


# ---------------------------------------------------------------------------
# Report sections
# ---------------------------------------------------------------------------


def print_overview(events):
    times = [event_time(e) for e in events]
    times = [t for t in times if t]
    accounts = unique(
        (e.get("userIdentity") or {}).get("accountId")
        or e.get("recipientAccountId")
        for e in events
    )
    regions = unique(e.get("awsRegion") for e in events)

    print("=" * 62)
    print(" AWS CLOUD SOC - CLOUDTRAIL TRIAGE")
    print("=" * 62)
    print(f"Events analyzed : {len(events)}")
    if times:
        print(
            "Time range      : "
            f"{min(times).strftime('%Y-%m-%d %H:%M:%S')} -> "
            f"{max(times).strftime('%Y-%m-%d %H:%M:%S')} UTC"
        )
    print(f"Accounts        : {', '.join(accounts) or 'unknown'}")
    print(f"Regions         : {', '.join(regions) or 'unknown'}")


def print_event_breakdown(events):
    print_heading("EVENT BREAKDOWN")
    counts = Counter(e.get("eventName", "Unknown") for e in events)
    for name, count in counts.most_common():
        print(f"{count:>4}  {name}")


def print_errors(events):
    print_heading("FAILED / DENIED CALLS")
    errors = [e for e in events if e.get("errorCode") or e.get("errorMessage")]
    if not errors:
        print("None. Every call in this batch returned without an error.")
        return

    rows = []
    for event in errors[:MAX_DETAIL_ROWS]:
        code = event.get("errorCode") or (
            "LoginFailure" if event.get("eventName") == "ConsoleLogin" else "error"
        )
        rows.append(
            f"{show_time(event)}  {code:<22} "
            f"{event.get('eventName', 'unknown'):<26} "
            f"{short_identity(event, 26)}  {source_ip(event)}"
        )
    print_capped(rows, len(errors))
    print(f"\nTotal failed calls: {len(errors)}")


def print_logins(events):
    print_heading("CONSOLE LOGINS")
    logins = [e for e in events if e.get("eventName") == "ConsoleLogin"]
    if not logins:
        print("No ConsoleLogin events in this batch.")
        return

    failures = 0
    no_mfa = 0
    for event in logins:
        status = login_status(event)
        mfa = mfa_used(event)
        if status.lower().startswith("fail"):
            failures += 1
        if str(mfa).lower() == "no":
            no_mfa += 1
        flag = "!" if status.lower().startswith("fail") or str(mfa).lower() == "no" else " "
        print(
            f"{flag} {show_time(event)}  {status:<8} MFA: {mfa:<8} "
            f"{short_identity(event, 24):<24} {source_ip(event)}"
        )

    print(
        f"\n{len(logins)} login(s): "
        f"{len(logins) - failures} success, {failures} failure, "
        f"{no_mfa} without MFA."
    )


def print_root_activity(events):
    print_heading("ROOT ACCOUNT ACTIVITY")
    root_events = [
        e for e in events
        if (e.get("userIdentity") or {}).get("type") == "Root"
    ]
    if not root_events:
        print("No root activity. That is what you want to see.")
        return

    for event in root_events:
        extra = ""
        if event.get("eventName") == "ConsoleLogin":
            extra = f" [{login_status(event)}, MFA: {mfa_used(event)}]"
        print(
            f"{show_time(event)}  {event.get('eventName', 'unknown'):<28}"
            f" {source_ip(event)}{extra}"
        )
    print(f"\nRoot events: {len(root_events)}. Root is for break-glass use only.")


def print_risk_signals(events):
    print_heading("TRIAGE SIGNALS")
    grouped = defaultdict(list)
    for event in events:
        info = RISK_EVENTS.get(event.get("eventName"))
        if info:
            grouped[info[0]].append((event, info[1]))

    if not grouped:
        print("None of the watched event types appear in this batch.")
        return

    category_count = 0
    event_count = 0
    for category in CATEGORY_ORDER:
        if category not in grouped:
            continue
        category_count += 1
        entries = grouped[category]
        event_count += len(entries)
        print(f"\n{category} ({len(entries)})")
        rows = []
        for event, why in entries[:MAX_DETAIL_ROWS]:
            rows.append(
                f"  {show_time(event)}  {event.get('eventName', 'unknown'):<26} "
                f"{short_identity(event, 26):<26} {source_ip(event):<15} {why}"
            )
        print_capped(rows, len(entries))

    print(
        f"\n{event_count} high-signal event(s) across "
        f"{category_count} category/categories."
    )
    return event_count


def print_sources(events):
    print_heading("SOURCE ADDRESSES")
    ips = Counter(source_ip(e) for e in events)
    for ip, count in ips.most_common(10):
        print(f"{count:>4}  {ip}")

    print("\nTop user agents:")
    agents = Counter(
        str(e.get("userAgent") or "unknown").split(" ")[0] for e in events
    )
    for agent, count in agents.most_common(5):
        print(f"{count:>4}  {agent}")


def print_summary(events, signal_count):
    print_heading("BOTTOM LINE")
    logins = [e for e in events if e.get("eventName") == "ConsoleLogin"]
    failed_logins = [e for e in logins if login_status(e).lower().startswith("fail")]
    root_events = [
        e for e in events
        if (e.get("userIdentity") or {}).get("type") == "Root"
    ]

    if not signal_count and not failed_logins and not root_events:
        print("Nothing jumped out. That is a normal result for a quiet account.")
        print("Keep the trail on and run this again after your next experiment.")
        return

    print(f"* {signal_count} watched event(s) that change access, logging, or data exposure")
    print(f"* {len(failed_logins)} failed console login(s)")
    print(f"* {len(root_events)} root event(s)")
    print()
    print("These are leads, not a verdict. Match each one to a human action you")
    print("can name. If you cannot explain an event, that is your investigation.")
    print("Use templates/investigation-report.md to write it up.")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(
        description="Summarize AWS CloudTrail events for a small SOC lab.",
        epilog=(
            "Reads console JSON exports, S3 *.json.gz trail files, JSONL, "
            "and lookup-events output."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["logs/events.json"],
        help="Files or directories (default: logs/events.json)",
    )
    args = parser.parse_args()

    events = load_events(args.paths)
    if not events:
        print(
            "\nNo events found.\n"
            "Check that the file is CloudTrail JSON (not the S3 object listing)\n"
            "and that you passed the right path.",
            file=sys.stderr,
        )
        return 2

    events.sort(key=lambda e: event_time(e) or datetime.min.replace(tzinfo=timezone.utc))

    print_overview(events)
    print_event_breakdown(events)
    print_errors(events)
    print_logins(events)
    print_root_activity(events)
    signals = print_risk_signals(events) or 0
    print_sources(events)
    print_summary(events, signals)

    print("\n===== ANALYSIS COMPLETE =====")
    return 0


if __name__ == "__main__":
    sys.exit(main())
