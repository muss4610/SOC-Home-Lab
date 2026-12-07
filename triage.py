#!/usr/bin/env python3
"""
AI Alert Triage for Wazuh
Watches Wazuh's alerts.json, picks out high-severity alerts, sends them to
Google Gemini for a short triage summary, and saves each summary as a report.
"""
import argparse
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from google import genai

ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"
BASE = Path(__file__).resolve().parent
REPORTS = BASE / "reports"
MODEL = os.environ.get("GEMINI_MODEL", "gemini-flash-latest")

PROMPT = """You are a SOC analyst assistant. Triage the Wazuh alert below.
It comes from a home lab, so the activity may be a test.

Respond in Markdown with exactly these sections:
## Summary
2-3 plain-English sentences on what happened.
## Severity
Low, Medium, High or Critical, plus one line explaining why.
## MITRE ATT&CK
Technique ID and name.
## Key Evidence
Bullet list of the specific fields that matter (user, host, command, time).
## Recommended Next Steps
3-5 bullets.

Only use details that are in the alert. Do not invent anything.

Alert JSON:
{alert}
"""


def load_key():
    """Read the API key from the .env file next to this script."""
    env_file = BASE / ".env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            if line.startswith("GEMINI_API_KEY="):
                os.environ["GEMINI_API_KEY"] = line.split("=", 1)[1].strip().strip('"')
    if not os.environ.get("GEMINI_API_KEY"):
        sys.exit("No GEMINI_API_KEY found. Put it in a .env file next to this script.")


def slim(alert):
    """Keep only the fields that matter, so the AI gets a clean, small input."""
    win = alert.get("data", {}).get("win", {})
    rule = alert.get("rule", {})
    return {
        "timestamp": alert.get("timestamp"),
        "agent": alert.get("agent", {}).get("name"),
        "rule": {k: rule.get(k) for k in ("id", "level", "description", "groups", "mitre")},
        "event_id": win.get("system", {}).get("eventID"),
        "event_data": win.get("eventdata"),
    }


def follow(path):
    """Yield new lines as they are added to the file (like `tail -f`)."""
    f = open(path)
    f.seek(0, 2)  # start at the end, so only new alerts are processed
    while True:
        line = f.readline()
        if line:
            yield line
            continue
        time.sleep(1)
        # Wazuh rotates alerts.json at midnight; reopen if the file changed
        try:
            if os.stat(path).st_ino != os.fstat(f.fileno()).st_ino:
                f.close()
                f = open(path)
        except FileNotFoundError:
            pass


def save_report(data, level, summary):
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = REPORTS / f"{ts}_rule{data['rule']['id']}.md"
    out.write_text(
        f"# AI Triage: {data['rule']['description']}\n\n"
        f"**Rule:** {data['rule']['id']} | **Level:** {level} | "
        f"**Agent:** {data['agent']} | **Time:** {data['timestamp']}\n\n"
        f"{summary}\n\n---\n\n"
        f"**Raw alert (trimmed):**\n\n~~~json\n{json.dumps(data, indent=2)}\n~~~\n"
    )
    return out


def main():
    parser = argparse.ArgumentParser(description="AI triage for Wazuh alerts")
    parser.add_argument("--min-level", type=int, default=8,
                        help="only triage alerts at or above this level (default 8)")
    args = parser.parse_args()

    load_key()
    client = genai.Client()
    REPORTS.mkdir(exist_ok=True)

    print(f"Watching {ALERTS_FILE} for alerts level >= {args.min_level}. Ctrl+C to stop.")
    for line in follow(ALERTS_FILE):
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue

        level = alert.get("rule", {}).get("level", 0)
        if level < args.min_level:
            continue

        data = slim(alert)
        print(f"\n[!] Level {level}: {data['rule']['description']}")
        try:
            resp = client.models.generate_content(
                model=MODEL,
                contents=PROMPT.format(alert=json.dumps(data, indent=2)),
            )
            summary = resp.text
        except Exception as e:
            print(f"    AI request failed: {e}")
            continue

        print(summary)
        print(f"    Saved: {save_report(data, level, summary)}")
        time.sleep(5)  # stay well under the free-tier rate limits


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
