import csv
import sys
from collections import Counter
from pathlib import Path

THRESHOLD = 4


def analyze_log(filename):
    failures = Counter()
    successes = 0
    failed_total = 0
    total = 0

    with open(filename, newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        required = {"timestamp", "ip", "username", "status"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError("CSV file is missing required columns")

        for row in reader:
            total += 1
            status = row["status"].strip().upper()
            ip = row["ip"].strip()

            if not ip:
                continue

            if status == "FAIL":
                failures[ip] += 1
                failed_total += 1
            elif status == "SUCCESS":
                successes += 1

    alerts = {
        ip: count
        for ip, count in failures.items()
        if count >= THRESHOLD
    }

    return {
        "total": total,
        "failed": failed_total,
        "success": successes,
        "failures_by_ip": failures,
        "alerts": alerts,
    }


def main():
    filename = sys.argv[1] if len(sys.argv) > 1 else "sample_logs.csv"

    if not Path(filename).is_file():
        print(f"Error: file not found: {filename}")
        sys.exit(1)

    try:
        result = analyze_log(filename)
    except (OSError, ValueError, csv.Error) as error:
        print(f"Error reading log: {error}")
        sys.exit(1)

    print("=== Security Log Analyzer ===")
    print(f"Total log entries: {result['total']}")
    print(f"Failed logins: {result['failed']}")
    print(f"Successful logins: {result['success']}")

    print("\nFailed attempts by IP:")
    for ip, count in sorted(result["failures_by_ip"].items()):
        print(f"  {ip}: {count}")

    print(f"\nAlerts (at least {THRESHOLD} failures from one IP):")
    if result["alerts"]:
        for ip, count in sorted(result["alerts"].items()):
            print(f"  WARNING: {ip} has {count} failed attempts")
    else:
        print("  No suspicious patterns detected.")

    with open("report.txt", "w", encoding="utf-8") as report:
        report.write("Security Log Analyzer Report\n")
        report.write(f"Total entries: {result['total']}\n")
        report.write(f"Failed logins: {result['failed']}\n")
        report.write(f"Successful logins: {result['success']}\n")
        report.write(f"Alerts: {result['alerts']}\n")

    print("\nReport saved to report.txt")


if __name__ == "__main__":
    main()