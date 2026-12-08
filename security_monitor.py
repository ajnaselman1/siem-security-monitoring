import re
from collections import Counter
from datetime import datetime

LOG_FILE = "test_auth.log"
REPORT_FILE = "security_report.txt"

failed_ips = []

with open(LOG_FILE, "r") as file:
    for line in file:
        if "Failed password" in line:
            match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
            if match:
                failed_ips.append(match.group(1))

ip_counts = Counter(failed_ips)

report = []
report.append("===== SIEM SECURITY REPORT =====")
report.append(f"Date: {datetime.now()}")
report.append(f"Total failed login attempts: {len(failed_ips)}")
report.append("\nIP ADDRESS ANALYSIS:")

for ip, count in ip_counts.items():
    report.append(f"IP: {ip} | Attempts: {count}")

    if count >= 3:
        report.append(f"SECURITY ALERT: Suspicious activity from {ip}!")

report.append("\n===== SCAN COMPLETE =====")

for line in report:
    print(line)

with open(REPORT_FILE, "w") as file:
    file.write("\n".join(report))

print(f"\nReport saved to {REPORT_FILE}")
