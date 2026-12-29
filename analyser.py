# Reads an SSH log and pulls out login attempts
import re
import sys
import csv
from collections import Counter
from datetime import datetime, timedelta

# Captures: time, result, username, IP address
PATTERN = re.compile(
    r"^(\w{3}\s+\d+ [\d:]+) .*sshd.*?: (Failed|Accepted) password "
    r"for (?:invalid user )?(\S+) from (\S+)"
)

def parse(path):
    """Return a list of login attempts found in the file."""
    events = []
    with open(path) as f:
        for line in f:
            match = PATTERN.match(line)
            if match:  # skip lines that aren't logins
                events.append(match.groups())
    return events

THRESHOLD = 5
WINDOW = timedelta(seconds=60)

def detect(events):
    """Flag brute-force attempts and logins that follow them."""
    failures = {}      # IP address -> recent failure times
    attackers = set()  # IPs already flagged
    alerts = []
    for time, result, user, ip in events:
        # Logs have no year, so add one to compare times
        when = datetime.strptime("2026 " + time, "%Y %b %d %H:%M:%S")
        if result == "Failed":
            recent = failures.get(ip, []) + [when]
            # Keep only failures from the last 60 seconds
            failures[ip] = [t for t in recent if when - t <= WINDOW]
            if len(failures[ip]) >= THRESHOLD and ip not in attackers:
                attackers.add(ip)
                alerts.append((time, "BRUTE FORCE", ip, user))
        elif ip in attackers:
            alerts.append((time, "LIKELY BREAK-IN", ip, user))
    return alerts
events = parse(sys.argv[1])
alerts = detect(events)

print("Failed logins per IP:")
fails = Counter(ip for _, result, _, ip in events if result == "Failed")
for ip, count in fails.most_common():
    print(f"  {ip}: {count}")

print("\nAlerts:")
for time, kind, ip, user in alerts:
    print(f"  [{time}] {kind} from {ip} (user: {user})")

with open("alerts.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["time", "alert", "ip", "username"])
    writer.writerows(alerts)
print("\nSaved to alerts.csv")

