
# SSH Log Analyser

A Python tool that reads SSH login logs and flags attacks.

## Detects
- **Brute force:** 5+ failed logins from one IP within 60 seconds
- **Likely break-in:** a successful login from that IP afterwards

It also counts failed logins per IP and saves alerts to `alerts.csv`.

## Run it
```
python3 analyser.py auth.log
```
`auth.log` is made-up sample data.

## Limitations
- Only reads password logins in the standard sshd format
- Logs have no year, so 2026 is assumed

## Future improvements
- Set the threshold from the command line
- Detect one IP trying many usernames
- A simple dashboard to view alerts
