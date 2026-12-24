# User Guide

## Quick start
1. Install Python 3.10 or later.
2. Download or clone this repository.
3. Open a terminal in the repository directory.
4. Create an output directory.
5. Run:

```bash
python -m sentinellog.analyzer sample_logs/auth_sample.log --threshold 5 --out output/report
```

6. Open `output/report.html` in a browser.

## Interpret findings
- **AUTH-001:** At least the configured number of failed logins from one IP appeared in the file.
- **AUTH-002:** A successful login and one or more failed logins were observed from the same IP.
- **PRIV-001:** A privileged command event was present.

These are rule matches. Confirm the account, host, timestamps, identity context and other evidence before concluding an incident occurred.
