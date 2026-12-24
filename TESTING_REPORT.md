# SentinelLog Testing Report

## Test environment
- Python: 3.10 or newer
- Dependencies: Python standard library only
- Dataset: `sample_logs/auth_sample.log` (synthetic)
- Scope: parser, rule logic and HTML report generation

## Test cases
| ID | Test | Expected result |
|---|---|---|
| T-01 | Parse valid ISO-8601 event | Event fields returned |
| T-02 | Ignore malformed record | Invalid-line counter increments |
| T-03 | Five failed logins from one IP | AUTH-001 finding generated |
| T-04 | Privileged command event | PRIV-001 finding generated |
| T-05 | Success after a failure from same IP | AUTH-002 finding generated |

## Execute tests
```bash
python -m unittest discover -s tests -v
```

## Manual demonstration
```bash
mkdir output
python -m sentinellog.analyzer sample_logs/auth_sample.log --threshold 5 --out output/report
```
Open `output/report.html` in a browser and inspect `output/report.json`.

## Results
Record the actual output from your environment here before submission:
- Unit tests passed: [fill in]
- Manual run result: [fill in]
- HTML report reviewed: [yes/no]
- Defects or limitations observed: [fill in]

Do not mark tests as passed until you have run them.
