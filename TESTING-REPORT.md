# SentinelLog Testing Report

## Test environment
- Browser: [record browser/version]
- OS: [record OS]
- Test date: [record date]
- Dataset: `sample-data/sample-security-events.csv` (synthetic)

## Test cases
| ID | Test | Expected result | Actual result |
|---|---|---|---|
| T01 | Open `index.html` | Dashboard loads with sample data | [Complete] |
| T02 | Import sample CSV | 15 events loaded | [Complete] |
| T03 | Search `j.smith` | Matching events only | [Complete] |
| T04 | Filter `login_failed` | Only failed login events shown | [Complete] |
| T05 | Review detections | Repeated login finding for 198.51.100.24 | [Complete] |
| T06 | Export findings | CSV downloads with finding data | [Complete] |
| T07 | Export report | TXT summary downloads | [Complete] |
| T08 | Import malformed CSV | Clear validation message appears | [Complete] |
| T09 | Mobile viewport | Layout remains usable; tables scroll | [Complete] |

## Results
[Record pass/fail, screenshots and any defects after running each test.]

## Limitations
The prototype uses deterministic heuristics and a deliberately simple CSV parser. Results are not proof of malicious activity. No live network monitoring or production SIEM integration is provided.
