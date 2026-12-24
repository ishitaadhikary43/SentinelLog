# SentinelLog Security Architecture

## 1. Purpose
SentinelLog is an offline, single-user learning prototype for analyzing synthetic or explicitly authorized text logs. It does not connect to networks or perform scanning.

## 2. Components and data flow
1. **Input** — user selects a UTF-8 log file.
2. **Parser** — validates each line against a strict format and ISO-8601 timestamp.
3. **Normalizer** — maps valid fields to timestamp, source IP, event type and username.
4. **Rule engine** — applies simple deterministic rules for repeated failures, successful login after failures and privileged events.
5. **Report generator** — writes a JSON record and an HTML summary locally.

```text
[Authorized log file]
        |
        v
[Strict parser + timestamp validation]
        |
        v
[Normalized in-memory events]
        |
        v
[Local rule engine]
        |
        +------> [JSON report]
        |
        +------> [HTML dashboard]
```

## 3. Trust boundaries
- Input files are untrusted data; malformed lines are ignored and counted.
- The tool runs locally under the current user's operating-system permissions.
- Reports may contain usernames and IP addresses; treat them as sensitive and store/share only sanitized copies.
- No data is transmitted to a remote service.

## 4. Security controls
- Python standard library only; no runtime dependency downloads.
- Strict regular-expression input format and timestamp validation.
- HTML values are escaped before rendering to reduce injection risk in reports.
- No shell execution, dynamic code execution or network listener.
- Synthetic examples use documentation IP ranges.

## 5. Threats and mitigations
| Threat | Mitigation |
|---|---|
| Malformed or hostile log input | Strict parsing; invalid records counted and skipped |
| HTML injection through log values | HTML escaping in report output |
| Accidental disclosure of logs | Local-only processing; redact before sharing |
| Misinterpretation of detections | Clear disclaimer; findings are leads, not proof |
| Unauthorized analysis | Explicit authorized-use requirement |

## 6. Limitations
- Prototype parser supports one documented text format only.
- Detection rules are basic and may produce false positives/negatives.
- Failed-login threshold currently counts the whole file; it is not a sliding time window.
- No user authentication, multi-user access, encryption-at-rest management, alert delivery or case-management workflow.
- Not a replacement for an enterprise SIEM, EDR or incident response team.

## 7. Safe operation
Analyze synthetic data or files covered by explicit permission. Keep output files private. Do not commit real logs, personal information, passwords, API keys, session tokens or confidential incident details.
