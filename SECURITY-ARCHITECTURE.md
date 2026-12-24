# SentinelLog Security Architecture

## Purpose
Provide a local, browser-only tool for learning defensive log analysis.

## Components
1. User interface: `index.html` and `style.css`.
2. File ingestion: browser file picker reads a user-selected CSV into memory.
3. Parser: `csvParse()` maps the required fields to event objects.
4. Detection engine: `analyze()` groups events by source IP and applies transparent heuristic rules.
5. Presentation/export: dashboard rendering plus CSV/TXT downloads.

## Data flow
User-selected CSV → browser memory → parser → normalized event objects → detection rules → dashboard and report exports.

## Trust boundaries and controls
- No server-side upload or API integration.
- User-provided files are treated as untrusted input; values are HTML-escaped before rendering.
- The app does not execute imported content.
- Only synthetic or explicitly authorized logs should be used.
- No secrets or sensitive data should be committed to source control.

## Threats and limitations
Potential risks include malformed CSV, misleading log content, false positives, false negatives and exposure of sensitive logs on a shared device. The prototype uses a simple CSV parser; avoid importing files with quoted commas or multiline fields. Clear the browser session after reviewing sensitive data.
