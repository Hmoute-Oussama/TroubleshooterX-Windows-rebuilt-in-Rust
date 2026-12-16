# Privacy

TroubleshooterX is offline by design.

- No telemetry, analytics, accounts or crash uploads.
- No background network traffic. Network access happens only inside the
  diagnostics you run: ping to the local gateway, TCP connect probes to
  configured hosts, and DNS queries for resolution tests.
- Reports, repair audit records and exports are written locally to
  `%LOCALAPPDATA%\TroubleshooterX` (SQLite database and `exports\`). They are
  never sent anywhere by the application.
- Exports are plain files: review them before sharing, since evidence can
  contain hostnames, IP addresses, adapter names, printer names and event log
  excerpts from your machine.
- Evidence collection is bounded and redacts values whose keys look like
  secrets (passwords, tokens, keys) as defense in depth; troubleshooters are
  also written not to collect secrets in the first place.
- Plugins are not executed unless explicitly allowlisted, and the helper only
  performs the allowlisted elevated operations requested by the app.
