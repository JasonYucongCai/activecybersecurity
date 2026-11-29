# Cyber Security Evidence Inbox

The IWS capability accepts one of two local selectors:

- `directory:<name>` scans a single evidence folder under this inbox.
- `snapshot:<name>.json` uses the existing `host_snapshot_review` capability
  contract for one JSON host snapshot file under this inbox. That legacy
  closed schema accepts process name/path/signature, Defender/firewall state,
  persistence descriptors, and optional aggregate event counts; it rejects
  command lines, network records, and raw event records.

Folder names and snapshot filename stems use ASCII letters, digits, underscores,
and hyphens; snapshot files use the fixed `.json` suffix. Paths and nested
folder names are not accepted as input.

The tool reads the selected folder or snapshot, skips/rejects links and
reparse points, and never executes evidence or writes reports into the inbox.
Keep sensitive evidence local. The CLI can also audit a separately selected
local directory or JSON snapshot, subject to its local-drive and resource
limits. Its separate `review` workflow uses the
`comprehensive_local_snapshot_review` IPP channel and accepts optional bounded
system metrics, command text for text-only analysis, local socket metadata,
normalized event records, and metric history. The IWS inbox capability does
not invoke that richer CLI workflow or collect live host data.
