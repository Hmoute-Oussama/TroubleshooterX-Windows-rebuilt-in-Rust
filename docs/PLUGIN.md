# Plugins

TroubleshooterX can *discover* external plugin manifests, but external plugin
execution is intentionally restricted.

## Layout

```
%LOCALAPPDATA%\TroubleshooterX\plugins\
  com.example.mytool\
    plugin.json
    mytool.dll        (optional entrypoint)
```

## Manifest

```json
{
  "id": "com.example.mytool",
  "name": "Example tool",
  "version": "0.1.0",
  "description": "Adds read-only checks for an example device",
  "author": "Example author",
  "api_version": 1,
  "entrypoint": "mytool.dll",
  "troubleshooter_ids": ["example-device"],
  "capabilities": ["read_only_diagnostics"]
}
```

Capabilities: `read_only_diagnostics`, `repair_actions`, `network_access`,
`file_read`, `elevated_operations`.

## Validation and policy

A manifest is valid when:

- `id` is 3-64 characters of lowercase ASCII letters, digits, `.`, `-` or `_`;
- `name` and `version` are not empty;
- `api_version` equals the version supported by the build (currently `1`);
- `entrypoint`, when present, is relative and contains no `..`;
- at least one capability is declared.

Even a valid manifest is only marked **Loadable** when the host policy has
`allow_execution = true` and the plugin ID is on its `allowed_ids` list.
Otherwise it is shown as **Discovered** and nothing is loaded. Invalid
manifests are shown with their reasons instead of being skipped silently.

Plugins that request `repair_actions`, `network_access`, `file_read` or
`elevated_operations` require explicit review before an allowlist entry is
appropriate.
