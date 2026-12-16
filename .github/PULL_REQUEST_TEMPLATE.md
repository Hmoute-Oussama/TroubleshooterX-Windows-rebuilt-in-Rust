## Summary

<!-- What does this change and why? -->

## Related issues

<!-- Fixes #123, or "none" -->

## Type of change

- [ ] Bug fix
- [ ] New troubleshooter
- [ ] New repair action
- [ ] UI change
- [ ] Documentation / packaging
- [ ] Refactor without behaviour change

## Safety checklist

- [ ] Diagnostics remain read-only (no state change outside a repair action).
- [ ] Every blocking Windows call is bounded by a timeout.
- [ ] A failed probe produces an error/collection error, not a made-up value.
- [ ] New findings have stable codes, honest severity/confidence and evidence.
- [ ] A repair validates, captures state, executes one documented operation and verifies the result.
- [ ] Privileged work goes through the helper protocol or the app's elevation check.
- [ ] No secrets are collected or logged.

## How was this tested?

<!-- Commands, hardware, Windows build, screenshots of reports... -->

```
cargo test --workspace
```

## Screenshots or report excerpts

<!-- Optional, but very helpful for UI and diagnostic changes. -->
