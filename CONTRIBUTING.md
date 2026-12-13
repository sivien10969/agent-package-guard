# Contributing

Thanks for helping improve Agent Package Guard.

## Development

Requirements: Node.js 20 or newer. There are no dependencies to install.

```bash
npm test
npm run example
```

## Pull requests

- Keep changes focused; explain which install-command shape or rule changes.
- Add tests for new managers, specifier forms, or rules. Tests must not use
  the network — inject metadata fixtures instead.
- The guard must never execute the analyzed command or call a registry.
- Update README examples when CLI flags or report fields change.

The primary maintainer reviews pull requests, CI results, false-positive
risk, and release notes before merging.
