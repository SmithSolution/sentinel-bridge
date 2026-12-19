## Summary

<!-- What changed, why, and any linked issue. -->

## Validation

- [ ] `npm ci && npm run verify`
- [ ] Python tests and package build pass for changes under `reference/browsesafe-pp`
- [ ] Extension was manually smoke-tested for browser behavior changes
- [ ] No secrets, browsing captures, customer data, or unnecessary artifacts are included

## Security and privacy

- [ ] Permissions, host access, CSP, storage, and network trust boundaries were reviewed
- [ ] Dangerous actions still require explicit operator approval and fail closed
- [ ] Dependencies and GitHub Actions use reviewed, pinned versions
- [ ] User-facing security, privacy, and release documentation was updated as needed

## Release impact

- [ ] No release impact
- [ ] Requires a version/changelog update
- [ ] Requires coordinated deployment or store-review changes

<!-- Screenshots or evidence are welcome, but redact URLs, page content, tokens, and personal data. -->
