# Sentinel Monorepo

Standalone canonical repository for **Sentinel Operator Bridge** (`v1.2.0`), decoupled from upstream `browsesafe-plus-plus`.

## Repository Layout

```text
sentinel/
├── apps/
│   └── extension/          # Sentinel Operator Bridge (Chromium MV3, v1.2.0)
├── reference/
│   └── browsesafe-pp/      # Reference Python sanitizer & benchmark suite
├── .github/
│   ├── dependabot.yml
│   └── workflows/ci.yml
├── package.json            # Root npm workspaces
├── SECURITY.md
└── LICENSE
```

## Quick Start

```bash
# Install extension devDependencies
npm install --workspace=apps/extension

# Run lint and 73 unit/security tests
npm run lint
npm test

# Run live Chromium E2E smoke & crash suite
npm run test:e2e
```

See [apps/extension/README.md](apps/extension/README.md) for unpacked Chrome installation, local Ollama configuration, and manual smoke-test steps.
