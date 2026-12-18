# Sentinel Operator Bridge Monorepo

Standalone canonical repository for **Sentinel Operator Bridge** (`v1.2.0`) — a hardened Chromium MV3 extension for operator-gated agentic browsing — paired with the BrowseSafe++ Python reference sanitizer.

**Tested on Chromium, Google Chrome, and Perplexity Comet.**

## Repository Layout

```text
sentinel/
├── apps/
│   └── extension/          # Sentinel Operator Bridge (Chromium MV3, v1.2.0)
├── reference/
│   └── browsesafe-pp/      # Reference Python sanitizer & benchmark suite (Perplexity AI, MIT)
├── .github/
│   ├── dependabot.yml
│   └── workflows/ci.yml
├── package.json            # Root npm workspaces
├── SECURITY.md
└── LICENSE                 # MIT License
```

## Quick Start

```bash
# Install extension devDependencies
npm install --workspace=apps/extension

# Load unpacked extension in Chrome / Chromium / Perplexity Comet:
#   chrome://extensions -> Developer mode -> Load unpacked -> apps/extension/

# Run lint and 73 offline unit/security tests
npm run lint
npm test

# Run live Chromium Side Panel E2E smoke & crash suite (8/8 checks)
# Optional env vars: PLAYWRIGHT_CORE_PATH, CHROME_EXECUTABLE_PATH, E2E_TMP_DIR
npm run test:e2e
```

## Optional Local Companion: Hybrid VCS

For a local-first Git/SQLite archive of sanitized captures, you can optionally pair Sentinel with **[Hybrid VCS](https://github.com/sashasmith-syber/hybrid-vcs)** as a separate companion service. Hybrid VCS is **not** included in `manifest.json` CSP by default and requires explicit user opt-in.

## Documentation & Attribution

- Extension guide, threat model, Ollama setup (`OLLAMA_ORIGINS=chrome-extension://*`), and smoke-test checklist: [apps/extension/README.md](apps/extension/README.md)
- Release history: [apps/extension/CHANGELOG.md](apps/extension/CHANGELOG.md)
- Security policy: [SECURITY.md](SECURITY.md)
- License & Upstream Attribution: Licensed under the **MIT License** ([LICENSE](LICENSE)). The reference suite under `reference/browsesafe-pp/` is derived from upstream `perplexityai/browsesafe-plus-plus` (Copyright 2026 Perplexity AI, Inc., MIT License).
