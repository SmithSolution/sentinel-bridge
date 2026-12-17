# Sentinel Operator Bridge - Changelog

## [1.2.0] - 2026-12-06

### Added

- **Phase 1 (Security Hardening)**:
  - Fail-closed operator sender verification (`isOperatorSender` requires `sender.id === chrome.runtime.id`, no `sender.tab`, and exact `/src/panel/panel.html` path; legacy `|| !sender.tab` fallback removed)
  - Session-persisted armed timer (`armedUntil` in `chrome.storage.session`, evaluated on every command without `setTimeout`) and emergency Kill Switch (`killSwitch` flag + `AbortController` preemption)
  - On-demand content script injection via `chrome.scripting` + `activeTab` (removed static `content_scripts` matches)
  - Vendored pinned DOMPurify (`src/lib/dompurify.js`) for rich diff sanitization; `textContent` used everywhere else
  - Prompt-injection fencing (`⟦UNTRUSTED_PAGE_DATA⟧...⟦/UNTRUSTED_PAGE_DATA⟧` wrapper and `INJECTION_PHRASES` heuristics)
  - Extended secret redaction (GitHub tokens, Google API keys, OpenAI keys, RSA/generic private keys, JWT, SSN, credit cards, AWS keys)
  - `safeFetch()` outbound allowlist wrapper (localhost / `127.0.0.1` by default) paired with manifest CSP `connect-src 'self' http://localhost:11434`
  - Append-only local audit log (`src/lib/audit_log.js`) capped at 1,000 entries with rotation and recursive secret redaction
  - CI workflow, `SECURITY.md`, Dependabot config, and ESLint configuration

- **Phase 2 (Sidebar UI/UX Redesign)**:
  - Dark/light accessible theme system using CSS custom properties (`panel.css`), WCAG AA contrast, keyboard navigation, and `prefers-reduced-motion` support
  - Persistent header status pill (`Disarmed` / `Armed` / `Locked`) with countdown timer and emergency Kill Switch button
  - Five dedicated tabs: `Command`, `Page Scan`, `Permissions`, `Audit Log` (filterable + JSON export), and `Settings`
  - Confirmation modal dialog (`role="dialog"`, `aria-modal="true"`) for dangerous actions and toast notifications

- **Phase 3 (Agent-Browsing Readiness)**:
  - Pluggable `ModelAdapter` (`src/lib/model_adapter.js`) supporting Ollama and OpenAI-compatible backends, defaulting to local Ollama (`http://localhost:11434`) with mandatory secret redaction and untrusted data fencing
  - Bounded `ActionLoop` (`src/lib/action_loop.js`) enforcing `maxSteps` (default 10), `maxDurationMs` (default 60s), kill-switch preemption, disarmed-halt for dangerous actions, step-by-step operator approval (default ON), and dry-run simulation mode
  - Added `run_agent_plan` and `execute_action_loop` operator commands

- **Phase 4 (Verification & Release)**:
  - Added `verification_tests/` suite (`load_extension.js`, `sidepanel_test.js`, `injection_test.js`, `service_worker_test.js`, `kill_switch_test.js`)
  - 73 unit tests across 6 test files + 19 verification checks, 0 ESLint errors/warnings, 0 `npm audit` vulnerabilities

## [1.0.0] - 2026-11-24

### Added

- **Complete Chromium MV3 Extension**: Full implementation of the Sentinel Operator Bridge
- **Content Sanitization**: Faithful JS port of Python `sanitize_content.py` with:
  - Tolerant HTML tokenizer (mirroring `html.parser` semantics)
  - Dangerous tag removal (script, iframe, object, etc.)
  - Event handler removal (onclick, onload, etc.)
  - Hidden content removal (hidden, aria-hidden, CSS)
  - Comment removal (HTML, CDATA, DOCTYPE)
  - Entity decoding (named + numeric)
  - Text normalization (NFKC + invisible char stripping)
  - Injection keyword detection and wrapping
  - Secret redaction (credit cards, SSN, API keys, tokens)

- **Network Sanitization**: Faithful JS port of Python `sanitize_network.py` with:
  - URL sanitization (removes userinfo, query, fragment)
  - Header filtering (only safe headers allowed)
  - Body removal (request/response bodies dropped)
  - Cookie/authorization redaction

- **Operator Panel**: Side panel with:
  - Command selection (read_page, set_directive, etc.)
  - Paste-fencing with sanitization
  - textContent-only rendering
  - Status indicators
  - Directive management

- **Service Worker**: Operator-only command gate with:
  - Strict message origin checking
  - Command allowlist enforcement
  - State management
  - Capture functionality

- **Content Script**: Data-only script with:
  - Page content reading
  - DOM mutation observation
  - No command execution capabilities

- **Hardened Manifest**: MV3 manifest with:
  - `script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'` CSP
  - Least-privilege permissions (`sidePanel`, `scripting`, `activeTab`)
  - No host permissions by default

- **Comprehensive Tests**: 20 Node.js tests covering all attack vectors
- **Documentation**: README, OVERVIEW, CHANGELOG with full threat model

### Security

- ✅ No `innerHTML` usage (verified by grep scan)
- ✅ No `eval` or `Function` usage
- ✅ No `document.write` or `document.writeIn`
- ✅ No dynamic script insertion
- ✅ Hardened CSP
- ✅ Least-privilege permissions
- ✅ Operator-only command gate
- ✅ textContent-only DOM writes

### Verification

- All 20 tests pass
- Cross-validated against Python reference implementation
- Byte-identical findings on shared fixtures
- Security scans clean

### Delivery

- Extension delivered to `sashasmith-syber/browsesafe-plus-plus` repository
- Located in `extensions/sentinel-operator-bridge/` directory
- Ready for Chrome Web Store submission or enterprise deployment
