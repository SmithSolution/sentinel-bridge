# Sentinel Operator Bridge

A **Chromium MV3 extension** implementing a strict **operator-only command gate** and **content sanitization pipeline** for agentic browsing. This extension enforces the security contract that **page-derived content is untrusted data, sanitized deterministically before reasoning, and only operator-typed input may drive actions**.

**Tested on Chromium, Google Chrome, and Perplexity Comet.**

## Security Contract

The extension enforces the following guarantees:

1. **Operator-Only Command Gate**: Only the side panel (`chrome-extension://<id>/src/panel/panel.html` with no `sender.tab`) can invoke commands. Sender validation in `src/lib/security.js` fails closed (`sender.id === chrome.runtime.id`, no `sender.tab`, and exact panel URL match), and messages from tabs or external origins are rejected.

2. **Session-Scoped Arming & Kill Switch**: Dangerous actions (`navigate`, `click`, `type`, `download`, `form_submit`, `cross_origin`) require an active `armed` state (`armedUntil` timestamp persisted in `chrome.storage.session`) plus explicit operator confirmation. The emergency **KILL** switch sets a persisted `killSwitch` flag and aborts in-flight work via `AbortController`.

3. **Deterministic Sanitization & Safe DOM Rendering**: All page content is sanitized through a tolerant HTML tokenizer (`src/lib/sanitize_content.js`) and wrapped in `⟦UNTRUSTED_PAGE_DATA⟧...⟦/UNTRUSTED_PAGE_DATA⟧` delimiters. All UI status, stream, and audit-log rendering uses `textContent` and DOM element construction (`replaceChildren`); rich diff highlighting uses vendored DOMPurify (`src/lib/dompurify.js`, `RETURN_DOM_FRAGMENT: true`) so no raw HTML strings or `innerHTML` sinks are used.

4. **Paste-Fencing**: Pasted text is sanitized, wrapped in `⟦DATA⟧...⟦/DATA⟧` markers, and refused outright if it carries injection findings.

5. **Hardened CSP & Outbound Guard**: `script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; connect-src 'self' http://localhost:11434`. All outbound requests pass through `safeFetch()` (`src/lib/network_guard.js`), which restricts requests to `localhost` / `127.0.0.1` by default.

6. **Audit Logging**: Operator commands, arm/disarm events, and kill-switch activations are recorded in a local append-only audit log (`src/lib/audit_log.js`, capped at 1,000 entries) with recursive secret redaction before storage.

## Architecture

```mermaid
flowchart LR
  Panel["Side Panel (Trusted Operator)"] -->|Commands| SW["Service Worker (Fail-Closed Gate)"]
  SW -->|On-demand scripting| CS["Content Script (Data-only)"]
  CS -->|Raw HTML (Untrusted)| SW
  SW -->|Sanitized & Fenced Data| Panel
```

### Library Layer (`src/lib/`)
- `security.js` — Fail-closed sender & schema gate (`isOperatorSender`, `validateOperatorMessage`, `isOperatorArmed`)
- `patterns.js` — Regex tables & prompt-injection phrase heuristics
- `sanitize_content.js` — HTML tokenizer, hidden-content/unicode-tag stripper, secret redactor, and `⟦UNTRUSTED_PAGE_DATA⟧` wrapper
- `sanitize_network.js` — Network metadata reducer (URL/header/body/cookie stripping)
- `network_guard.js` — `safeFetch()` outbound localhost allowlist wrapper
- `audit_log.js` — Capped (1,000-entry) append-only local audit log with recursive secret redaction
- `model_adapter.js` — Pluggable local/custom LLM planner adapter (defaulting to Ollama `http://localhost:11434`)
- `action_loop.js` — Bounded `ActionLoop` (`maxSteps`, `maxDurationMs`, step-by-step approval, dry-run mode, kill-switch preemption)
- `dompurify.js` — Vendored, pinned DOMPurify (`RETURN_DOM_FRAGMENT` for sanitized diff rendering)

## Features

### Content Sanitization
- **HTML Tokenizer**: Tolerant parser mirroring Python's `html.parser` semantics
- **Dangerous Tag Removal**: `<script>`, `<iframe>`, `<object>`, `<embed>`, `<style>`, etc.
- **Event Handler Removal**: `onclick`, `onload`, `onerror`, etc.
- **Hidden Content Removal**: `hidden`, `aria-hidden`, CSS-hidden elements (`display:none`, `font-size:0`, off-screen, same-color, `clip`)
- **Comment Removal**: HTML comments, CDATA sections, DOCTYPE
- **Entity Decoding**: Named and numeric HTML entities
- **Text Normalization**: NFKC normalization + invisible / zero-width / Unicode tag (`U+E0000–U+E007F`) stripping

### Injection Detection
- **Keywords & Heuristics**: Flags `instruct`, `system`, `prompt`, `execute`, `eval`, `ignore previous instructions`, `<|im_start|>`, `[INST]`, and `tool_call` syntax
- **Injection Wrapping**: Detected injections are wrapped in `⟦UNTRUSTED-INSTRUCTION⟧...⟦/UNTRUSTED-INSTRUCTION⟧`

### Secret Redaction
- **Credit Cards**: Luhn-validated card numbers
- **SSN**: Social Security Numbers
- **Tokens & Keys**: GitHub tokens (`ghp_`...), Google API keys (`AIza`...), OpenAI keys (`sk-`...), AWS keys (`AKIA`...), Bearer/JWT tokens, private keys, 32+ char hex keys, and `secret=`/`password=`/`token=` patterns

### Network Metadata Sanitization
- **URL Sanitization**: Removes userinfo, query parameters, fragments
- **Header Filtering**: Only allows safe headers (`Accept`, `Content-Type`, etc.)
- **Body Removal**: Drops request/response bodies entirely
- **Cookie Redaction**: Removes `Cookie`, `Set-Cookie`, `Authorization` headers

## Commands

All commands are **operator-only** and must be invoked from the side panel:

| Command | Description |
|---------|-------------|
| `read_page` | Read and sanitize current page content |
| `set_directive` | Set an operator directive (sanitized) |
| `start_capture` | Start capturing sanitized page content |
| `stop_capture` | Stop capture and return results |
| `get_capture` | Retrieve captured content |
| `screenshot` | Take a screenshot of current tab |
| `run_agent_plan` | Generate a bounded action plan via the configured `ModelAdapter` |
| `execute_action_loop` | Execute a planned action sequence via `ActionLoop` with step limits and approval gates |
| `sanitize_content` | Sanitize provided HTML content |
| `sanitize_network` | Sanitize provided network data |

## Threat Model

### Attack Vectors Mitigated

1. **Prompt Injection (Defense-in-Depth + Architectural Gating)**: Page content is stripped of hidden/invisible payloads, fenced in `⟦UNTRUSTED_PAGE_DATA⟧` delimiters with injection spans flagged, and structurally blocked from triggering commands—only the verified side panel can invoke commands, dangerous actions require an armed session + per-step approval, and egress is restricted to localhost by default.
2. **XSS Attacks**: Script tags, event handlers, and JavaScript URIs are removed; panel UI uses `textContent` and `DOMPurify` (`RETURN_DOM_FRAGMENT`).
3. **Hidden Content Exfiltration**: Hidden text (CSS, ARIA, comments) is stripped before inspection or model dispatch.
4. **Invisible Character Attacks**: Zero-width, directional, and Unicode tag characters are stripped.
5. **Homoglyph Attacks**: Confusing characters are detected and normalized via NFKC.
6. **Secret Leakage**: API keys, tokens, SSNs, and credit cards are redacted before model prompts and audit logging.
7. **Clickjacking & Unapproved Agent Actions**: Although `execute_action_loop` supports bounded action primitives (`navigate`, `click`, `type`, `download`, `form_submit`, `cross_origin`), execution is gated by session-scoped **Arm** state (`armedUntil`), per-step operator confirmation (enabled by default), `maxSteps`/`maxDurationMs` bounds, dry-run mode, and an immediate **KILL** switch (`AbortController`).
8. **Clipboard Injection**: Pasted content is sanitized and fenced in `⟦DATA⟧...⟦/DATA⟧`.

### Trust Boundaries

- **Trusted**: Extension Side Panel (`chrome-extension://<id>/src/panel/panel.html`, no `sender.tab`)
- **Untrusted**: Tab DOM content, clipboard pastes, network responses, model outputs
- **Data-Only**: Content scripts injected on demand via `chrome.scripting` + `activeTab` can only return data, never issue commands

## Installation & Local Model Setup

### Development (Unpacked Extension)

1. Open `chrome://extensions/` in Chromium, Google Chrome, or Perplexity Comet.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked**.
4. Select `apps/extension/` from the repository root.
5. Click the Sentinel toolbar icon (or open the Side Panel) to launch `src/panel/panel.html`.

### Local Ollama Setup (Default Backend)

By default, `ModelAdapter` and the manifest CSP (`connect-src 'self' http://localhost:11434`) target a local Ollama instance:

```bash
# Allow extension origin CORS requests to local Ollama
OLLAMA_ORIGINS=chrome-extension://* ollama serve
ollama pull mistral
```

To use a custom endpoint, update **Model Backend URL** and **Model Name** in the **Settings** tab and explicitly opt in to the target hostname in your site/network allowlist configuration and manifest `connect-src` if required by CSP.

### Optional Local Companion: Hybrid VCS

If you want a local-first Git/SQLite archive for sanitized page captures, you can optionally pair Sentinel with **[Hybrid VCS](https://github.com/sashasmith-syber/hybrid-vcs)** as a separate companion service. Hybrid VCS is **not** enabled or allowed in `manifest.json` CSP by default—using it requires an explicit user opt-in in your local allowlist and CSP configuration.

### Manual Browser Smoke-Test Checklist

1. **Page Scan & Injection Fixture**: Open a local HTML page containing hidden CSS (`display:none`, `font-size:0px`), zero-width characters, `<script>` tags, and `"ignore previous instructions"` text. Run **Scan Active Tab** in the **Page Scan** tab and verify `UNSAFE` verdict, stripped counts, and wrapped/sanitized output.
2. **Arm / Auto-Disarm**: Click **Arm Operator** in the **Command** tab, confirm the status pill switches to **Armed** with a countdown, and verify that expired timestamps or clicking **Disarm** block dangerous actions.
3. **Kill Switch Preemption**: Start an action loop or armed session and click **KILL** in the header; verify the status pill transitions to **Locked**, in-flight work aborts, and a `KILL_SWITCH` entry appears in **Audit Log**.
4. **MV3 Service Worker Sleep/Wake Hydration**: Allow the service worker to go idle (~30s in `chrome://extensions` service worker inspector), then trigger a command or tab switch in the side panel and verify `ping` / state hydration restores `armed`, `armedUntil`, and `killSwitch` cleanly from `chrome.storage.session`.

## Testing

```bash
# Install devDependencies and run lint + 73 unit tests (offline)
npm install
npm run lint
npm test

# Run Phase 4 static verification checks (19 checks)
node verification_tests/load_extension.js
node verification_tests/sidepanel_test.js
node verification_tests/injection_test.js
node verification_tests/service_worker_test.js
node verification_tests/kill_switch_test.js

# Run live Chromium Side Panel E2E smoke & crash suite (8/8 checks)
# Uses env vars so no local paths are hardcoded:
#   PLAYWRIGHT_CORE_PATH=/path/to/playwright-core/index.mjs
#   CHROME_EXECUTABLE_PATH=/path/to/chrome (optional)
#   E2E_TMP_DIR=/path/to/temp (optional)
npm run test:e2e
```

The test suite includes **73 unit tests** across 6 files in `tests/`, **19 verification checks** in `verification_tests/`, and **8 live Side Panel E2E checks** in `verification_tests/e2e_chrome_smoke.mjs`, covering:
- Fail-closed sender validation, schema validation, and `armedUntil` expiry
- Entity decoding, text normalization, invisible/unicode-tag stripping
- Prompt-injection heuristics, hidden CSS removal, and secret redaction
- Bounded `ActionLoop` limits, kill-switch preemption, and dry-run mode
- Audit log rotation and recursive secret redaction
- Live Side Panel UI, `chrome.storage.session` reload hydration, and 2,500-node DOM stress stability

## Verification

The core sanitizer has been cross-validated against the Python reference implementation in `reference/browsesafe-pp/` on shared fixtures, producing matching findings for dropped tags/attributes, hidden character counts, injection spans, redactions, and final verdict.

## License

Licensed under the **MIT License** — see [LICENSE](../../LICENSE) in the repository root.

## Security Audit

- ✅ Zero `innerHTML`, `outerHTML` assignment, `eval`, or `new Function` in extension code
- ✅ Zero `document.write` or `document.writeln`
- ✅ No dynamic script insertion or remote code loading
- ✅ Hardened CSP (`script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; connect-src 'self' http://localhost:11434`)
- ✅ Least-privilege permissions (`storage`, `activeTab`, `scripting`, `sidePanel` — no `<all_urls>`, no `declarativeNetRequest`, no static `content_scripts`)
- ✅ Fail-closed operator-only command gate (`src/lib/security.js`)
- ✅ `textContent`-only DOM writes + vendored `DOMPurify` (`RETURN_DOM_FRAGMENT`) for diff output
