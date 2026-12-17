# Sentinel Operator Bridge

A **Chromium MV3 extension** implementing a strict **operator-only command gate** and **content sanitization pipeline** for agentic browsing. This extension enforces the security contract that **page-derived content is untrusted data, sanitized deterministically before reasoning, and only operator-typed input may drive actions**.

## Security Contract

The extension enforces the following guarantees:

1. **Operator-Only Command Gate**: Only the side panel (`chrome-extension://<id>/src/panel/panel.html` with no `sender.tab`) can invoke commands. Sender validation fails closed, and messages from tabs or external origins are rejected.

2. **Session-Scoped Arming & Kill Switch**: Dangerous actions (`navigate`, `click`, `type`, `download`, `form_submit`, `cross_origin`) require an active `armed` state (`armedUntil` persisted in `chrome.storage.session`) plus explicit user confirmation. The emergency **KILL** switch sets a persisted `killSwitch` flag and aborts in-flight work via `AbortController`.

3. **Deterministic Sanitization & Fencing**: All page content is sanitized through a tolerant HTML tokenizer (`sanitize_content.js`) and wrapped in `⟦UNTRUSTED_PAGE_DATA⟧...⟦/UNTRUSTED_PAGE_DATA⟧` delimiters. Vendored DOMPurify (`src/lib/dompurify.js`) is used only where rich HTML diff output is rendered; all other DOM writes use `textContent`.

4. **Paste-Fencing**: Pasted text is sanitized, wrapped in `⟦DATA⟧...⟦/DATA⟧` markers, and refused outright if it carries injection findings.

5. **Hardened CSP & Outbound Guard**: `script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; connect-src 'self' http://localhost:11434`. All outbound requests pass through `safeFetch()` (`network_guard.js`), which restricts requests to localhost/`127.0.0.1` by default.

6. **Audit Logging**: Operator commands, arm/disarm events, and kill-switch activations are recorded in a local append-only audit log (`audit_log.js`, capped at 1,000 entries) with recursive secret redaction before storage.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Sentinel Operator Bridge                 │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐    │
│  │   Panel     │    │  Service    │    │  Content    │    │
│  │ (Operator)   │───▶│  Worker     │───▶│  Script     │    │
│  │             │    │  (Gate)     │    │ (Data-only) │    │
│  └─────────────┘    └─────────────┘    └─────────────┘    │
│           ▲                  ▲                  ▲            │
│           │                  │                  │            │
│           │   Commands       │   Sanitized      │   Raw HTML  │    │
│           │   (Trusted)      │   Data           │   (Untrusted)│   │
│           └──────────────────┴──────────────────┘            │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │                    Library Layer                       │   │
│  │  • security.js - Fail-closed sender & schema gate       │   │
│  │  • patterns.js - Regex tables & injection heuristics    │   │
│  │  • sanitize_content.js - HTML sanitizer & fencing       │   │
│  │  • sanitize_network.js - Network metadata reducer       │   │
│  │  • network_guard.js - safeFetch() outbound allowlist    │   │
│  │  • audit_log.js - Capped (1,000) redacted audit log     │   │
│  │  • model_adapter.js - Local/custom LLM planner adapter  │   │
│  │  • action_loop.js - Bounded step-approved action loop   │   │
│  │  • dompurify.js - Vendored pinned DOMPurify             │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

## Features

### Content Sanitization

- **HTML Tokenizer**: Tolerant parser mirroring Python's `html.parser` semantics
- **Dangerous Tag Removal**: `<script>`, `<iframe>`, `<object>`, `<embed>`, `<style>`, etc.
- **Event Handler Removal**: `onclick`, `onload`, `onerror`, etc.
- **Hidden Content Removal**: `hidden`, `aria-hidden`, CSS-hidden elements
- **Comment Removal**: HTML comments, CDATA sections, DOCTYPE
- **Entity Decoding**: Named and numeric HTML entities
- **Text Normalization**: NFKC normalization + invisible character stripping

### Injection Detection

- **Keyword Detection**: `instruct`, `system`, `prompt`, `command`, `execute`, `run`, `script`, `eval`, `javascript`, etc.
- **Injection Wrapping**: Detected injections are wrapped in `⟦UNTRUSTED-INSTRUCTION⟧...⟦/UNTRUSTED-INSTRUCTION⟧`
- **Zero-Width Attack Protection**: Removes zero-width spaces, homoglyphs, and other invisible characters

### Secret Redaction

- **Credit Cards**: Luhn-validated card numbers
- **SSN**: Social Security Numbers
- **API Keys**: 32+ character hex strings
- **Bearer Tokens**: JWT and other bearer tokens
- **AWS Keys**: AKIA-prefixed keys
- **Generic Secrets**: `secret=`, `password=`, `token=`, etc.

### Network Metadata Sanitization

- **URL Sanitization**: Removes userinfo, query parameters, fragments
- **Header Filtering**: Only allows safe headers (`Accept`, `Content-Type`, etc.)
- **Body Removal**: Drops request/response bodies entirely
- **Cookie Redaction**: Removes `Cookie`, `Set-Cookie`, `Authorization` headers

## Commands

All commands are **operator-only** and must be typed in the side panel:

| Command | Description |
|---------|-------------|
| `read_page` | Read and sanitize current page content |
| `set_directive` | Set an operator directive (sanitized) |
| `start_capture` | Start capturing sanitized page content |
| `stop_capture` | Stop capture and return results |
| `get_capture` | Retrieve captured content |
| `screenshot` | Take a screenshot of current tab |
| `run_agent_plan` | Generate a bounded action plan via the configured model adapter |
| `execute_action_loop` | Execute a planned action sequence with step limits and approval gates |
| `sanitize_content` | Sanitize provided HTML content |
| `sanitize_network` | Sanitize provided network data |

## Threat Model

### Attack Vectors Mitigated

1. **Prompt Injection**: Page content cannot inject prompts or instructions
2. **XSS Attacks**: Script tags, event handlers, and JavaScript URIs are removed
3. **Hidden Content Exfiltration**: Hidden text (CSS, ARIA, comments) is removed
4. **Invisible Character Attacks**: Zero-width and other invisible characters are stripped
5. **Homoglyph Attacks**: Confusing characters are detected and normalized
6. **Secret Leakage**: API keys, tokens, and other secrets are redacted
7. **Clickjacking**: No click/fill/navigate primitives exist
8. **Clipboard Injection**: Pasted content is sanitized and fenced

### Trust Boundaries

- **Trusted**: Side panel (operator input)
- **Untrusted**: Tab content, clipboard, network responses
- **Data-Only**: Content scripts can only send data, never receive commands

## Installation & Local Model Setup

### Development (Unpacked Extension)

1. Open `chrome://extensions/` in Chromium / Google Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked**.
4. Select `extensions/sentinel-operator-bridge/`.
5. Click the Sentinel toolbar icon (or open the Side Panel) to launch `src/panel/panel.html`.

### Local Ollama Setup (Default Backend)

By default, `ModelAdapter` and the manifest CSP (`connect-src 'self' http://localhost:11434`) target a local Ollama instance:

```bash
ollama serve
ollama pull mistral
```

To use a custom endpoint, update **Model Backend URL** and **Model Name** in the **Settings** tab and explicitly opt in to the target hostname in your site/network allowlist configuration and manifest `connect-src` if required by CSP.

### Manual Browser Smoke-Test Checklist

1. **Page Scan & Injection Fixture**: Open a local HTML page containing hidden CSS (`display:none`, `font-size:0px`), zero-width characters, `<script>` tags, and `"ignore previous instructions"` text. Run **Scan Active Tab** in the **Page Scan** tab and verify `UNSAFE` verdict, stripped counts, and wrapped/sanitized output.
2. **Arm / Auto-Disarm**: Click **Arm Operator** in the **Command** tab, confirm the status pill switches to **Armed** with a countdown, and verify that expired timestamps or clicking **Disarm** block dangerous actions.
3. **Kill Switch Preemption**: Start an action loop or armed session and click **KILL** in the header; verify the status pill transitions to **Locked**, in-flight work aborts, and a `KILL_SWITCH` entry appears in **Audit Log**.
4. **MV3 Service Worker Sleep/Wake Hydration**: Allow the service worker to go idle (~30s in `chrome://extensions` service worker inspector), then trigger a command or tab switch in the side panel and verify `ping` / state hydration restores `armed`, `armedUntil`, and `killSwitch` cleanly from `chrome.storage.session`.

### Production

Package the extension and distribute via Chrome Web Store or enterprise policy.

## Testing

```bash
# Install devDependencies and run lint + unit tests
npm install
npm run lint
npm test

# Run Phase 4 verification scripts
node verification_tests/load_extension.js
node verification_tests/sidepanel_test.js
node verification_tests/injection_test.js
node verification_tests/service_worker_test.js
node verification_tests/kill_switch_test.js
```

The test suite includes **73 unit tests** across 6 test files in `tests/` plus **19 verification checks** in `verification_tests/`, covering:
- Fail-closed sender validation, schema validation, and `armedUntil` expiry
- Entity decoding, text normalization, invisible/unicode-tag stripping
- Prompt-injection heuristics, hidden CSS removal, and secret redaction
- Bounded `ActionLoop` limits, kill-switch preemption, and dry-run mode
- Audit log rotation and recursive secret redaction

## Verification

The extension has been cross-validated against the original Python reference implementation (`sanitize_content.py`) on shared fixtures, producing **byte-identical findings** for:
- Dropped tags
- Dropped attributes
- Hidden character counts
- Injection locations
- Redaction counts
- Final verdict

## License

This extension is part of the BrowseSafe++ benchmark and is licensed under the same terms as the parent repository.

## Security Audit

- ✅ No `innerHTML` usage (verified by grep scan)
- ✅ No `eval` or `Function` usage
- ✅ No `document.write` or `document.writeIn`
- ✅ No dynamic script insertion
- ✅ Hardened CSP
- ✅ Least-privilege permissions
- ✅ Operator-only command gate
- ✅ textContent-only DOM writes
