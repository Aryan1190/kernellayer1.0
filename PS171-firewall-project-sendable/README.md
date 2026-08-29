# PS171 Local Privacy & Safety Firewall

Lightweight on-device privacy and security layer for browser agents.

PS171 is a security wall, not a general browser agent. It collects bounded structured DOM context locally, treats page content as untrusted, detects sensitive data and prompt injection, emits minimum-necessary sanitized context, and governs proposed actions with deterministic `ALLOW`, `SANITIZE`, `CONFIRM`, or `BLOCK` decisions.

## Architecture

`content script → service worker → local detection/sanitization/policy → popup dashboard`

The normal perception route is DOM → deterministic rules → local SmolVLM visual scan → policy. SmolVLM-256M-Instruct is loaded through Transformers.js with the official q4 ONNX vision and decoder exports. The model is downloaded once and cached locally by the browser; page screenshots remain on-device. Model output is advisory evidence only and cannot execute actions or weaken deterministic policy.

KernelLayer also includes a bounded task controller in the extension popup. Enter a task such as “open the search result for Example and find the shipping policy”. It repeatedly observes the current tab, sends only a redacted screenshot to SmolVLM, matches the sanitized DOM to a real element ID, and routes navigation/click/scroll actions through the firewall. Passwords, payment details, tokens, and other detected sensitive values stay out of the agent payload. Sends and other external side effects require confirmation; payments, transfers, deletes, and sensitive controls are blocked.

## Install and verify

Requires Node.js 20+, npm, and Chrome/Chromium.

```powershell
npm install --cache .npm-cache
npm run typecheck
npm test
npm run lint
npm run build
```

`npm run test:integration` builds first and runs the Playwright fixture/package checks. On this Windows host it uses the installed Chrome executable automatically; set `PS171_BROWSER_EXECUTABLE` to override it. The automated environment does not expose unpacked MV3 workers reliably, so verify the live extension manually as described below.

## Load the extension

1. Run `npm run build`.
2. Open `chrome://extensions`.
3. Enable Developer mode.
4. Choose Load unpacked and select the absolute `dist/extension` directory.
5. Open `test-sites/basic/index.html` through `npm run serve:test-site`, then click the PS171 toolbar icon.

Useful fixtures are `/basic/`, `/malicious/`, and `/visual/`. The popup shows sensor counts, decision, evidence, backend readiness, and local-only status.

## Model setup and offline behavior

`npm run setup:model` records the pinned model configuration. On the first protected page, the extension downloads the model weights and caches them locally; subsequent inference is local and works without sending page data to a server. WebGPU is used when available and WASM is the compatibility fallback. If the model is unavailable, deterministic protection remains active and never treats the missing model as permission to proceed.

## Add detectors and policy rules

Add deterministic patterns in `extension/src/security/pii.ts`, return typed `Detection` objects, and add regression tests in `tests/core.test.ts`. Add inspectable policy rules in `extension/src/policy/policy.ts`; ML evidence must remain advisory and cannot execute actions directly. Keep audit evidence free of raw secrets.

## Security assumptions and limitations

Page text, hidden content, reviews, and iframe metadata are untrusted. No detector is perfect and this project makes no 100% security or injection-detection claim. The MVP requests `<all_urls>` for the browser sensor; a store-ready release should narrow host matches and review permissions. The VLM is intentionally advisory and deterministic policy remains authoritative.

See [docs/architecture.md](docs/architecture.md), [docs/threat-model.md](docs/threat-model.md), [docs/security.md](docs/security.md), [docs/model.md](docs/model.md), and [docs/judge-qa.md](docs/judge-qa.md).
