# Bot Challenge Hardening & Anti-Bypass Threat Model

This document captures adversarial techniques observed in browser-based Turnstile/bot-bypass pipelines (extension JS spoofing, CDP document overrides, `srcdoc` iframe token harvesters, token-broker replay servers, and pixel-matching auto-clickers) and how Lanticell's inbuilt bot engine defends against them.

| Bypass Technique | How Attackers Use It | Lanticell Defense |
|---|---|---|
| **Token Harvesting & Headless Replay** | Solve challenge once in a GUI browser, send token via WebSocket to headless HTTP scripts on other IPs/UAs | Single-use challenge token nonces (`usedTokens` replay guard); clearance cookies bound to `site_id`, `host`, `client_prefix`, `User-Agent`, and `Accept-Language`. |
| **Document Override & `srcdoc` Iframe Farm** | Intercept page via CDP `Fetch.fulfillRequest` and load challenge widget inside a minimal `srcdoc` iframe | HTTP `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'` on `/_lanticell/challenge`, plus JS `window.top === window.self` and `location.origin !== "null"` verification. |
| **Extension JS API Spoofing** | Override `window.matchMedia`, `navigator.*`, and patch `fn.toString` to return `[native code]` | Interstitial checks `Function.prototype.toString.call(window.matchMedia)` and `Object.prototype.hasOwnProperty.call(window, "matchMedia")`, `Navigator.prototype` getter integrity, `navigator.webdriver`, and `outerWidth >= innerWidth`. |
| **Proxy-Bridge Session Replay** | Route solver tabs through rotating proxies while replaying fixed session cookies/UAs | `clientconsistency` tracks per-session `(User-Agent, Accept-Language)` in `state.MemoryStore` and emits `session_attribute_drift` on mid-session changes. |
| **Pixel-Matching Auto-Clickers** | Screenshot static grey/white checkboxes at fixed coordinates and click with OS mouse events | Primary challenge uses WebCrypto SHA-256 PoW + `requestAnimationFrame` paint verification rather than a static RGB checkbox. |

## African Network Balance
- Never rely on invasive canvas/audio fingerprinting or long blocking CPU puzzles that hurt low-end Android devices.
- Keep PoW difficulty configurable (`1`–`6`, default `3`), exempt fintech webhooks (`/api/webhooks/*`), and tolerate Opera Mini / UC Browser proxy headers.
