package challenge

import (
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"strings"
)

// RenderInterstitialHTML returns a self-contained HTML + WebCrypto SHA-256 Proof-of-Work page.
// It validates top-frame ownership, native function integrity (Function.prototype.toString),
// WebDriver absence, viewport coherence, and animation paint frames before submitting.
func RenderInterstitialHTML(token string, difficulty int, originalURI string) string {
	parsedURI, err := url.ParseRequestURI(originalURI)
	if err != nil || parsedURI.IsAbs() || parsedURI.Host != "" || !strings.HasPrefix(parsedURI.Path, "/") || strings.HasPrefix(parsedURI.Path, "//") || strings.Contains(parsedURI.Path, "\\") {
		originalURI = "/"
	}
	safeURI := html.EscapeString(originalURI)
	if safeURI == "" {
		safeURI = "/"
	}
	redirectURI, _ := json.Marshal(originalURI)
	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Security Check — Lanticell</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; display: grid; place-items: center; min-height: 100vh; margin: 0; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 2rem; max-width: 420px; text-align: center; }
    h1 { font-size: 1.25rem; margin: 0 0 0.75rem; }
    p { color: #cbd5e1; font-size: 0.95rem; line-height: 1.5; }
    .status { margin-top: 1rem; font-size: 0.85rem; color: #38bdf8; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Checking your browser</h1>
    <p>Lanticell is verifying your connection before forwarding you to <code>%s</code>.</p>
    <div id="status" class="status">Running verification...</div>
  </div>
  <script>
    (async function () {
      const token = %q;
      const difficulty = %d;
      const prefix = "0".repeat(difficulty);
      const statusEl = document.getElementById("status");
      const enc = new TextEncoder();

      function checkNativeIntact() {
        try {
          const fnToStr = Function.prototype.toString;
          const mmSrc = fnToStr.call(window.matchMedia);
          if (!mmSrc.includes("[native code]")) return false;
          if (Object.prototype.hasOwnProperty.call(window, "matchMedia")) return false;
          const uaDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, "userAgent");
          if (uaDesc && uaDesc.get && !fnToStr.call(uaDesc.get).includes("[native code]")) return false;
          return true;
        } catch (e) {
          return false;
        }
      }

      const paintFrames = await new Promise((resolve) => {
        let frames = 0;
        function step() {
          frames++;
          if (frames >= 2) resolve(frames);
          else requestAnimationFrame(step);
        }
        requestAnimationFrame(step);
      });

      const telemetry = {
        top_frame: window.top === window.self && location.origin !== "null",
        native_fn_intact: checkNativeIntact(),
        no_webdriver: !navigator.webdriver,
        viewport_coherent: window.outerWidth >= window.innerWidth && window.outerHeight >= window.innerHeight,
        paint_frames: paintFrames
      };

      for (let nonce = 0; nonce < 5000000; nonce++) {
        const data = enc.encode(token + ":" + nonce);
        const buf = await crypto.subtle.digest("SHA-256", data);
        const bytes = new Uint8Array(buf);
        let hex = "";
        for (let i = 0; i < bytes.length; i++) {
          hex += bytes[i].toString(16).padStart(2, "0");
        }
        if (hex.startsWith(prefix)) {
          statusEl.textContent = "Verified. Redirecting...";
          const res = await fetch("/_lanticell/challenge/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token: token, solution: String(nonce), telemetry: telemetry })
          });
          if (res.ok) {
            window.location.replace(%s);
            return;
          }
          break;
        }
      }
      statusEl.textContent = "Verification failed. Please reload to retry.";
    })();
  </script>
</body>
</html>
`, safeURI, token, difficulty, string(redirectURI))
}
