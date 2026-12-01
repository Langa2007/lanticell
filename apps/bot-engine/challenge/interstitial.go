package challenge

import (
	"fmt"
	"html"
)

// RenderInterstitialHTML returns a self-contained HTML + WebCrypto SHA-256 Proof-of-Work page.
// It uses zero third-party scripts or external CAPTCHA services.
func RenderInterstitialHTML(token string, difficulty int, originalURI string) string {
	safeURI := html.EscapeString(originalURI)
	if safeURI == "" {
		safeURI = "/"
	}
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
            body: JSON.stringify({ token: token, solution: String(nonce) })
          });
          if (res.ok) {
            window.location.replace(%q);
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
`, safeURI, token, difficulty, originalURI)
}
