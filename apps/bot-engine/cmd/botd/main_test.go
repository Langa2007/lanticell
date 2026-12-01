package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNginxAuthCheckChallengeAndClearanceFlow(t *testing.T) {
	srv := NewBotServer([]byte("test-challenge-secret-32-bytes!!"))
	h := srv.Handler()

	// 1. Scripted client hitting enforced browser route gets 401 -> challenge interstitial
	req := httptest.NewRequest(http.MethodGet, "/auth-check", nil)
	req.Header.Set("X-Original-URI", "/checkout?item=1")
	req.Header.Set("X-Original-Method", "GET")
	req.Header.Set("X-Real-IP", "198.51.100.42")
	req.Header.Set("User-Agent", "python-requests/2.32.3")
	req.Header.Set("X-Lanticell-Site-ID", "s1")
	req.Header.Set("X-Lanticell-Bot-Mode", "enforce")

	// Boost score slightly via reputation hit so scripted UA triggers challenge
	upBody, _ := json.Marshal(map[string]any{
		"prefix":      "198.51.100.0/24",
		"source":      "crowdsec",
		"confidence":  0.9,
		"ttl_seconds": 300,
	})
	upReq := httptest.NewRequest(http.MethodPost, "/reputation/upsert", bytes.NewReader(upBody))
	upRec := httptest.NewRecorder()
	h.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on reputation upsert, got %d", upRec.Code)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 challenge trigger for scripted bot, got %d (action=%s)", rec.Code, rec.Header().Get("X-Lanticell-Bot-Action"))
	}

	// 2. Fetch HTML interstitial page and verify anti-framing + integrity checks
	pageReq := httptest.NewRequest(http.MethodGet, "/_lanticell/challenge", nil)
	pageReq.Header.Set("X-Real-IP", "198.51.100.42")
	pageReq.Header.Set("User-Agent", "python-requests/2.32.3")
	pageReq.Header.Set("X-Original-URI", "/checkout?item=1")
	pageReq.Header.Set("X-Lanticell-Site-ID", "s1")
	pageRec := httptest.NewRecorder()
	h.ServeHTTP(pageRec, pageReq)
	if pageRec.Code != http.StatusTooManyRequests || !strings.Contains(pageRec.Body.String(), "crypto.subtle.digest") {
		t.Fatalf("expected HTML PoW page, got %d", pageRec.Code)
	}
	if pageRec.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(pageRec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("expected DENY and frame-ancestors 'none' headers on challenge page")
	}
	if !strings.Contains(pageRec.Body.String(), "Function.prototype.toString") {
		t.Fatalf("expected native function integrity check in interstitial JS")
	}

	// 3. Solve PoW challenge via /_lanticell/challenge/verify with valid telemetry
	tok := rec.Header().Get("X-Lanticell-Challenge-Token")
	var sol string
	for i := 0; i < 1000000; i++ {
		cand := fmt.Sprintf("%d", i)
		sum := sha256.Sum256([]byte(tok + ":" + cand))
		if strings.HasPrefix(hex.EncodeToString(sum[:]), "000") {
			sol = cand
			break
		}
	}
	if sol == "" {
		t.Fatalf("failed to solve 3-nibble PoW")
	}
	verBody, _ := json.Marshal(map[string]any{
		"token":         tok,
		"solution":      sol,
		"site_id":       "spoofed-site",
		"client_prefix": "203.0.113.0/24",
		"user_agent":    "spoofed-agent",
		"telemetry": map[string]any{
			"top_frame":         true,
			"native_fn_intact":  true,
			"no_webdriver":      true,
			"viewport_coherent": true,
			"paint_frames":      2,
		},
	})
	verReq := httptest.NewRequest(http.MethodPost, "/_lanticell/challenge/verify", bytes.NewReader(verBody))
	verReq.Header.Set("X-Real-IP", "198.51.100.42")
	verReq.Header.Set("User-Agent", "python-requests/2.32.3")
	verReq.Header.Set("X-Lanticell-Site-ID", "s1")
	verRec := httptest.NewRecorder()
	h.ServeHTTP(verRec, verReq)
	if verRec.Code != http.StatusOK {
		t.Fatalf("expected 200 verifying PoW, got %d: %s", verRec.Code, verRec.Body.String())
	}

	// Replay of the exact same token must be rejected
	replayReq := httptest.NewRequest(http.MethodPost, "/_lanticell/challenge/verify", bytes.NewReader(verBody))
	replayReq.Header.Set("X-Real-IP", "198.51.100.42")
	replayReq.Header.Set("User-Agent", "python-requests/2.32.3")
	replayReq.Header.Set("X-Lanticell-Site-ID", "s1")
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on replayed PoW token, got %d", replayRec.Code)
	}
	cookies := verRec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "lanticell_clearance" {
		t.Fatalf("expected lanticell_clearance cookie")
	}

	// 4. Subsequent /auth-check with clearance cookie lowers risk and passes (200)
	req2 := httptest.NewRequest(http.MethodGet, "/auth-check", nil)
	req2.Header.Set("X-Original-URI", "/checkout?item=1")
	req2.Header.Set("X-Original-Method", "GET")
	req2.Header.Set("X-Real-IP", "198.51.100.42")
	req2.Header.Set("User-Agent", "python-requests/2.32.3")
	req2.Header.Set("X-Lanticell-Site-ID", "s1")
	req2.Header.Set("X-Lanticell-Bot-Mode", "enforce")
	req2.AddCookie(cookies[0])
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 after clearance cookie, got %d (action=%s)", rec2.Code, rec2.Header().Get("X-Lanticell-Bot-Action"))
	}
}
