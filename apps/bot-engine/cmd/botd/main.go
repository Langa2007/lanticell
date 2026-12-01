package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lanticell/bot-engine/challenge"
	"github.com/lanticell/bot-engine/detector/accountabuse"
	"github.com/lanticell/bot-engine/detector/clientconsistency"
	"github.com/lanticell/bot-engine/detector/rate"
	"github.com/lanticell/bot-engine/detector/reputation"
	"github.com/lanticell/bot-engine/detector/scraping"
	"github.com/lanticell/bot-engine/detector/sequence"
	"github.com/lanticell/bot-engine/scoring"
	"github.com/lanticell/bot-engine/state"
	detectorsdk "github.com/lanticell/detector-sdk"
)

func main() {
	port := envOr("BOTD_PORT", "8090")
	secret := []byte(envOr("BOT_CHALLENGE_SECRET", "dev-bot-challenge-secret-32bytes"))

	srv := NewBotServer(secret)
	httpSrv := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
	}
	log.Printf("lanticell botd listening on :%s", port)
	log.Fatal(httpSrv.ListenAndServe())
}

// BotServer serves bot evaluation, NGINX auth_request checks, and inbuilt PoW challenges.
type BotServer struct {
	Agg            *scoring.Aggregator
	Rep            *reputation.Detector
	Chal           *challenge.Manager
	EvalCount      atomic.Int64
	ChallengeCount atomic.Int64
	BlockCount     atomic.Int64
}

func NewBotServer(secret []byte) *BotServer {
	mem := state.NewMemoryStore(20000)
	rep := reputation.New()
	agg := scoring.NewAggregator(
		rate.New(mem, 10*time.Second, 30),
		sequence.New(mem),
		clientconsistency.NewWithStore(mem),
		accountabuse.New(mem, 1*time.Minute, 8),
		scraping.New(mem, 1*time.Minute, 40),
		rep,
	)
	return &BotServer{
		Agg:  agg,
		Rep:  rep,
		Chal: challenge.NewManager(secret, 3, 30*time.Minute),
	}
}

func (s *BotServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprintf(w, "# TYPE lanticell_botd_evaluations_total counter\nlanticell_botd_evaluations_total %d\n", s.EvalCount.Load())
		fmt.Fprintf(w, "# TYPE lanticell_botd_challenges_issued_total counter\nlanticell_botd_challenges_issued_total %d\n", s.ChallengeCount.Load())
		fmt.Fprintf(w, "# TYPE lanticell_botd_blocks_total counter\nlanticell_botd_blocks_total %d\n", s.BlockCount.Load())
	})

	// Direct JSON evaluation API
	mux.HandleFunc("POST /evaluate", s.handleEvaluate)

	// NGINX ngx_http_auth_request_module endpoint
	mux.HandleFunc("/auth-check", s.handleAuthCheck)

	// Browser-facing inbuilt JS Proof-of-Work challenge interstitial & verification
	mux.HandleFunc("GET /_lanticell/challenge", s.handleChallengePage)
	mux.HandleFunc("POST /_lanticell/challenge/verify", s.handleChallengeVerify)
	mux.HandleFunc("POST /challenge/verify", s.handleChallengeVerify)

	// Threat-intel feed ingestion (CrowdSec / custom prefixes)
	mux.HandleFunc("POST /reputation/upsert", s.handleReputationUpsert)

	return mux
}

func (s *BotServer) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Features detectorsdk.RequestFeatures `json:"features"`
		Policy   scoring.SiteBotPolicy       `json:"policy"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if req.Features.Timestamp.IsZero() {
		req.Features.Timestamp = time.Now().UTC()
	}
	if req.Policy.Mode == "" {
		req.Policy.Mode = "observe"
	}
	dec := s.Agg.Evaluate(r.Context(), req.Features, req.Policy)
	s.EvalCount.Add(1)
	resp := map[string]any{"decision": dec}
	if dec.Action == "challenge" {
		s.ChallengeCount.Add(1)
		bind := challenge.ClientBinding{
			SiteID:       req.Features.SiteID,
			ClientPrefix: req.Features.ClientPrefix,
			UserAgent:    req.Features.UserAgent,
			AcceptLang:   req.Features.Headers["Accept-Language"],
		}
		resp["challenge_token"] = s.Chal.CreateChallenge(bind, req.Features.Timestamp)
		resp["difficulty"] = s.Chal.Difficulty
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *BotServer) handleAuthCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Millisecond)
	defer cancel()

	now := time.Now().UTC()
	origURI := r.Header.Get("X-Original-URI")
	if origURI == "" {
		origURI = r.URL.RequestURI()
	}
	origMethod := r.Header.Get("X-Original-Method")
	if origMethod == "" {
		origMethod = r.Method
	}

	parsedURI, _ := url.ParseRequestURI(origURI)
	routePath := "/"
	var qKeys []string
	if parsedURI != nil {
		if parsedURI.Path != "" {
			routePath = parsedURI.Path
		}
		for k := range parsedURI.Query() {
			qKeys = append(qKeys, k)
		}
	}

	clientIP := extractClientIP(r)
	prefix := toClientPrefix(clientIP)
	ua := r.Header.Get("User-Agent")
	siteID := r.Header.Get("X-Lanticell-Site-ID")
	acceptLang := r.Header.Get("Accept-Language")
	bind := challenge.ClientBinding{
		SiteID:       siteID,
		Host:         r.Host,
		ClientPrefix: prefix,
		UserAgent:    ua,
		AcceptLang:   acceptLang,
	}

	hasClearance := false
	sessionKey := r.Header.Get("X-Lanticell-Session-Key")
	if c, err := r.Cookie("lanticell_clearance"); err == nil {
		hasClearance = s.Chal.VerifyClearance(c.Value, bind, now)
		if sessionKey == "" {
			sessionKey = c.Value
		}
	}

	routeType := classifyRoute(routePath)
	isBrowser := routeType != "api" && routeType != "webhook" && !strings.HasPrefix(routePath, "/api/")

	features := detectorsdk.RequestFeatures{
		TenantID:       r.Header.Get("X-Lanticell-Tenant-ID"),
		SiteID:         siteID,
		CorrelationID:  r.Header.Get("X-Request-ID"),
		Method:         origMethod,
		Route:          routePath,
		RouteType:      routeType,
		QueryKeys:      qKeys,
		ClientPrefix:   prefix,
		SessionKey:     sessionKey,
		UserAgent:      ua,
		Headers:        map[string]string{"Accept": r.Header.Get("Accept"), "Accept-Language": acceptLang, "X-OperaMini-Features": r.Header.Get("X-OperaMini-Features")},
		IsBrowserRoute: isBrowser,
		HasClearance:   hasClearance,
		Timestamp:      now,
	}

	mode := r.Header.Get("X-Lanticell-Bot-Mode")
	if mode == "" {
		mode = "observe"
	}
	var allowBots []string
	if raw := r.Header.Get("X-Lanticell-Allowlisted-Bots"); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			if t := strings.TrimSpace(item); t != "" {
				allowBots = append(allowBots, t)
			}
		}
	}

	dec := s.Agg.Evaluate(ctx, features, scoring.SiteBotPolicy{
		Mode:            mode,
		AllowlistedBots: allowBots,
	})
	s.EvalCount.Add(1)

	w.Header().Set("X-Lanticell-Bot-Action", dec.Action)
	w.Header().Set("X-Lanticell-Bot-Score", fmt.Sprintf("%.2f", dec.RiskScore))
	w.Header().Set("X-Lanticell-Bot-Reasons", strings.Join(dec.ReasonCodes, ","))

	switch dec.Action {
	case "challenge":
		s.ChallengeCount.Add(1)
		tok := s.Chal.CreateChallenge(bind, now)
		w.Header().Set("X-Lanticell-Challenge-Token", tok)
		w.WriteHeader(http.StatusUnauthorized) // NGINX error_page 401 -> @lanticell_challenge
	case "block", "rate_limit":
		s.BlockCount.Add(1)
		w.WriteHeader(http.StatusForbidden) // NGINX error_page 403 -> @lanticell_blocked
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func (s *BotServer) handleChallengePage(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	prefix := toClientPrefix(extractClientIP(r))
	ua := r.Header.Get("User-Agent")
	origURI := r.Header.Get("X-Original-URI")
	if origURI == "" {
		origURI = r.URL.Query().Get("next")
	}
	if origURI == "" || !strings.HasPrefix(origURI, "/") {
		origURI = "/"
	}
	bind := challenge.ClientBinding{
		SiteID:       r.Header.Get("X-Lanticell-Site-ID"),
		Host:         r.Host,
		ClientPrefix: prefix,
		UserAgent:    ua,
		AcceptLang:   r.Header.Get("Accept-Language"),
	}
	token := s.Chal.CreateChallenge(bind, now)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(challenge.RenderInterstitialHTML(token, s.Chal.Difficulty, origURI)))
}

func (s *BotServer) handleChallengeVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token     string                     `json:"token"`
		Solution  string                     `json:"solution"`
		Telemetry challenge.BrowserTelemetry `json:"telemetry"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	bind := challenge.ClientBinding{
		SiteID:       r.Header.Get("X-Lanticell-Site-ID"),
		Host:         r.Host,
		ClientPrefix: toClientPrefix(extractClientIP(r)),
		UserAgent:    r.Header.Get("User-Agent"),
		AcceptLang:   r.Header.Get("Accept-Language"),
	}
	cookie, ok := s.Chal.VerifyPoW(req.Token, req.Solution, bind, req.Telemetry, time.Now().UTC())
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid, replayed, or spoofed challenge verification"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "lanticell_clearance",
		Value:    cookie,
		Path:     "/",
		MaxAge:   int(s.Chal.TTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "clearance_cookie": cookie})
}

func (s *BotServer) handleReputationUpsert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Prefix     string  `json:"prefix"`
		Source     string  `json:"source"`
		Confidence float64 `json:"confidence"`
		TTLSeconds int     `json:"ttl_seconds"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if req.Prefix == "" || req.TTLSeconds <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "prefix and positive ttl_seconds required"})
		return
	}
	s.Rep.Upsert(req.Prefix, reputation.FeedEntry{
		Source:     req.Source,
		Confidence: req.Confidence,
		ExpiresAt:  time.Now().UTC().Add(time.Duration(req.TTLSeconds) * time.Second),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func extractClientIP(r *http.Request) string {
	if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
		return xr
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func toClientPrefix(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ipStr
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	_, ipNet, err := net.ParseCIDR(ip.String() + "/64")
	if err != nil {
		return ipStr
	}
	return ipNet.String()
}

func classifyRoute(p string) string {
	switch {
	case strings.HasPrefix(p, "/api/webhooks/"):
		return "webhook"
	case strings.Contains(p, "/login") || strings.HasPrefix(p, "/api/v1/auth/"):
		return "login"
	case strings.Contains(p, "/otp") || strings.Contains(p, "/reset-password"):
		return "auth_otp"
	case strings.Contains(p, "/checkout") || strings.Contains(p, "/transfer"):
		return "checkout"
	case strings.Contains(p, "/search"):
		return "search"
	case strings.HasPrefix(p, "/api/"):
		return "api"
	default:
		return "public"
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
