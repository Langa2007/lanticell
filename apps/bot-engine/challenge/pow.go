package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ClientBinding captures request attributes bound into challenge tokens and clearance cookies
// to prevent harvested tokens from being replayed across sites, IPs, or headless HTTP clients.
type ClientBinding struct {
	SiteID        string
	Host          string
	ClientPrefix  string
	UserAgent     string
	AcceptLang    string
}

// BrowserTelemetry captures non-invasive integrity signals collected by the interstitial JS
// to detect iframe/srcdoc embedding, webdriver automation, and extension JS API overrides.
type BrowserTelemetry struct {
	TopFrame         bool `json:"top_frame"`
	NativeFnIntact   bool `json:"native_fn_intact"`
	NoWebdriver      bool `json:"no_webdriver"`
	ViewportCoherent bool `json:"viewport_coherent"`
	PaintFrames      int  `json:"paint_frames"`
}

// Manager issues and verifies single-use Proof-of-Work challenges and bound clearance cookies.
type Manager struct {
	Secret     []byte
	Difficulty int
	TTL        time.Duration

	mu         sync.Mutex
	usedTokens map[string]int64 // nonce -> expiry unix timestamp (prevents token replay)
}

func NewManager(secret []byte, difficulty int, ttl time.Duration) *Manager {
	if difficulty < 1 || difficulty > 6 {
		difficulty = 3
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	return &Manager{
		Secret:     secret,
		Difficulty: difficulty,
		TTL:        ttl,
		usedTokens: make(map[string]int64),
	}
}

func (b ClientBinding) fingerprint() string {
	raw := strings.Join([]string{
		b.SiteID,
		strings.ToLower(b.Host),
		b.ClientPrefix,
		b.UserAgent,
		strings.ToLower(b.AcceptLang),
	}, "|")
	return hashShort(raw)
}

// CreateChallenge generates a stateless single-use PoW token bound to ClientBinding.
func (m *Manager) CreateChallenge(bind ClientBinding, now time.Time) string {
	exp := now.Add(5 * time.Minute).Unix()
	nonceBytes := make([]byte, 8)
	_, _ = rand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes)
	payload := fmt.Sprintf("%d|%s|%s", exp, nonce, bind.fingerprint())
	sig := m.sign(payload)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig
}

// VerifyPoW verifies the single-use challenge token, browser integrity telemetry, and PoW solution,
// returning a bound clearance cookie value.
func (m *Manager) VerifyPoW(token, solution string, bind ClientBinding, tel BrowserTelemetry, now time.Time) (string, bool) {
	if !tel.TopFrame || !tel.NativeFnIntact || !tel.NoWebdriver || !tel.ViewportCoherent || tel.PaintFrames < 1 {
		return "", false
	}

	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return "", false
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	payload := string(rawPayload)
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(m.sign(payload))) != 1 {
		return "", false
	}
	fields := strings.Split(payload, "|")
	if len(fields) != 3 {
		return "", false
	}
	exp, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || now.Unix() > exp {
		return "", false
	}
	nonce := fields[1]
	if fields[2] != bind.fingerprint() {
		return "", false
	}

	sum := sha256.Sum256([]byte(token + ":" + solution))
	hexSum := hex.EncodeToString(sum[:])
	if !strings.HasPrefix(hexSum, strings.Repeat("0", m.Difficulty)) {
		return "", false
	}

	// Enforce single-use token redemption
	if !m.markTokenUsed(nonce, exp, now.Unix()) {
		return "", false
	}

	cookieExp := now.Add(m.TTL).Unix()
	cookiePayload := fmt.Sprintf("%d|%s", cookieExp, bind.fingerprint())
	cookie := base64.RawURLEncoding.EncodeToString([]byte(cookiePayload)) + "." + m.sign(cookiePayload)
	return cookie, true
}

// VerifyClearance validates an existing clearance cookie against the exact ClientBinding.
func (m *Manager) VerifyClearance(cookie string, bind ClientBinding, now time.Time) bool {
	parts := strings.Split(cookie, ".")
	if len(parts) != 2 {
		return false
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	payload := string(rawPayload)
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(m.sign(payload))) != 1 {
		return false
	}
	fields := strings.Split(payload, "|")
	if len(fields) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || now.Unix() > exp {
		return false
	}
	return fields[1] == bind.fingerprint()
}

func (m *Manager) markTokenUsed(nonce string, exp, nowUnix int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.usedTokens) > 10000 {
		for k, v := range m.usedTokens {
			if v < nowUnix {
				delete(m.usedTokens, k)
			}
		}
	}
	if _, alreadyUsed := m.usedTokens[nonce]; alreadyUsed {
		return false
	}
	m.usedTokens[nonce] = exp
	return true
}

func (m *Manager) sign(data string) string {
	mac := hmac.New(sha256.New, m.Secret)
	mac.Write([]byte(data))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func hashShort(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:12])
}
