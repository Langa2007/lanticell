package clientconsistency

import (
	"context"
	"strings"
	"time"

	"github.com/lanticell/bot-engine/state"
	detectorsdk "github.com/lanticell/detector-sdk"
)

// Detector evaluates protocol/header consistency and mid-session attribute drift
// while tolerating African proxy-compressed mobile browsers.
type Detector struct {
	Store *state.MemoryStore
}

func New() *Detector { return &Detector{} }

func NewWithStore(st *state.MemoryStore) *Detector {
	return &Detector{Store: st}
}

func (d *Detector) Name() string { return "client_consistency" }

func (d *Detector) Evaluate(_ context.Context, req detectorsdk.RequestFeatures) detectorsdk.Signal {
	// Detect mid-session User-Agent / Accept-Language drift (token harvester / proxy-bridge replay)
	if d.Store != nil && req.SessionKey != "" {
		attr := strings.ToLower(req.UserAgent) + "|" + strings.ToLower(req.Headers["Accept-Language"])
		if d.Store.CheckAndSetSessionAttribute(req.SiteID+":"+req.SessionKey, attr) {
			return detectorsdk.Signal{
				Detector:   d.Name(),
				Score:      0.85,
				Confidence: 0.90,
				ReasonCode: "session_attribute_drift",
				TTL:        15 * time.Minute,
			}
		}
	}

	if req.RouteType == "api" || req.RouteType == "webhook" || !req.IsBrowserRoute {
		return detectorsdk.Signal{Detector: d.Name(), Score: 0, Confidence: 0.9, ReasonCode: "non_browser_route"}
	}

	ua := strings.ToLower(req.UserAgent)
	if ua == "" {
		return detectorsdk.Signal{
			Detector:   d.Name(),
			Score:      0.50,
			Confidence: 0.80,
			ReasonCode: "missing_user_agent",
			TTL:        5 * time.Minute,
		}
	}

	// Explicitly tolerate Opera Mini, UC Browser, and mobile carrier proxies
	if strings.Contains(ua, "opera mini") || strings.Contains(ua, "ucbrowser") || req.Headers["X-OperaMini-Features"] != "" {
		return detectorsdk.Signal{Detector: d.Name(), Score: 0, Confidence: 0.95, ReasonCode: "proxy_compressed_browser_allowed"}
	}

	// Scripted HTTP clients hitting browser routes
	scripted := []string{"python-requests", "aiohttp", "scrapy", "go-http-client", "curl/", "wget/", "headlesschrome"}
	for _, marker := range scripted {
		if strings.Contains(ua, marker) {
			return detectorsdk.Signal{
				Detector:   d.Name(),
				Score:      0.75,
				Confidence: 0.90,
				ReasonCode: "scripted_client_on_browser_route",
				Evidence:   map[string]string{"marker": marker},
				TTL:        10 * time.Minute,
			}
		}
	}

	// Browser UA claim missing basic Accept header
	if strings.Contains(ua, "mozilla/5.0") && req.Headers["Accept"] == "" && req.Headers["Accept-Language"] == "" {
		return detectorsdk.Signal{
			Detector:   d.Name(),
			Score:      0.45,
			Confidence: 0.70,
			ReasonCode: "inconsistent_browser_headers",
			TTL:        5 * time.Minute,
		}
	}

	return detectorsdk.Signal{Detector: d.Name(), Score: 0, Confidence: 0.85, ReasonCode: "consistent_client"}
}
