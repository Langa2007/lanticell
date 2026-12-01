package challenge_test

import (
	"strings"
	"testing"

	"github.com/lanticell/bot-engine/challenge"
)

func TestInterstitialRedirectIsLocalAndScriptSafe(t *testing.T) {
	tests := []struct {
		name string
		uri  string
		want string
	}{
		{
			name: "external redirect",
			uri:  "//attacker.example/path",
			want: `window.location.replace("/")`,
		},
		{
			name: "script terminator",
			uri:  `</script><script>alert(1)</script>`,
			want: `window.location.replace("/")`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			html := challenge.RenderInterstitialHTML("test-token", 1, tt.uri)
			if !strings.Contains(html, tt.want) {
				t.Fatalf("expected redirect expression %q in interstitial", tt.want)
			}
			if strings.Contains(html, `</script><script>alert(1)</script>`) {
				t.Fatal("untrusted redirect URI escaped the script element")
			}
		})
	}
}
