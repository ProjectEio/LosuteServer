package channel

import (
	"os"
	"testing"
)

func TestLive(t *testing.T) {
	if os.Getenv("LOSUTE_LIVE") == "" {
		t.Skip("opt-in live test")
	}
	pub, err := os.ReadFile("../servers/hq1/public.pem")
	if err != nil {
		t.Fatal(err)
	}
	for _, scheme := range []string{"wss", "https"} {
		t.Run(scheme, func(t *testing.T) {
			check(t, Server{ID: "hq1", PublicKey: string(pub), Endpoints: []string{scheme + "://ai.huiqing.cyou/losute/"}}, false)
		})
	}
}
