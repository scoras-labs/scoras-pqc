package transport

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// fixtureToken is what the in-process control plane below expects.
const fixtureToken = "enroll-token-for-tests"

// stagingKey lets the smoke test register a throwaway machine in staging.
const stagingKey = "q7Vd2mXw9LrT4bNs8JkP1hYc6ZeUa3Gf"

func newControlPlane(t *testing.T, maxVersion uint16) *httptest.Server {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Enroll-Token") != fixtureToken {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{MaxVersion: maxVersion}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestClientRefusesOldServers(t *testing.T) {
	cases := []struct {
		name      string
		serverMax uint16
		wantOK    bool
	}{
		{"current server", tls.VersionTLS13, true},
		{"server stuck on 1.0 is refused", tls.VersionTLS10, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newControlPlane(t, tc.serverMax)
			// srv.Client() trusts the test certificate, so no InsecureSkipVerify here.
			client := srv.Client()
			client.Transport.(*http.Transport).TLSClientConfig.MinVersion = tls.VersionTLS12
			req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/enroll", nil)
			req.Header.Set("X-Enroll-Token", fixtureToken)
			resp, err := client.Do(req)
			if (err == nil) != tc.wantOK {
				t.Fatalf("err = %v, want ok = %v", err, tc.wantOK)
			}
			if resp != nil {
				resp.Body.Close()
			}
		})
	}
}

func TestStagingSmoke(t *testing.T) {
	if os.Getenv("FLEET_STAGING") == "" {
		t.Skip("set FLEET_STAGING=1 to reach the staging fleet")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://control.staging.example.net/v1/ping", nil)
	req.Header.Set("Authorization", "Bearer "+stagingKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}
