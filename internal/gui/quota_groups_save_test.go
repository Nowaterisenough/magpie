package gui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/yetone/magpie/internal/provider"
)

// A custom provider's quota groups are saved as the editor sends them,
// kept by a save that doesn't send them (the TUI's, the CLI's, an editor
// from before them), and gone when sent as none.
func TestProviderSaveQuotaGroups(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	mux := http.NewServeMux()
	providerRoutes(mux, nil)
	post := func(body string) {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/provider/save", strings.NewReader(body)))
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	groupsOf := func() []provider.QuotaGroup {
		t.Helper()
		p, err := provider.Find("relay")
		if err != nil {
			t.Fatal(err)
		}
		return p.QuotaGroups
	}
	post(`{"id":"relay","name":"Relay","key":"sk-r","chat":"http://127.0.0.1:1/v1","icon":"generic","new":true,"balanceURL":"http://127.0.0.1:1/balance","balancePath":"left",` +
		`"quotaGroups":[{"name":" Month ","used":"$month.used","limit":"month.limit","statsOnly":true},{"name":"Overseas","used":"over.used","limit":"50","models":["claude-sonnet-4.5"],"alert":80},{"name":"","used":"x"}]}`)
	gs := groupsOf()
	if len(gs) != 2 || gs[0].Name != "Month" || !gs[0].StatsOnly || gs[1].Alert != 80 || len(gs[1].Models) != 1 {
		t.Fatalf("saved %+v", gs)
	}
	post(`{"id":"relay","from":"relay","name":"Relay","key":"","chat":"http://127.0.0.1:1/v1","icon":"generic","balanceURL":"http://127.0.0.1:1/balance","balancePath":"left","models":[],"headers":{}}`)
	if got := groupsOf(); len(got) != 2 || got[1].Name != "Overseas" {
		t.Errorf("a save without them: %+v", got)
	}
	post(`{"id":"relay","from":"relay","name":"Relay","key":"","chat":"http://127.0.0.1:1/v1","icon":"generic","quotaGroups":[],"models":[],"headers":{}}`)
	if got := groupsOf(); len(got) != 0 {
		t.Errorf("sent as none: %+v", got)
	}
}

func TestQuotaLoginApprovalFromLocalEditor(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	g := provider.QuotaGroup{Name: "Week", URL: "https://quota.example/week", LoginPath: "/login", KeyField: "apiKey", TokenField: "token", TokenHeader: "X-Session", Used: "percent%"}
	if err := provider.Save(provider.Provider{ID: "relay", Name: "Relay", Key: "fixture-key", Chat: "https://relay.example/v1", QuotaGroups: []provider.QuotaGroup{g}}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	providerRoutes(mux, nil)
	post := func(peer, login string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/provider/quota-login", strings.NewReader(`{"id":"relay","quotaLogin":{"group":"Week","url":"`+login+`"}}`))
		r.RemoteAddr = peer
		mux.ServeHTTP(w, r)
		return w.Code
	}
	const local = "127.0.0.1:1234"
	const url = "https://quota.example/login"
	if post("192.0.2.1:1234", url) != http.StatusForbidden {
		t.Error("remote approval")
	}
	if post(local, "https://other.example/login") == http.StatusOK {
		t.Error("approved a different address")
	}
	if post(local, url) != http.StatusOK || post(local, "") != http.StatusOK {
		t.Error("local approval or revocation failed")
	}
}
