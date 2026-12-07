package lists

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := "# comment\n1.2.3.4\n5.6.0.0/16\n\n10.0.0.0/8\n127.0.0.1\n0.0.0.0/0\n1.0.0.0/7\n2001:db8::/32\nfe80::1\n::/0\n<html>\n192.168.1.5\n::ffff:9.9.9.9\n"
	v4, bad, err := Parse(strings.NewReader(in), true)
	if err != nil || bad != 1 {
		t.Fatal(err, bad)
	}
	if fmt.Sprint(v4) != "[1.2.3.4/32 5.6.0.0/16 9.9.9.9/32]" {
		t.Fatalf("v4: %v", v4)
	}
	v6, _, _ := Parse(strings.NewReader(in), false)
	if fmt.Sprint(v6) != "[2001:db8::/32]" {
		t.Fatalf("v6: %v", v6)
	}
}

func TestFetchAndToken(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/ipv64_blocklist_v4_test.txt":
			if r.Header.Get("If-None-Match") == `"e1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"e1"`)
			fmt.Fprint(w, "198.51.100.0/25\n198.51.100.128/25\n203.0.113.9\n")
		case "/ipv64_blocklist_v6_test.txt":
			fmt.Fprint(w, "")
		case "/ipv64_blocklist_v4_html.txt", "/ipv64_blocklist_v6_html.txt":
			fmt.Fprint(w, "<html><body>error</body></html>\n")
		case "/countries/ipv64_blocklist_v4_DE.txt", "/countries/ipv64_blocklist_v6_DE.txt":
			fmt.Fprint(w, "192.0.2.0/24\n")
		case "/live/" + strings.Repeat("a", 32) + "/ipv64_blocklist_v4_v64.txt", "/live/" + strings.Repeat("a", 32) + "/ipv64_blocklist_v6_v64.txt":
			fmt.Fprint(w, "203.0.113.77\n")
		case "/live/" + strings.Repeat("b", 32) + "/ipv64_blocklist_v4_v64.txt":
			w.WriteHeader(http.StatusForbidden)
		case "/api/honeypot/list-token":
			if r.Header.Get("Authorization") != "Bearer good" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprintf(w, `{"data":{"token":"%s","live":true}}`, strings.Repeat("a", 32))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv("SECURE64_BASE", srv.URL+"/")
	t.Setenv("SECURE64_API", srv.URL+"/api")
	t.Setenv("SECURE64_VAR", t.TempDir())
	ctx := context.Background()

	changed, err := Fetch(ctx, "test", "")
	if err != nil || !changed || !Cached("test") {
		t.Fatal(err, changed)
	}
	set, err := Load("test")
	if err != nil || fmt.Sprint(set.V4) != "[198.51.100.0/24 203.0.113.9/32]" || len(set.V6) != 0 || !set.In {
		t.Fatalf("load: %v %+v", err, set)
	}
	if _, n := Status("test"); n != 2 {
		t.Fatalf("entries %d", n)
	}
	before := hits
	if changed, err = Fetch(ctx, "test", ""); err != nil || hits != before+2 {
		t.Fatal(err, hits-before)
	}
	if _, err := Fetch(ctx, "html", ""); err == nil || Cached("html") {
		t.Fatal("error page accepted as list")
	}
	if _, err := Fetch(ctx, "missing", ""); err == nil {
		t.Fatal("404 accepted")
	}
	if _, err := Fetch(ctx, "../etc", ""); err == nil {
		t.Fatal("path in list id")
	}
	if _, err := Fetch(ctx, CountryID("DE"), ""); err != nil {
		t.Fatal(err)
	}
	if s, _ := Load("c_de"); len(s.V4) != 1 || !s.V4[0].Contains(netip.MustParseAddr("192.0.2.9")) {
		t.Fatal("country")
	}

	// v64: token from the API, errors by status
	if _, err := Fetch(ctx, V64, ""); err != ErrNeedsKey {
		t.Fatal(err)
	}
	if _, _, err := Token(ctx, "bad"); err != ErrBadKey {
		t.Fatal(err)
	}
	tok, eligible, err := Token(ctx, "good")
	if err != nil || !eligible {
		t.Fatal(err)
	}
	if _, err := Fetch(ctx, V64, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := Fetch(ctx, V64, strings.Repeat("b", 32)); err != ErrNotEligible {
		t.Fatal(err)
	}
	if _, err := Fetch(ctx, V64, strings.Repeat("c", 32)); err != ErrNeedsKey { // unknown token
		t.Fatal(err)
	}
	Prune([]string{"test"})
	if Cached("c_de") || Cached(V64) || !Cached("test") {
		t.Fatal("prune")
	}
}
