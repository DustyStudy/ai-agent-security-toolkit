package pdp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type vectors struct {
	Canonical []struct {
		Value  any    `json:"value"`
		JSON   string `json:"json"`
		SHA256 string `json:"sha256"`
	} `json:"canonical"`
	CanonicalRejects []float64 `json:"canonical_rejects"`
	Credential       struct {
		PublicKeyPEM string         `json:"public_key_pem"`
		TokenParts   []string       `json:"token_parts"`
		Token        string         `json:"-"`
		Tool         string         `json:"tool"`
		Arguments    map[string]any `json:"arguments"`
		Now          float64        `json:"now"`
		Rejects      []struct {
			Tool      string         `json:"tool"`
			Arguments map[string]any `json:"arguments"`
			Now       float64        `json:"now"`
		} `json:"rejects"`
	} `json:"credential"`
}

func load(t *testing.T) vectors {
	raw, err := os.ReadFile("../testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	v.Credential.Token = strings.Join(v.Credential.TokenParts, ".")
	return v
}

func TestCanonicalVectors(t *testing.T) {
	for i, c := range load(t).Canonical {
		got, err := CanonicalJSON(c.Value)
		if err != nil || got != c.JSON {
			t.Errorf("case %d: got %q (%v), want %q", i, got, err, c.JSON)
		}
		if d, _ := ArgsDigest(c.Value); d != c.SHA256 {
			t.Errorf("case %d: digest %s", i, d)
		}
	}
	for _, n := range load(t).CanonicalRejects {
		if _, err := CanonicalJSON([]any{n}); err == nil {
			t.Errorf("accepted %v", n)
		}
	}
	if _, err := CanonicalJSON(struct{}{}); err == nil {
		t.Error("struct accepted")
	}
}

func TestCredentialVector(t *testing.T) {
	c := load(t).Credential
	pub, err := ParsePublicKey([]byte(c.PublicKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now})
	if err != nil || claims["tool"] != "send_email" {
		t.Fatalf("valid credential refused: %v", err)
	}
	for _, r := range c.Rejects {
		if _, err := VerifyCredential(c.Token, pub, r.Tool, r.Arguments, VerifyOptions{Now: r.Now}); !errors.Is(err, ErrCredential) {
			t.Errorf("accepted %+v", r)
		}
	}
	if _, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now, Audience: "x"}); err == nil {
		t.Error("wrong audience accepted")
	}
	p := strings.Split(c.Token, ".")
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	if _, err := VerifyCredential(none+"."+p[1]+"."+p[2], pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now}); err == nil {
		t.Error("alg none accepted")
	}
	body, _ := base64.RawURLEncoding.DecodeString(p[1])
	forged := base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(body), "send_email", "delete_all", 1)))
	if _, err := VerifyCredential(p[0]+"."+forged+"."+p[2], pub, "delete_all", c.Arguments, VerifyOptions{Now: c.Now}); err == nil {
		t.Error("forged claims accepted")
	}
	cache := NewReplayCache()
	if _, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now, Replay: cache}); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now, Replay: cache}); err == nil {
		t.Error("replay accepted")
	}
	// A full cache must not forget a credential still inside the expiry leeway.
	one := &ReplayCache{seen: map[string]int64{}, Max: 1}
	if _, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now, Replay: one}); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now + 112, Replay: one}); err == nil {
		t.Error("replay in the leeway window accepted")
	}
}

func TestVerifierRefusesUnusableClockOrLeeway(t *testing.T) {
	c := load(t).Credential
	pub, err := ParsePublicKey([]byte(c.PublicKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []VerifyOptions{{Now: math.NaN()}, {Now: c.Now + 1e6, Leeway: math.NaN()}, {Now: c.Now, Leeway: -1}} {
		if _, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, o); err == nil {
			t.Errorf("accepted with %+v", o)
		}
	}
}

func TestInvalidUTF8CannotBeBound(t *testing.T) {
	// It would be written as U+FFFD: a credential for "\ufffd" would verify "\xff".
	for _, v := range []any{"\xff", map[string]any{"\xff": 1.0}} {
		if _, err := CanonicalJSON(v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestClientFailsClosed(t *testing.T) {
	status, answer := 200, `{"action":"allow","reason_code":null,"remediation":"","risk":0,"reasons":[]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/v1/check/tool-call" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(status)
		w.Write([]byte(answer))
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "tok", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	body := map[string]any{"tool": "t", "session_id": "s"}
	if !c.Check(ctx, "tool-call", body).Allowed() {
		t.Fatal("allow not allowed")
	}
	answer = `{"action":"ask"}`
	if c.Check(ctx, "tool-call", body).Allowed() {
		t.Error("ask allowed")
	}
	for _, a := range []struct {
		s int
		b string
	}{{500, "{}"}, {200, "nope"}, {200, `{"action":"ALLOW"}`}, {200, strings.Repeat("x", MaxAnswerBytes+1)}, {302, ""}} {
		status, answer = a.s, a.b
		if d := c.Check(ctx, "tool-call", body); d.Action != "block" || *d.ReasonCode != "pdp.unavailable" {
			t.Errorf("%d %.20q: %+v", a.s, a.b, d)
		}
	}
	dead, _ := NewClient("http://127.0.0.1:9", "tok", time.Second)
	if dead.Check(ctx, "input", map[string]any{"text": "x"}).Allowed() {
		t.Error("dead PDP allowed")
	}
	for _, bad := range []string{"http://pdp.example.com", "https://u:p@pdp.example.com", "https://x?y=1"} {
		if _, err := NewClient(bad, "tok", time.Second); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
