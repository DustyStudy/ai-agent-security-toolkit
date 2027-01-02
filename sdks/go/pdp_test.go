package pdp

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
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
	Raw              []struct {
		Raw  string `json:"raw"`
		JSON string `json:"json"`
	} `json:"raw"`
	RawRejects []string `json:"raw_rejects"`
	Credential struct {
		PublicKeyPEM string         `json:"public_key_pem"`
		TokenParts   []string       `json:"token_parts"`
		Token        string         `json:"-"`
		Tool         string         `json:"tool"`
		Arguments    map[string]any `json:"arguments"`
		Now          float64        `json:"now"`
		Rotation     struct {
			KeysPEM   []string       `json:"keys_pem"`
			Kids      []string       `json:"kids"`
			Tool      string         `json:"tool"`
			Arguments map[string]any `json:"arguments"`
			Now       float64        `json:"now"`
			Cases     []struct {
				Why        string   `json:"why"`
				TokenParts []string `json:"token_parts"`
				Accept     bool     `json:"accept"`
			} `json:"cases"`
		} `json:"rotation"`
		Rejects []struct {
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

// Read as a double, 9007199254740993 is 2^53 and 1.0000000000000001 is 1: a tool reading it as
// a big integer or decimal would run with a number the credential never named.
func TestRawNumbersMustBeExact(t *testing.T) {
	v := load(t)
	for _, c := range v.Raw {
		a, err := DecodeArgs([]byte(c.Raw))
		got, err2 := CanonicalJSON(a)
		if err != nil || err2 != nil || got != c.JSON {
			t.Errorf("%s: got %q (%v %v), want %q", c.Raw, got, err, err2, c.JSON)
		}
	}
	for _, raw := range v.RawRejects {
		a, err := DecodeArgs([]byte(raw))
		if err == nil {
			_, err = CanonicalJSON(a)
		}
		if err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if _, err := CanonicalJSON([]any{9007199254740993}); err == nil {
		t.Error("int 2^53+1 accepted")
	}
}

func TestCredentialVector(t *testing.T) {
	c := load(t).Credential
	pub, err := ParsePublicKey([]byte(c.PublicKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now, Replay: NewReplayCache()})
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

func TestTokenMustBeAHeaderValue(t *testing.T) {
	for _, bad := range []string{"", "SECRETVALUE\x00", "SECRETVALUE\x01", "SECRETVALUE\x7f", "SECRETVALUE\n", "SECRETVALUE\r"} {
		_, err := NewClient("http://127.0.0.1:9", bad, time.Second)
		if err == nil || strings.Contains(err.Error(), "SECRETVALUE") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := NewClient("http://127.0.0.1:9", "tok~\xe9", time.Second); err != nil {
		t.Error(err)
	}
}

func TestDecisionFieldsAreComplete(t *testing.T) {
	d := reflect.TypeOf(Decision{})
	for i := 0; i < d.NumField(); i++ {
		name, _, _ := strings.Cut(d.Field(i).Tag.Get("json"), ",")
		if !slices.Contains(decisionFields, name) {
			t.Errorf("decisionFields lacks %q", name)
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
	status = 200
	// Two readings of one answer: another parser may take the other copy, or the exact name.
	for _, a := range []string{
		`{"action":"block","action":"allow"}`,
		`{"action":"block","\u0061ction":"allow"}`,
		`{"action":"block","Action":"allow"}`,
		`{"ACTION":"allow"}`,
		`{"action":"log","redacted":"safe","REDACTED":"raw"}`,
		"{\"action\":\"log\",\"rea\u017fons\":[\"x\"]}",
		`{"action":"log","redacted":"safe","redacted":"raw"}`,
		"{\"action\":\"allow\",\"remediation\":\"\xff\"}",
		"null",
	} {
		answer = a
		if d := c.Check(ctx, "tool-call", body); d.Action != "block" || *d.ReasonCode != "pdp.unavailable" {
			t.Errorf("%q: %+v", a, d)
		}
	}
	for _, a := range []string{
		`{"action":"log","reason_code":null,"risk":0.12345678901234567890,"reasons":["caf\u00e9","é"],"redacted":"日本"}`,
		`{"action":"allow","risk":1,"new_field":{"Action":"block","x":[{"action":1},{"action":2}]}}`,
	} {
		answer = a
		if d := c.Check(ctx, "tool-call", body); !d.Allowed() {
			t.Errorf("%q: %+v", a, d)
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

func TestCredentialsAreSingleUseByDefault(t *testing.T) {
	c := load(t).Credential
	pub, err := ParsePublicKey([]byte(c.PublicKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now, AllowReplay: true}); err != nil {
			t.Fatalf("opt-out refused: %v", err)
		}
	}
	saved := DefaultReplay
	DefaultReplay = NewReplayCache()
	defer func() { DefaultReplay = saved }()
	if _, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now}); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCredential(c.Token, pub, c.Tool, c.Arguments, VerifyOptions{Now: c.Now}); err == nil {
		t.Error("replay accepted with the default options")
	}
}

func TestRawArgumentsMustBeValid(t *testing.T) {
	// encoding/json would read each of these as U+FFFD: one digest for different bytes.
	for _, raw := range []string{"{\"p\":\"\xff\"}", `{"p":"\ud800"}`, `{"p":"\udc00"}`, `{"p":"\ud800\u0041"}`, `{"p":"\ud800`, `{"p":1}}`, `{"p":1} 2`} {
		if _, err := DecodeArgs([]byte(raw)); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for raw, want := range map[string]string{
		`{"p":"\ud83d\ude00"}`: "{\"p\":\"\U0001F600\"}",
		`{"p":"\\ud800"}`:      `{"p":"\\ud800"}`,
		`{"p":"\ufffd"} `:      "{\"p\":\"\ufffd\"}",
	} {
		v, err := DecodeArgs([]byte(raw))
		if err != nil {
			t.Errorf("refused %q: %v", raw, err)
			continue
		}
		if got, _ := CanonicalJSON(v); got != want {
			t.Errorf("%q: got %q want %q", raw, got, want)
		}
	}
	c := load(t).Credential
	pub, _ := ParsePublicKey([]byte(c.PublicKeyPEM))
	raw, _ := json.Marshal(c.Arguments)
	if _, err := VerifyCredential(c.Token, pub, c.Tool, raw, VerifyOptions{Now: c.Now, AllowReplay: true}); err != nil {
		t.Errorf("raw arguments refused: %v", err)
	}
	if _, err := VerifyCredential(c.Token, pub, c.Tool, json.RawMessage(`{"p":"\ud800"}`), VerifyOptions{Now: c.Now, AllowReplay: true}); !errors.Is(err, ErrCredential) {
		t.Errorf("lone surrogate not refused: %v", err)
	}
}

func TestKeysetPicksTheKeyByKid(t *testing.T) {
	r := load(t).Credential.Rotation
	var keys []ed25519.PublicKey
	for i, p := range r.KeysPEM {
		k, err := ParsePublicKey([]byte(p))
		if err != nil {
			t.Fatal(err)
		}
		if KidFor(k) != r.Kids[i] {
			t.Errorf("kid %d: got %s want %s", i, KidFor(k), r.Kids[i])
		}
		keys = append(keys, k)
	}
	for _, c := range r.Cases {
		_, err := VerifyCredentialKeys(strings.Join(c.TokenParts, "."), keys, r.Tool, r.Arguments, VerifyOptions{Now: r.Now, AllowReplay: true})
		if c.Accept && err != nil {
			t.Errorf("%s: refused: %v", c.Why, err)
		}
		if !c.Accept && err == nil {
			t.Errorf("%s: accepted", c.Why)
		}
	}
	// A token from the new key is refused by a set that holds only the old one.
	if _, err := VerifyCredential(strings.Join(r.Cases[1].TokenParts, "."), keys[0], r.Tool, r.Arguments, VerifyOptions{Now: r.Now, AllowReplay: true}); err == nil {
		t.Error("new-key token accepted by the old key alone")
	}
}
