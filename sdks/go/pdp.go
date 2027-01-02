// Package pdp is a fail-closed client for the agentsec policy decision point and a verifier
// for the scoped credentials it signs. Standard library only.
package pdp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	MaxAnswerBytes = 1 << 20
	MaxTTL         = 300 // seconds
	issuer         = "agentsec-pdp"
	defaultAud     = "agentsec-tools"
)

// Decision is the PDP's answer. Action is allow, log, ask or block.
type Decision struct {
	Action      string   `json:"action"`
	ReasonCode  *string  `json:"reason_code"`
	Remediation string   `json:"remediation"`
	Risk        float64  `json:"risk"`
	Reasons     []string `json:"reasons"`
	WouldBlock  bool     `json:"would_block,omitempty"`
	Redacted    string   `json:"redacted,omitempty"`
	Credential  string   `json:"credential,omitempty"`
}

// decisionFields are Decision's JSON names.
var decisionFields = []string{
	"action", "reason_code", "remediation", "risk", "reasons", "would_block", "redacted", "credential",
}

// Allowed reports whether to proceed with no approver: ask counts as block.
func (d Decision) Allowed() bool { return d.Action == "allow" || d.Action == "log" }

// Unavailable is the decision for any failure to get a clear answer.
func Unavailable(why string) Decision {
	code := "pdp.unavailable"
	return Decision{
		Action: "block", ReasonCode: &code, Risk: 1, Reasons: []string{why},
		Remediation: "Check that the PDP is running and reachable; calls are blocked until it is.",
	}
}

// Client asks a PDP. Use NewClient.
type Client struct {
	base  string
	token string
	http  *http.Client
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validToken: a non-empty HTTP header value (tab, visible ASCII, obs-text).
func validToken(token string) bool {
	for i := 0; i < len(token); i++ {
		if b := token[i]; (b < 0x20 && b != '\t') || b == 0x7f {
			return false
		}
	}
	return token != ""
}

// NewClient checks the URL: https, or http to a loopback host only.
func NewClient(baseURL, token string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return nil, errors.New("PDP URL must be https (http only to a loopback host)")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("PDP URL must be a plain base URL")
	}
	if !validToken(token) {
		return nil, errors.New("PDP token is empty or not a valid header value")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if isLoopback(u.Hostname()) {
		transport.Proxy = nil // never send a loopback request, and its token, to a proxy
	}
	return &Client{
		base:  strings.TrimRight(baseURL, "/"),
		token: token,
		http: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			// A redirect would replay the token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

var checks = map[string]bool{"input": true, "tool-call": true, "tool-result": true, "output": true}
var actions = map[string]bool{"allow": true, "log": true, "ask": true, "block": true}

// Check asks the PDP. It never returns an error for a PDP failure: it returns block.
func (c *Client) Check(ctx context.Context, kind string, body any) Decision {
	if !checks[kind] {
		return Unavailable("unknown check " + kind)
	}
	data, err := json.Marshal(body)
	if err != nil {
		return Unavailable(err.Error())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/check/"+kind, bytes.NewReader(data))
	if err != nil {
		return Unavailable(err.Error())
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return Unavailable(err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Unavailable(fmt.Sprintf("HTTP %d", resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswerBytes+1))
	if err != nil {
		return Unavailable(err.Error())
	}
	if len(raw) > MaxAnswerBytes {
		return Unavailable("answer too large")
	}
	d, err := decodeAnswer(raw)
	if err != nil || !actions[d.Action] {
		return Unavailable("malformed answer")
	}
	return d
}

// decodeAnswer refuses what encoding/json would let through: invalid UTF-8, a key given twice
// (the last copy wins) and a field's name in another case (read as the field).
func decodeAnswer(raw []byte) (d Decision, err error) {
	if !utf8.Valid(raw) {
		return d, errors.New("not valid UTF-8")
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, err
	}
	if err := duplicateKey(raw); err != nil {
		return d, err
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return d, err
	}
	for k := range keys {
		for _, f := range decisionFields {
			if k != f && strings.EqualFold(k, f) {
				return d, errors.New("misspelled field")
			}
		}
	}
	return d, nil
}

// ------------------------------------------------------------------ canonical JSON

func esNumber(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", errors.New("NaN and infinity are not JSON")
	}
	// 2^53 + 1 reads as the double 2^53: a credential for 2^53 would verify it. So 2^53 is refused too.
	if math.Abs(f) >= 1<<53 {
		return "", errors.New("numbers of 2**53 or more cannot be bound to a credential")
	}
	if f == 0 {
		return "0", nil
	}
	sign := ""
	if f < 0 {
		sign, f = "-", -f
	}
	// Shortest round-trip digits, as d.ddde±x.
	s := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expS, _ := strings.Cut(s, "e")
	exp, _ := strconv.Atoi(expS)
	digits := strings.Replace(mant, ".", "", 1)
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		digits = "0"
	}
	k, n := len(digits), exp+1 // value = 0.<digits> * 10^n
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k), nil
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:], nil
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits, nil
	}
	e := n - 1
	es := "+"
	if e < 0 {
		es, e = "-", -e
	}
	frac := ""
	if k > 1 {
		frac = "." + digits[1:]
	}
	return sign + digits[:1] + frac + "e" + es + strconv.Itoa(e), nil
}

// decimalValue is a JSON number's exact value as "<digits>e<exponent>", without padding zeros.
// The exponent stays a string of digits, so 1e-999999999 costs no big arithmetic.
func decimalValue(n string) string {
	neg := strings.HasPrefix(n, "-")
	n = strings.TrimPrefix(n, "-")
	mant, expS, _ := strings.Cut(strings.ToLower(n), "e")
	intPart, frac, _ := strings.Cut(mant, ".")
	all := strings.TrimLeft(intPart+frac, "0")
	digits := strings.TrimRight(all, "0")
	if digits == "" {
		return "0"
	}
	exp, ok := new(big.Int).SetString(strings.TrimPrefix(expS, "+"), 10)
	if expS == "" {
		exp, ok = new(big.Int), true
	}
	if !ok {
		return "bad:" + n
	}
	exp.Add(exp, big.NewInt(int64(len(all)-len(digits)-len(frac))))
	sign := ""
	if neg {
		sign = "-"
	}
	return sign + digits + "e" + exp.String()
}

// tooLong: every SDK refuses a number over 100 characters or with an exponent over 4 digits
// (exact decimal arithmetic on a megabyte of digits takes Java's BigDecimal 40 seconds).
func tooLong(n string) bool {
	_, exp, _ := strings.Cut(strings.ToLower(n), "e")
	return len(n) > 100 || len(strings.TrimLeft(exp, "+-")) > 4
}

func trunc(s string) string {
	if len(s) > 40 {
		return s[:40]
	}
	return s
}

func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

func utf16Less(a, b string) bool {
	x, y := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

func canon(b *strings.Builder, v any, depth int) error {
	if depth > 64 {
		return errors.New("arguments nest too deeply")
	}
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case float64:
		s, err := esNumber(t)
		if err != nil {
			return err
		}
		b.WriteString(s)
	case json.Number:
		f, err := t.Float64()
		if err != nil {
			return err
		}
		s, err := esNumber(f)
		if err != nil {
			return err
		}
		// 9007199254740993 and 1.0000000000000001 read as the doubles 2^53 and 1: a credential
		// for those would verify numbers a big-integer or decimal parser reads differently.
		if tooLong(string(t)) {
			return errors.New("number " + trunc(string(t)) + " is too long to bind")
		}
		if decimalValue(string(t)) != decimalValue(s) {
			return errors.New("number " + trunc(string(t)) + " is not exactly a double and cannot be bound")
		}
		b.WriteString(s)
	case int:
		return canon(b, float64(t), depth)
	case string:
		if !utf8.ValidString(t) {
			return errors.New("strings that are not valid UTF-8 cannot be bound")
		}
		writeString(b, t)
	case []any:
		b.WriteByte('[')
		for i, x := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := canon(b, x, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			if !utf8.ValidString(k) {
				return errors.New("strings that are not valid UTF-8 cannot be bound")
			}
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			if err := canon(b, t[k], depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("%T is not a JSON type (decode arguments into any)", v)
	}
	return nil
}

// CanonicalJSON writes v (as decoded by encoding/json into any) in canonical form.
func CanonicalJSON(v any) (string, error) {
	var b strings.Builder
	err := canon(&b, v, 0)
	return b.String(), err
}

// ArgsDigest is the hex SHA-256 of the arguments' canonical JSON.
func ArgsDigest(v any) (string, error) {
	s, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:]), nil
}

// ------------------------------------------------------------------ credentials

// ErrCredential wraps every reason a credential is refused.
var ErrCredential = errors.New("credential refused")

func refuse(why string) error { return fmt.Errorf("%w: %s", ErrCredential, why) }

// ReplayCache remembers credential ids until they expire, so each credential works once.
type ReplayCache struct {
	mu   sync.Mutex
	seen map[string]int64
	Max  int
}

func NewReplayCache() *ReplayCache { return &ReplayCache{seen: map[string]int64{}, Max: 100_000} }

// DefaultReplay is the cache VerifyCredential uses when VerifyOptions.Replay is nil.
// Process-wide, so each credential works once in this process.
var DefaultReplay = NewReplayCache()

func (r *ReplayCache) use(jti string, exp int64, now float64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.seen) >= r.Max {
		for j, e := range r.seen {
			if float64(e) <= now {
				delete(r.seen, j)
			}
		}
	}
	if _, ok := r.seen[jti]; ok {
		return refuse("credential already used")
	}
	if len(r.seen) >= r.Max {
		return refuse("replay cache full")
	}
	r.seen[jti] = exp
	return nil
}

// ParsePublicKey reads an Ed25519 public key in PEM (SubjectPublicKeyInfo).
func ParsePublicKey(pemBytes []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("verify key must be Ed25519")
	}
	return pub, nil
}

// VerifyOptions: zero values mean audience "agentsec-tools", the process-wide DefaultReplay
// cache (each credential works once), the current time and 5 s leeway. AllowReplay turns
// replay protection off, for a verifier that checks the returned jti in a store of its own.
type VerifyOptions struct {
	Audience    string
	Replay      *ReplayCache
	AllowReplay bool
	Now         float64 // Unix seconds
	Leeway      float64
}

// DecodeArgs decodes a tool call's arguments from the raw request bytes. It refuses invalid
// UTF-8 and lone UTF-16 surrogate escapes, which encoding/json would turn into U+FFFD: a
// credential for "\ufffd" would then verify bytes the tool reads differently. VerifyCredential
// calls it when given []byte or json.RawMessage arguments.
func DecodeArgs(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("arguments are not valid UTF-8")
	}
	if err := loneSurrogate(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("arguments hold more than one JSON value")
	}
	if err := duplicateKey(raw); err != nil {
		return nil, err
	}
	return v, nil
}

// duplicateKey refuses an object holding one key twice: encoding/json keeps the last copy,
// so a tool whose parser keeps the first would run {"a":1,"a":2} as a=1, bound as a=2.
// raw has already decoded as one valid JSON value.
func duplicateKey(raw []byte) error {
	type frame struct {
		keys      map[string]bool
		expectKey bool
	}
	var stack []*frame
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.keys != nil && top.expectKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			k, _ := tok.(string)
			if top.keys[k] {
				return errors.New("arguments with a duplicate key cannot be bound")
			}
			top.keys[k], top.expectKey = true, false
			continue
		}
		if top != nil && top.keys != nil {
			top.expectKey = true // this token starts the value; the next one is a key
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{keys: map[string]bool{}, expectKey: true})
		case json.Delim('['):
			stack = append(stack, &frame{})
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
	}
}

// loneSurrogate refuses a \uD800-\uDFFF escape that is not a high-low pair. Escapes occur
// only inside JSON strings, and a backslash elsewhere fails decoding anyway.
func loneSurrogate(raw []byte) error {
	hex4 := func(i int) int {
		if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
			return -1
		}
		n, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		if err != nil {
			return -1
		}
		return int(n)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		c := hex4(i)
		switch {
		case c >= 0xd800 && c <= 0xdbff:
			if low := hex4(i + 6); low < 0xdc00 || low > 0xdfff {
				return errors.New("strings with a lone UTF-16 surrogate cannot be bound")
			}
			i += 11
		case c >= 0xdc00 && c <= 0xdfff:
			return errors.New("strings with a lone UTF-16 surrogate cannot be bound")
		default:
			i++ // the escaped character, so "\\\\u..." is not read as an escape
		}
	}
	return nil
}

func unb64(s string) ([]byte, error) {
	if s == "" || strings.ContainsAny(s, "+/=") {
		return nil, refuse("credential is not base64url")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// VerifyCredential returns the claims if token allows tool(args) now; args as decoded by
// encoding/json into any, or the raw request bytes ([]byte or json.RawMessage, decoded with
// DecodeArgs).
func VerifyCredential(token string, pub ed25519.PublicKey, tool string, args any, o VerifyOptions) (map[string]any, error) {
	return VerifyCredentialKeys(token, []ed25519.PublicKey{pub}, tool, args, o)
}

// KidFor is a key's id: the first 16 hex characters of SHA-256 over the raw public key.
func KidFor(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// VerifyCredentialKeys is VerifyCredential against several keys: the header's kid picks the
// key, so old and new keys both verify during a rotation. An unknown kid is refused; a token
// without a kid (minted before agentsec 1.0) is tried against every key.
func VerifyCredentialKeys(token string, keys []ed25519.PublicKey, tool string, args any, o VerifyOptions) (map[string]any, error) {
	if len(keys) == 0 {
		return nil, errors.New("no verify key")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 8192 {
		return nil, refuse("credential is not a JWT")
	}
	hb, err1 := unb64(parts[0])
	bb, err2 := unb64(parts[1])
	sig, err3 := unb64(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, refuse("credential is not a JWT")
	}
	var header map[string]any
	if json.Unmarshal(hb, &header) != nil || header["alg"] != "EdDSA" || header["crit"] != nil {
		return nil, refuse("credential must be signed with EdDSA")
	}
	kid := header["kid"]
	kidStr, kidIsStr := kid.(string)
	if kid != nil && !kidIsStr {
		return nil, refuse("credential kid is not a string")
	}
	signed := []byte(parts[0] + "." + parts[1])
	verified := false
	for _, k := range keys {
		if kid != nil && KidFor(k) != kidStr {
			continue
		}
		if ed25519.Verify(k, signed, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, refuse("credential signature is invalid")
	}
	dec := json.NewDecoder(bytes.NewReader(bb))
	dec.UseNumber()
	var claims map[string]any
	if dec.Decode(&claims) != nil || claims == nil {
		return nil, refuse("credential claims are not an object")
	}
	iat, ok1 := intClaim(claims["iat"])
	exp, ok2 := intClaim(claims["exp"])
	if !ok1 || !ok2 {
		return nil, refuse("credential lacks iat/exp")
	}
	if exp-iat > MaxTTL || exp <= iat {
		return nil, refuse("credential lifetime exceeds the maximum")
	}
	now, leeway, aud := o.Now, o.Leeway, o.Audience
	if now == 0 {
		now = float64(time.Now().UnixNano()) / 1e9
	}
	if leeway == 0 {
		leeway = 5
	}
	if aud == "" {
		aud = defaultAud
	}
	// NaN compares false to everything: the expiry checks below would pass.
	if math.IsNaN(now) || math.IsInf(now, 0) || !(leeway >= 0 && leeway <= MaxTTL) {
		return nil, refuse("verifier clock or leeway is not a usable number")
	}
	if now >= float64(exp)+leeway {
		return nil, refuse("credential expired")
	}
	if float64(iat) > now+leeway {
		return nil, refuse("credential issued in the future")
	}
	if claims["iss"] != issuer || claims["aud"] != aud {
		return nil, refuse("credential is for another issuer or audience")
	}
	if claims["tool"] != tool {
		return nil, refuse("credential is for another tool")
	}
	var argErr error
	switch raw := args.(type) {
	case []byte:
		args, argErr = DecodeArgs(raw)
	case json.RawMessage:
		args, argErr = DecodeArgs(raw)
	}
	if argErr != nil {
		return nil, refuse("arguments cannot be canonicalised: " + argErr.Error())
	}
	digest, err := ArgsDigest(args)
	if err != nil {
		return nil, refuse("arguments cannot be canonicalised: " + err.Error())
	}
	if claims["args_sha256"] != digest {
		return nil, refuse("credential is for other arguments")
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil, refuse("credential lacks jti")
	}
	if !o.AllowReplay {
		cache := o.Replay
		if cache == nil {
			cache = DefaultReplay
		}
		// Kept for as long as the expiry check above accepts the credential.
		if err := cache.use(jti, exp+int64(math.Ceil(leeway)), now); err != nil {
			return nil, err
		}
	}
	return claims, nil
}

func intClaim(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}
