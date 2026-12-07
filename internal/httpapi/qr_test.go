package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"auth-server-go/internal/config"
	"auth-server-go/internal/oidc"
	"auth-server-go/internal/redis"
	"auth-server-go/internal/totp"
)

/* ---------------- 内存版 Redis ---------------- */

// qrRedis is a tiny in-memory RESP server covering exactly the commands the QR
// flow and session helpers issue. It exists so the tests exercise go-redis and
// the real handlers instead of a mock of our own wrapper; adding a new command
// here is a deliberate reminder that the handler grew a dependency.
type qrRedis struct {
	ln net.Listener

	mu      sync.Mutex
	strings map[string]string
	sets    map[string]map[string]bool
	hashes  map[string]map[string]string
	expires map[string]time.Time
}

func newQrRedis(t *testing.T) *qrRedis {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f := &qrRedis{
		ln:      ln,
		strings: map[string]string{},
		sets:    map[string]map[string]bool{},
		hashes:  map[string]map[string]string{},
		expires: map[string]time.Time{},
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *qrRedis) addr() (string, int) {
	host, port, _ := net.SplitHostPort(f.ln.Addr().String())
	n, _ := strconv.Atoi(port)
	return host, n
}

// expired drops a key whose TTL has passed. Callers must hold f.mu.
func (f *qrRedis) expired(key string) bool {
	at, ok := f.expires[key]
	if !ok {
		return false
	}
	if time.Now().After(at) {
		delete(f.expires, key)
		delete(f.strings, key)
		return true
	}
	return false
}

func (f *qrRedis) getString(key string) (string, bool) {
	if f.expired(key) {
		return "", false
	}
	v, ok := f.strings[key]
	return v, ok
}

func (f *qrRedis) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	bw := bufio.NewWriter(conn)
	flush := func() { _ = bw.Flush() }
	for {
		args, err := readRESPCommand(br)
		if err != nil {
			return
		}
		cmd := strings.ToUpper(args[0])
		f.mu.Lock()
		switch cmd {
		case "HELLO":
			// Force the RESP2 fallback, like the legacy fake in touch_session_test.go.
			_, _ = io.WriteString(bw, "-ERR unknown command 'HELLO'\r\n")
		case "PING":
			_, _ = io.WriteString(bw, "+PONG\r\n")
		case "SET":
			key, value := args[1], args[2]
			keepTTL := false
			for i := 3; i+1 < len(args); i++ {
				switch strings.ToUpper(args[i]) {
				case "EX":
					n, _ := strconv.Atoi(args[i+1])
					if n > 0 {
						f.expires[key] = time.Now().Add(time.Duration(n) * time.Second)
					}
					i++
				case "PX":
					n, _ := strconv.Atoi(args[i+1])
					if n > 0 {
						f.expires[key] = time.Now().Add(time.Duration(n) * time.Millisecond)
					}
					i++
				case "KEEPTTL":
					keepTTL = true
				}
			}
			if !keepTTL {
				// An explicit SET without KEEPTTL clears the old expiry only when no
				// EX/PX was supplied, matching Redis' plain SET semantics.
				if _, ok := f.expires[key]; ok && len(args) == 3 {
					// plain SET keeps the pre-existing TTL in Redis when KEEPTTL is
					// absent? No: plain SET removes it.
					delete(f.expires, key)
				}
			}
			f.strings[key] = value
			_, _ = io.WriteString(bw, "+OK\r\n")
		case "GET":
			if v, ok := f.getString(args[1]); ok {
				writeRESPBulk(bw, v)
			} else {
				_, _ = io.WriteString(bw, "$-1\r\n")
			}
		case "GETDEL":
			v, ok := f.getString(args[1])
			delete(f.strings, args[1])
			delete(f.expires, args[1])
			if ok {
				writeRESPBulk(bw, v)
			} else {
				_, _ = io.WriteString(bw, "$-1\r\n")
			}
		case "DEL":
			n := 0
			for _, key := range args[1:] {
				if _, ok := f.strings[key]; ok {
					n++
					delete(f.strings, key)
				}
				delete(f.expires, key)
				delete(f.sets, key)
				delete(f.hashes, key)
			}
			writeRESPInt(bw, n)
		case "EXISTS":
			n := 0
			for _, key := range args[1:] {
				if _, ok := f.getString(key); ok {
					n++
					continue
				}
				if _, ok := f.sets[key]; ok {
					n++
					continue
				}
				if _, ok := f.hashes[key]; ok {
					n++
				}
			}
			writeRESPInt(bw, n)
		case "SADD":
			key := args[1]
			set := f.sets[key]
			if set == nil {
				set = map[string]bool{}
				f.sets[key] = set
			}
			n := 0
			for _, m := range args[2:] {
				if !set[m] {
					set[m] = true
					n++
				}
			}
			writeRESPInt(bw, n)
		case "SREM":
			set := f.sets[args[1]]
			n := 0
			for _, m := range args[2:] {
				if set[m] {
					delete(set, m)
					n++
				}
			}
			writeRESPInt(bw, n)
		case "SMEMBERS":
			items := []string{}
			for m := range f.sets[args[1]] {
				items = append(items, m)
			}
			writeRESPArray(bw, items)
		case "HSET":
			key := args[1]
			hash := f.hashes[key]
			if hash == nil {
				hash = map[string]string{}
				f.hashes[key] = hash
			}
			for i := 2; i+1 < len(args); i += 2 {
				hash[args[i]] = args[i+1]
			}
			writeRESPInt(bw, 1)
		case "HGET":
			if v, ok := f.hashes[args[1]][args[2]]; ok {
				writeRESPBulk(bw, v)
			} else {
				_, _ = io.WriteString(bw, "$-1\r\n")
			}
		case "HGETALL":
			items := []string{}
			for k, v := range f.hashes[args[1]] {
				items = append(items, k, v)
			}
			writeRESPArray(bw, items)
		case "EXPIRE":
			key := args[1]
			n, _ := strconv.Atoi(args[2])
			f.expires[key] = time.Now().Add(time.Duration(n) * time.Second)
			writeRESPInt(bw, 1)
		case "TTL":
			key := args[1]
			if _, ok := f.getString(key); !ok {
				if _, isHash := f.hashes[key]; isHash {
					writeRESPInt(bw, -1)
				} else {
					writeRESPInt(bw, -2)
				}
			} else if at, has := f.expires[key]; !has {
				writeRESPInt(bw, -1)
			} else {
				writeRESPInt(bw, int(time.Until(at)/time.Second))
			}
		default:
			_, _ = io.WriteString(bw, "+OK\r\n")
		}
		f.mu.Unlock()
		flush()
	}
}

func writeRESPBulk(w io.Writer, s string) {
	_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(s), s)
}

func writeRESPInt(w io.Writer, n int) {
	_, _ = fmt.Fprintf(w, ":%d\r\n", n)
}

func writeRESPArray(w io.Writer, items []string) {
	_, _ = fmt.Fprintf(w, "*%d\r\n", len(items))
	for _, item := range items {
		writeRESPBulk(w, item)
	}
}

/* ---------------- 测试装配 ---------------- */

const (
	qrTestDesktopUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
	qrTestPhoneUA   = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
	qrTestDesktopIP = "10.1.2.3"
	qrTestPhoneIP   = "10.9.8.7"
)

// newQrTestServer wires a Server against the in-memory Redis. It deliberately
// skips the embedded asset FS: QR handlers never touch it.
func newQrTestServer(t *testing.T) (*Server, *qrRedis) {
	t.Helper()
	fake := newQrRedis(t)
	host, port := fake.addr()
	store := redis.New(host, port, 0)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = store.Close()
	})
	store.Start(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for !store.Available() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !store.Available() {
		t.Fatal("fake redis did not become available")
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	issuer := "http://127.0.0.1:19260"
	provider, err := oidc.New(oidc.Options{
		Store:           store,
		DataDir:         t.TempDir(),
		Issuer:          issuer,
		Subject:         "linden",
		DisplayName:     "Linden",
		LegacySubjects:  config.LegacySubjects(),
		SessionTTL:      7 * 86400,
		SessionShortTTL: 900,
		CookieName:      "HomeAuth",
		AccessTTL:       900,
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("oidc.New: %v", err)
	}
	cfg := &config.Config{
		Issuer:          issuer,
		Subject:         "linden",
		SessionTTL:      7 * 86400,
		SessionShortTTL: 900,
	}
	s := &Server{
		cfg:            cfg,
		store:          store,
		oidc:           provider,
		logger:         logger,
		appLimiter:     totp.NewRateLimiter(5, []int{60, 300, 900}),
		deviceLimiter:  totp.NewRateLimiter(10, []int{300, 900, 3600}),
		geo:            newGeoResolver("", store),
		qrHub:          newQrHub(),
		subject:        "linden",
		legacySubjects: map[string]bool{"HomeAuth": true},
	}
	s.mux = s.routes()
	s.handler = s.legacyCompat(s.mux)
	return s, fake
}

// seedSession writes a legacy login session for the fake store and returns it.
func seedSession(t *testing.T, s *Server, fake *qrRedis) string {
	t.Helper()
	token := strings.Repeat("b", 64)
	fake.mu.Lock()
	fake.strings[token] = "HomeAuth"
	fake.expires[token] = time.Now().Add(900 * time.Second)
	fake.mu.Unlock()
	return token
}

type qrReqOpt func(*http.Request)

func withUA(ua string) qrReqOpt {
	return func(r *http.Request) { r.Header.Set("User-Agent", ua) }
}

func withIP(ip string) qrReqOpt {
	return func(r *http.Request) { r.Header.Set("X-Forwarded-For", ip) }
}

func qrCall(t *testing.T, s *Server, method, target string, body string, opts ...qrReqOpt) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, reader)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, opt := range opts {
		opt(r)
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, r)
	return rec
}

func decodeBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return out
}

// createTicket drives POST /api/qr/create as the desktop and returns the body.
func createTicket(t *testing.T, s *Server) qrCreateBody {
	t.Helper()
	rec := qrCall(t, s, http.MethodPost, "/api/qr/create", "", withUA(qrTestDesktopUA), withIP(qrTestDesktopIP))
	if rec.Code != http.StatusOK {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody[qrCreateBody](t, rec)
	if len(body.Ticket) != 64 || len(body.ListenKey) != 64 {
		t.Fatalf("create ticket=%q listen=%q, want 64 hex each", body.Ticket, body.ListenKey)
	}
	if want := "http://127.0.0.1:19260/auth#qr=" + body.Ticket; body.QRContent != want {
		t.Fatalf("qrContent = %q, want %q", body.QRContent, want)
	}
	return body
}

// scanAndConfirm walks the phone half of the flow.
func scanAndConfirm(t *testing.T, s *Server, phoneToken string, body qrCreateBody) {
	t.Helper()
	rec := qrCall(t, s, http.MethodPost, "/api/qr/scan?ticket="+body.Ticket, "",
		withUA(qrTestPhoneUA), withIP(qrTestPhoneIP), func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "HomeAuth", Value: phoneToken}) })
	if rec.Code != http.StatusOK {
		t.Fatalf("scan = %d %s", rec.Code, rec.Body.String())
	}
	rec = qrCall(t, s, http.MethodPost, "/api/qr/confirm?ticket="+body.Ticket, `{"remember":true}`,
		withUA(qrTestPhoneUA), withIP(qrTestPhoneIP), func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "HomeAuth", Value: phoneToken}) })
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body.String())
	}
}

/* ---------------- 用例 ---------------- */

// TestQrStateMachine pins pending → scanned → confirmed and the two illegal
// transitions: confirm without scan, and a repeated scan that must stay
// idempotent (one broadcast, HTTP 200).
func TestQrStateMachine(t *testing.T) {
	s, fake := newQrTestServer(t)
	phone := seedSession(t, s, fake)
	create := createTicket(t, s)

	// pending cannot jump straight to confirmed
	rec := qrCall(t, s, http.MethodPost, "/api/qr/confirm?ticket="+create.Ticket, `{}`,
		withUA(qrTestPhoneUA), withIP(qrTestPhoneIP), func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "HomeAuth", Value: phone}) })
	if rec.Code != http.StatusConflict {
		t.Fatalf("confirm before scan = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if got := decodeBody[errorBody](t, rec); got.Code != "invalid_state" {
		t.Fatalf("confirm before scan code = %q, want invalid_state", got.Code)
	}

	// watch the hub to count broadcasts
	sub := s.qrHub.register(qrTicketKey(create.Ticket))
	defer s.qrHub.unregister(qrTicketKey(create.Ticket), sub)

	scanReq := func() *httptest.ResponseRecorder {
		return qrCall(t, s, http.MethodPost, "/api/qr/scan?ticket="+create.Ticket, "",
			withUA(qrTestPhoneUA), withIP(qrTestPhoneIP), func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "HomeAuth", Value: phone}) })
	}
	rec = scanReq()
	if rec.Code != http.StatusOK {
		t.Fatalf("scan = %d %s", rec.Code, rec.Body.String())
	}
	scanBody := decodeBody[qrScanBody](t, rec)
	if scanBody.Status != qrStatusScanned {
		t.Fatalf("scan status = %q, want scanned", scanBody.Status)
	}
	if scanBody.Desktop.IP != qrTestDesktopIP {
		t.Fatalf("scan desktop ip = %q, want %q", scanBody.Desktop.IP, qrTestDesktopIP)
	}
	if !strings.Contains(scanBody.Desktop.UA, "Chrome 124") {
		t.Fatalf("scan desktop ua = %q, want a derived device name", scanBody.Desktop.UA)
	}
	if scanBody.Desktop.UA == qrTestDesktopUA {
		t.Fatal("scan echoed the raw desktop user agent")
	}
	if scanBody.ExpiresIn <= 0 || scanBody.ExpiresIn > 120 {
		t.Fatalf("scan expiresIn = %d, want 1..120", scanBody.ExpiresIn)
	}

	// repeated scan: still 200, still scanned, and no second broadcast
	rec = scanReq()
	if rec.Code != http.StatusOK || decodeBody[qrScanBody](t, rec).Status != qrStatusScanned {
		t.Fatalf("second scan = %d %s, want idempotent 200 scanned", rec.Code, rec.Body.String())
	}
	select {
	case got := <-sub.events:
		if got != qrStatusScanned {
			t.Fatalf("first broadcast = %q, want scanned", got)
		}
	default:
		t.Fatal("scan did not broadcast")
	}
	select {
	case extra := <-sub.events:
		t.Fatalf("second scan re-broadcast %q", extra)
	default:
	}

	// confirm issues a session and leaves the ticket in place
	rec = qrCall(t, s, http.MethodPost, "/api/qr/confirm?ticket="+create.Ticket, `{"remember":true}`,
		withUA(qrTestPhoneUA), withIP(qrTestPhoneIP), func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "HomeAuth", Value: phone}) })
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body.String())
	}
	if got := decodeBody[qrStatusBody](t, rec).Status; got != qrStatusConfirmed {
		t.Fatalf("confirm status = %q, want confirmed", got)
	}
	if v, ok := fake.strings[qrTicketKey(create.Ticket)]; !ok || !strings.Contains(v, qrStatusConfirmed) {
		t.Fatal("confirm deleted the ticket or left it unconfirmed")
	}
	// the ticket's plaintext stays a server-side detail
	rec = scanReq()
	if rec.Code != http.StatusConflict || decodeBody[errorBody](t, rec).Code != "already_confirmed" {
		t.Fatalf("scan after confirm = %d %s, want 409 already_confirmed", rec.Code, rec.Body.String())
	}
}

// TestQrListenKeyRequired pins that a wrong listen key cannot subscribe to the
// event stream or redeem the token.
func TestQrListenKeyRequired(t *testing.T) {
	s, fake := newQrTestServer(t)
	phone := seedSession(t, s, fake)
	create := createTicket(t, s)
	scanAndConfirm(t, s, phone, create)
	wrong := strings.Repeat("0", 64)

	rec := qrCall(t, s, http.MethodGet, "/api/qr/events?ticket="+create.Ticket+"&listen="+wrong, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("events wrong listen = %d %s, want 401", rec.Code, rec.Body.String())
	}
	if got := decodeBody[errorBody](t, rec).Code; got != "invalid_listen_key" {
		t.Fatalf("events wrong listen code = %q", got)
	}

	rec = qrCall(t, s, http.MethodGet, "/api/qr/token?ticket="+create.Ticket+"&listen="+wrong, "", withUA(qrTestDesktopUA))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("token wrong listen = %d %s, want 401", rec.Code, rec.Body.String())
	}
	if got := decodeBody[errorBody](t, rec).Code; got != "invalid_listen_key" {
		t.Fatalf("token wrong listen code = %q", got)
	}
	// the failed attempt must not consume the ticket
	rec = qrCall(t, s, http.MethodGet, "/api/qr/token?ticket="+create.Ticket+"&listen="+create.ListenKey, "", withUA(qrTestDesktopUA))
	if rec.Code != http.StatusOK {
		t.Fatalf("token with right listen after 401 = %d %s", rec.Code, rec.Body.String())
	}
}

// TestQrTokenOneTime pins GETDEL semantics: the second redemption is 410 even
// with every other parameter correct.
func TestQrTokenOneTime(t *testing.T) {
	s, fake := newQrTestServer(t)
	phone := seedSession(t, s, fake)
	create := createTicket(t, s)
	scanAndConfirm(t, s, phone, create)

	target := "/api/qr/token?ticket=" + create.Ticket + "&listen=" + create.ListenKey
	rec := qrCall(t, s, http.MethodGet, target, "", withUA(qrTestDesktopUA))
	if rec.Code != http.StatusOK {
		t.Fatalf("first token = %d %s", rec.Code, rec.Body.String())
	}
	first := decodeBody[qrTokenBody](t, rec)
	if !tokenIDRe.MatchString(first.Token) {
		t.Fatalf("token = %q, want 64 hex", first.Token)
	}
	if first.ExpiresIn <= 0 {
		t.Fatalf("expiresIn = %d, want > 0", first.ExpiresIn)
	}

	rec = qrCall(t, s, http.MethodGet, target, "", withUA(qrTestDesktopUA))
	if rec.Code != http.StatusGone {
		t.Fatalf("second token = %d %s, want 410", rec.Code, rec.Body.String())
	}
	if got := decodeBody[errorBody](t, rec).Code; got != "ticket_expired" {
		t.Fatalf("second token code = %q", got)
	}
}

// TestQrTokenUA decides the UA binding: another browser holding the public
// ticket cannot redeem the session, and the rejected attempt keeps the ticket
// redeemable from the original desktop.
func TestQrTokenUA(t *testing.T) {
	s, fake := newQrTestServer(t)
	phone := seedSession(t, s, fake)
	create := createTicket(t, s)
	scanAndConfirm(t, s, phone, create)

	target := "/api/qr/token?ticket=" + create.Ticket + "&listen=" + create.ListenKey
	rec := qrCall(t, s, http.MethodGet, target, "", withUA(qrTestPhoneUA))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("token with phone UA = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if got := decodeBody[errorBody](t, rec).Code; got != "ua_mismatch" {
		t.Fatalf("ua mismatch code = %q", got)
	}

	rec = qrCall(t, s, http.MethodGet, target, "", withUA(qrTestDesktopUA))
	if rec.Code != http.StatusOK {
		t.Fatalf("token after UA rejection = %d %s, want 200", rec.Code, rec.Body.String())
	}
}

// TestQrSessionMetaUsesDesktopOrigin is the regression guard for the session
// origin: the issued session must describe the desktop (UA/IP/device name/source
// qr), not the phone that confirmed, and dedup must not revoke the phone's own
// session.
func TestQrSessionMetaUsesDesktopOrigin(t *testing.T) {
	s, fake := newQrTestServer(t)
	phone := seedSession(t, s, fake)
	create := createTicket(t, s)
	scanAndConfirm(t, s, phone, create)

	// Read the confirmed record before redeeming: the token endpoint GETDELs it.
	fake.mu.Lock()
	confirmed := fake.strings[qrTicketKey(create.Ticket)]
	fake.mu.Unlock()

	rec := qrCall(t, s, http.MethodGet, "/api/qr/token?ticket="+create.Ticket+"&listen="+create.ListenKey, "", withUA(qrTestDesktopUA))
	if rec.Code != http.StatusOK {
		t.Fatalf("token = %d %s", rec.Code, rec.Body.String())
	}
	token := decodeBody[qrTokenBody](t, rec).Token

	fake.mu.Lock()
	meta := map[string]string{}
	for k, v := range fake.hashes["auth:session:"+token] {
		meta[k] = v
	}
	fake.mu.Unlock()

	if meta["ip"] != qrTestDesktopIP {
		t.Fatalf("session ip = %q, want desktop %q (phone was %q)", meta["ip"], qrTestDesktopIP, qrTestPhoneIP)
	}
	if meta["userAgent"] != qrTestDesktopUA {
		t.Fatalf("session userAgent = %q, want the desktop UA", meta["userAgent"])
	}
	if meta["source"] != "qr" {
		t.Fatalf("session source = %q, want qr", meta["source"])
	}
	if !strings.Contains(meta["deviceName"], "扫码") {
		t.Fatalf("deviceName = %q, want a 扫码 suffix", meta["deviceName"])
	}
	if meta["user"] != "linden" {
		t.Fatalf("user = %q, want linden", meta["user"])
	}
	if !strings.Contains(confirmed, token) {
		t.Fatal("confirmed ticket does not carry the issued token for the one-time GETDEL")
	}
	// the phone session survives dedup: different origin, not a same-device match
	if _, ok := fake.strings[phone]; !ok {
		t.Fatal("confirm revoked the phone's own session")
	}
}

// TestQrEventsAlreadyConfirmedImmediate is the SSE race guard: subscribing to a
// ticket that is already confirmed must return the event immediately instead of
// blocking until the 130s fallback.
func TestQrEventsAlreadyConfirmedImmediate(t *testing.T) {
	s, fake := newQrTestServer(t)
	phone := seedSession(t, s, fake)
	create := createTicket(t, s)
	scanAndConfirm(t, s, phone, create)
	fake.mu.Lock()
	record := fake.strings[qrTicketKey(create.Ticket)]
	fake.mu.Unlock()

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- qrCall(t, s, http.MethodGet, "/api/qr/events?ticket="+create.Ticket+"&listen="+create.ListenKey, "")
	}()
	select {
	case rec := <-done:
		if rec.Code != http.StatusOK {
			t.Fatalf("events = %d %s", rec.Code, rec.Body.String())
		}
		want := "event: confirmed\ndata: {\"status\":\"confirmed\"}\n\n"
		if rec.Body.String() != want {
			t.Fatalf("events body = %q, want %q", rec.Body.String(), want)
		}
		var recTicket qrTicket
		if err := json.Unmarshal([]byte(record), &recTicket); err != nil || recTicket.Token == "" {
			t.Fatalf("confirmed record has no token: %q", record)
		}
		if strings.Contains(rec.Body.String(), recTicket.Token) {
			t.Fatal("SSE frame leaked the session token")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SSE handler hung on an already-confirmed ticket")
	}
}

// TestQrEventsLiveScan proves the hub path: a subscriber that is already waiting
// receives the scan broadcast without a new request. It uses a real HTTP server
// so the recorder's buffer is not shared between goroutines (which would be a
// data race, not a product bug).
func TestQrEventsLiveScan(t *testing.T) {
	s, fake := newQrTestServer(t)
	phone := seedSession(t, s, fake)
	create := createTicket(t, s)

	srv := httptest.NewServer(s.handler)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/qr/events?ticket=" + create.Ticket + "&listen=" + create.ListenKey)
	if err != nil {
		t.Fatalf("events connect: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", got)
	}
	br := bufio.NewReader(resp.Body)
	readFrame := func() string {
		var sb strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read frame: %v (got %q)", err, sb.String())
			}
			sb.WriteString(line)
			if line == "\n" {
				return sb.String()
			}
		}
	}
	if frame := readFrame(); !strings.HasPrefix(frame, "event: pending\n") {
		t.Fatalf("first frame = %q, want pending", frame)
	}

	qrCall(t, s, http.MethodPost, "/api/qr/scan?ticket="+create.Ticket, "",
		withUA(qrTestPhoneUA), withIP(qrTestPhoneIP), func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "HomeAuth", Value: phone}) })

	if frame := readFrame(); frame != "event: scanned\ndata: {\"status\":\"scanned\"}\n\n" {
		t.Fatalf("second frame = %q, want scanned", frame)
	}
}

// TestQrCloseDeletesTicket covers the only endpoint allowed to delete a ticket,
// including the idempotent "already gone" reply.
func TestQrCloseDeletesTicket(t *testing.T) {
	s, fake := newQrTestServer(t)
	create := createTicket(t, s)
	target := "/api/qr/close?ticket=" + create.Ticket + "&listen=" + create.ListenKey

	rec := qrCall(t, s, http.MethodPost, target, "")
	if rec.Code != http.StatusOK || !decodeBody[qrOKBody](t, rec).OK {
		t.Fatalf("close = %d %s", rec.Code, rec.Body.String())
	}
	fake.mu.Lock()
	_, exists := fake.strings[qrTicketKey(create.Ticket)]
	fake.mu.Unlock()
	if exists {
		t.Fatal("close left the ticket in Redis")
	}

	rec = qrCall(t, s, http.MethodPost, target, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("second close = %d %s, want idempotent 200", rec.Code, rec.Body.String())
	}
	rec = qrCall(t, s, http.MethodPost, "/api/qr/close?ticket="+create.Ticket+"&listen="+strings.Repeat("0", 64), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("close of a missing ticket = %d %s, want 200", rec.Code, rec.Body.String())
	}
}

// TestQrCloseRevokesIssuedSession is the regression guard for the orphaned
// session: a desktop that closes the page between confirm and GET /api/qr/token
// must not leave a live, unclaimed token behind. GETDEL never runs in that
// sequence, so close itself has to revoke the session before deleting the ticket.
func TestQrCloseRevokesIssuedSession(t *testing.T) {
	s, fake := newQrTestServer(t)
	phone := seedSession(t, s, fake)
	create := createTicket(t, s)
	scanAndConfirm(t, s, phone, create)

	// Read the confirmed record before closing: the token only lives there and
	// in the session keys, so it is the handle needed to assert the revocation.
	fake.mu.Lock()
	var confirmed qrTicket
	_ = json.Unmarshal([]byte(fake.strings[qrTicketKey(create.Ticket)]), &confirmed)
	fake.mu.Unlock()
	if confirmed.Token == "" {
		t.Fatal("confirm did not store a session token on the ticket")
	}

	rec := qrCall(t, s, http.MethodPost, "/api/qr/close?ticket="+create.Ticket+"&listen="+create.ListenKey, "")
	if rec.Code != http.StatusOK || !decodeBody[qrOKBody](t, rec).OK {
		t.Fatalf("close = %d %s", rec.Code, rec.Body.String())
	}

	fake.mu.Lock()
	_, tokenLeft := fake.strings[confirmed.Token]
	inIndex := fake.sets[sessionIndexKey][confirmed.Token]
	_, ticketLeft := fake.strings[qrTicketKey(create.Ticket)]
	_, phoneLeft := fake.strings[phone]
	fake.mu.Unlock()
	if tokenLeft {
		t.Fatal("close left the issued session token in Redis")
	}
	if inIndex {
		t.Fatal("close left the issued session token in auth:sessions")
	}
	if ticketLeft {
		t.Fatal("close left the ticket in Redis")
	}
	// Revocation is scoped to the unclaimed desktop token: the phone's own
	// session, which confirmed the login, must survive.
	if !phoneLeft {
		t.Fatal("close revoked the phone's own session")
	}
}

// TestQrCloseAfterTokenRedemption pins the other side of the close contract:
// once the desktop has redeemed the token the ticket is already gone (GETDEL), so
// close must answer an idempotent 200 without panicking and must not revoke the
// session the desktop now holds.
func TestQrCloseAfterTokenRedemption(t *testing.T) {
	s, fake := newQrTestServer(t)
	phone := seedSession(t, s, fake)
	create := createTicket(t, s)
	scanAndConfirm(t, s, phone, create)

	rec := qrCall(t, s, http.MethodGet, "/api/qr/token?ticket="+create.Ticket+"&listen="+create.ListenKey, "", withUA(qrTestDesktopUA))
	if rec.Code != http.StatusOK {
		t.Fatalf("token = %d %s", rec.Code, rec.Body.String())
	}
	token := decodeBody[qrTokenBody](t, rec).Token

	rec = qrCall(t, s, http.MethodPost, "/api/qr/close?ticket="+create.Ticket+"&listen="+create.ListenKey, "")
	if rec.Code != http.StatusOK || !decodeBody[qrOKBody](t, rec).OK {
		t.Fatalf("close after redemption = %d %s, want 200", rec.Code, rec.Body.String())
	}

	fake.mu.Lock()
	_, alive := fake.strings[token]
	fake.mu.Unlock()
	if !alive {
		t.Fatal("close revoked the session the desktop already redeemed")
	}
}

// TestQrPhoneRequiresSession pins the 401 that makes the phone page render its
// inline TOTP form.
func TestQrPhoneRequiresSession(t *testing.T) {
	s, _ := newQrTestServer(t)
	create := createTicket(t, s)
	for _, ep := range []string{"/api/qr/scan?ticket=", "/api/qr/confirm?ticket="} {
		rec := qrCall(t, s, http.MethodPost, ep+create.Ticket, `{}`, withUA(qrTestPhoneUA))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s = %d %s, want 401", ep, rec.Code, rec.Body.String())
		}
		if got := decodeBody[errorBody](t, rec).Code; got != "unauthorized" {
			t.Fatalf("%s code = %q", ep, got)
		}
	}
}

// TestQrCreateExpiresIn pins the create contract: 120 seconds and an issuer-based
// QR content with no hard-coded host.
func TestQrCreateExpiresIn(t *testing.T) {
	s, _ := newQrTestServer(t)
	body := createTicket(t, s)
	if body.ExpiresIn != 120 {
		t.Fatalf("expiresIn = %d, want 120", body.ExpiresIn)
	}
	if !strings.HasPrefix(body.QRContent, s.cfg.Issuer+"/auth#qr=") {
		t.Fatalf("qrContent = %q, want issuer prefix", body.QRContent)
	}
}
