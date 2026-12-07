package httpapi

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"auth-server-go/internal/totp"
)

// TestLoginSetsHomeAuthCookie pins the bare-access fix: a successful /api/login
// must hand the browser the same host-only HomeAuth cookie that /authorize
// writes, while leaving the {token, expiresIn} body contract untouched. Deleting
// the SetSessionCookie call (or adding a Domain) turns this red.
func TestLoginSetsHomeAuthCookie(t *testing.T) {
	s, _ := newQrTestServer(t)
	s.secrets = totp.NewSecretStore(filepath.Join(t.TempDir(), "totp-secret.json"))
	s.fpRotator = newFingerprintRotator()

	const secret = "JBSWY3DPEHPK3PXP"
	if err := s.secrets.Save(secret); err != nil {
		t.Fatalf("save totp secret: %v", err)
	}
	code, err := totp.Generate(secret, time.Now().Unix())
	if err != nil {
		t.Fatalf("generate totp: %v", err)
	}

	rec := qrCall(t, s, http.MethodPost, "/api/login", `{"code":"`+code+`"}`,
		withUA(qrTestDesktopUA), withIP(qrTestDesktopIP))
	if rec.Code != http.StatusOK {
		t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
	}

	body := decodeBody[loginBody](t, rec)
	if body.Token == "" || len(body.Token) != 64 {
		t.Fatalf("token = %q, want 64 hex chars", body.Token)
	}
	if body.ExpiresIn != 900 {
		t.Fatalf("expiresIn = %d, want the short-session TTL 900", body.ExpiresIn)
	}

	var homeAuth string
	for _, c := range rec.Header().Values("Set-Cookie") {
		if strings.HasPrefix(c, "HomeAuth=") {
			homeAuth = c
		}
	}
	if homeAuth == "" {
		t.Fatal("login response has no HomeAuth Set-Cookie")
	}
	if !strings.HasPrefix(homeAuth, "HomeAuth="+body.Token+";") {
		t.Fatalf("HomeAuth value = %q, want the issued token", homeAuth)
	}
	for _, attr := range []string{"Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=900"} {
		if !strings.Contains(homeAuth, attr) {
			t.Errorf("HomeAuth cookie %q missing %q", homeAuth, attr)
		}
	}
	if strings.Contains(homeAuth, "Domain=") {
		t.Errorf("HomeAuth cookie %q must be host-only (no Domain)", homeAuth)
	}

	// The freshly written cookie must be accepted by /api/me on the next request.
	me := qrCall(t, s, http.MethodGet, "/api/me", "",
		func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "HomeAuth", Value: body.Token}) })
	if me.Code != http.StatusOK {
		t.Fatalf("/api/me = %d %s", me.Code, me.Body.String())
	}
	if got := decodeBody[meSignedIn](t, me); !got.Authenticated || got.Subject != "linden" {
		t.Fatalf("/api/me = %+v, want authenticated linden", got)
	}
}

// TestQrTokenSetsHomeAuthCookie pins the same bare-access guarantee for the QR
// path: a desktop that redeems a confirmed ticket must receive the HomeAuth
// cookie, because the browser never puts the body token into the URL. Removing
// SetSessionCookie from handleQrToken turns this red — and that regression is
// exactly what shipped once: TOTP logged in on a bare visit while QR silently
// stayed on the QR page because /api/me could not see a session.
func TestQrTokenSetsHomeAuthCookie(t *testing.T) {
	s, fake := newQrTestServer(t)
	phone := seedSession(t, s, fake)
	create := createTicket(t, s)
	scanAndConfirm(t, s, phone, create)

	target := "/api/qr/token?ticket=" + create.Ticket + "&listen=" + create.ListenKey
	rec := qrCall(t, s, http.MethodGet, target, "", withUA(qrTestDesktopUA))
	if rec.Code != http.StatusOK {
		t.Fatalf("token = %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody[qrTokenBody](t, rec)
	if body.Token == "" || len(body.Token) != 64 {
		t.Fatalf("token = %q, want 64 hex chars", body.Token)
	}

	var homeAuth string
	for _, c := range rec.Header().Values("Set-Cookie") {
		if strings.HasPrefix(c, "HomeAuth=") {
			homeAuth = c
		}
	}
	if homeAuth == "" {
		t.Fatal("qr token response has no HomeAuth Set-Cookie")
	}
	if !strings.HasPrefix(homeAuth, "HomeAuth="+body.Token+";") {
		t.Fatalf("HomeAuth value = %q, want the redeemed token", homeAuth)
	}
	for _, attr := range []string{"Path=/", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(homeAuth, attr) {
			t.Errorf("HomeAuth cookie %q missing %q", homeAuth, attr)
		}
	}
	if strings.Contains(homeAuth, "Domain=") {
		t.Errorf("HomeAuth cookie %q must be host-only (no Domain)", homeAuth)
	}

	// The cookie just written must satisfy /api/me for the desktop.
	me := qrCall(t, s, http.MethodGet, "/api/me", "",
		func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "HomeAuth", Value: body.Token}) })
	if me.Code != http.StatusOK {
		t.Fatalf("/api/me = %d %s", me.Code, me.Body.String())
	}
	if got := decodeBody[meSignedIn](t, me); !got.Authenticated || got.Subject != "linden" {
		t.Fatalf("/api/me = %+v, want authenticated linden", got)
	}
}
