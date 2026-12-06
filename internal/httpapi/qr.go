// QR login: the phone-assisted counterpart of the TOTP login.
//
// A desktop browser creates a ticket, shows it as a QR code and waits on an SSE
// stream for a state change. A signed-in phone scans the QR content, marks the
// ticket "scanned", then explicitly confirms. Confirmation issues a session with
// exactly the same primitive as POST /api/login (newSessionToken + SET + session
// metadata), so the token that the desktop finally picks up enters the existing
// /authorize?token= → OIDC → gateway path with no QR-specific branch anywhere.
//
// The session token never travels over SSE: the stream carries only status
// strings, and the token is fetched once from GET /api/qr/token, which atomically
// GETDELs the ticket.
package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"auth-server-go/internal/jsonx"
	"auth-server-go/internal/oidc"
)

const (
	// qrTicketTTL is the fixed ticket lifetime: long enough for a phone to unlock
	// and confirm, short enough that a leaked QR image is useless after two
	// minutes. It is deliberately not configurable so the desktop countdown and
	// the SSE fallback stay in sync with Redis.
	qrTicketTTL = 120 * time.Second
	// qrStreamLimit is the SSE safety net: ticket TTL plus ten seconds of slack
	// for clock skew between the create and the subscription. When nothing was
	// pushed by then the record has certainly expired, so the stream emits
	// "expired" and closes instead of hanging forever.
	qrStreamLimit = qrTicketTTL + 10*time.Second
	// qrHeartbeat is the SSE comment interval. Twenty seconds stays below the
	// common 30–60s idle timeout of proxies and mobile NAT, which would otherwise
	// silently drop a quiet connection.
	qrHeartbeat = 20 * time.Second
	// qrUserAgentMax mirrors the session metadata cap: 300 runes, the same value
	// auth:session:<token>.userAgent uses, so the token endpoint can compare the
	// stored desktop UA with the requester's truncated UA.
	qrUserAgentMax = 300
	// qrTicketKeyPrefix namespaces ticket records in Redis DB 0 next to sessions.
	qrTicketKeyPrefix = "qr:ticket:"
	// qrIssuerAuthPath is the fragment path the phone page recognises. The QR
	// content is the configured issuer plus this suffix; the host is never
	// hard-coded.
	qrIssuerAuthPath = "/auth#qr="

	qrStatusPending   = "pending"
	qrStatusScanned   = "scanned"
	qrStatusConfirmed = "confirmed"
	qrStatusExpired   = "expired"
	// qrStatusClosed is an internal hub signal for POST /api/qr/close. It is never
	// written to an SSE frame; it only tells the waiting goroutine to exit.
	qrStatusClosed = "closed"
)

// errQRCorrupt marks a ticket record that exists but cannot be decoded. It is
// reported as expired/ticket_expired to clients: the record is unusable and the
// desktop must create a new one.
var errQRCorrupt = errors.New("qr: ticket record is not valid JSON")

// qrPeer is the desktop/phone half of a ticket. ua is stored raw (truncated); the
// device name shown to the phone is derived with deviceNameFromUA at response
// time, so the raw value stays available for the token endpoint's UA check.
type qrPeer struct {
	UA string `json:"ua"`
	IP string `json:"ip"`
}

// qrTicket is the JSON value stored at qr:ticket:<sha256(ticket)>.
//
// token is not part of the plain ticket schema: the desktop picks it up with
// GETDEL on this same key, which is only possible if the confirmed record
// carries it. It is written at confirm time, never serialised into any HTTP
// response except /api/qr/token, and never logged.
type qrTicket struct {
	Ticket    string `json:"ticket"`
	Listen    string `json:"listen"`
	Status    string `json:"status"`
	Desktop   qrPeer `json:"desktop"`
	Phone     qrPeer `json:"phone"`
	Remember  bool   `json:"remember"`
	Sub       string `json:"sub"`
	Sid       string `json:"sid"`
	CreatedAt int64  `json:"createdAt"`
	Token     string `json:"token,omitempty"`
}

// Response bodies. They are structs rather than maps because Go sorts map keys
// while the documented JSON examples list fields in a fixed order.
type qrCreateBody struct {
	Ticket    string `json:"ticket"`
	ListenKey string `json:"listenKey"`
	ExpiresIn int    `json:"expiresIn"`
	QRContent string `json:"qrContent"`
}

// qrDesktopBody is what the phone shows about the waiting desktop. UA holds the
// converted device name (deviceNameFromUA), never the raw user agent.
type qrDesktopBody struct {
	UA       string `json:"ua"`
	IP       string `json:"ip"`
	Location string `json:"location"`
}

type qrScanBody struct {
	Status    string        `json:"status"`
	Desktop   qrDesktopBody `json:"desktop"`
	ExpiresIn int           `json:"expiresIn"`
}

type qrStatusBody struct {
	Status string `json:"status"`
}

type qrTokenBody struct {
	Token     string `json:"token"`
	ExpiresIn int    `json:"expiresIn"`
}

type qrOKBody struct {
	OK bool `json:"ok"`
}

// qrTicketKey is the Redis key for a ticket. Only the hash is stored as the key
// so a Redis dump does not leak live QR contents (the plaintext ticket still has
// to live in the value for comparison, see §1).
func qrTicketKey(ticket string) string { return qrTicketKeyPrefix + sha256hex(ticket) }

// qrTicketParam extracts and validates the 64-hex ticket query parameter.
func qrTicketParam(r *http.Request) string {
	t := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if !tokenIDRe.MatchString(t) {
		return ""
	}
	return t
}

// qrListenParam extracts the private listen key query parameter.
func qrListenParam(r *http.Request) string {
	return strings.TrimSpace(r.URL.Query().Get("listen"))
}

// qrListenValid compares sha256(listen) with the stored hash in constant time so
// the listen key cannot be recovered byte by byte through timing.
func qrListenValid(rec *qrTicket, listen string) bool {
	if rec == nil || listen == "" || rec.Listen == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sha256hex(listen)), []byte(rec.Listen)) == 1
}

// qrLoad reads and decodes a ticket. A missing key reports (nil, nil) so callers
// can answer 410; transport failures and corrupt values return an error.
func (s *Server) qrLoad(ctx context.Context, ticket string) (*qrTicket, error) {
	raw, err := s.store.Client().Get(ctx, qrTicketKey(ticket)).Result()
	if errors.Is(err, goredis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec qrTicket
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, errQRCorrupt
	}
	return &rec, nil
}

// qrStore writes a ticket record. keepTTL is true for state transitions: the
// two-minute clock must start at create, not at scan or confirm, or a phone that
// dawdles would silently extend the desktop's countdown.
func (s *Server) qrStore(ctx context.Context, rec *qrTicket, keepTTL bool) error {
	raw, err := jsonx.Marshal(rec)
	if err != nil {
		return err
	}
	args := goredis.SetArgs{}
	if keepTTL {
		args.KeepTTL = true
	} else {
		args.TTL = qrTicketTTL
	}
	return s.store.Client().SetArgs(ctx, qrTicketKey(rec.Ticket), string(raw), args).Err()
}

// qrRemainingSeconds rounds the ticket TTL up to whole seconds, matching the
// "expiresIn = 118" example. A missing key or failed TTL query degrades to 0.
func (s *Server) qrRemainingSeconds(ctx context.Context, ticket string) int {
	d, err := s.store.Client().TTL(ctx, qrTicketKey(ticket)).Result()
	if err != nil || d <= 0 {
		return 0
	}
	return int((d + time.Second - 1) / time.Second)
}

// qrPhoneSession resolves the phone's login session from any channel the rest of
// the API accepts: the HomeAuth cookie first, then ?token=, X-Auth-Token and
// Bearer (tokenFrom's precedence). ValidateToken covers legacy sessions, SSO
// cookies and access tokens, so no new identity code is introduced.
func (s *Server) qrPhoneSession(r *http.Request) (*oidc.ResolvedSession, bool) {
	if s.oidc == nil {
		return nil, false
	}
	ctx := r.Context()
	if tok := s.oidc.CookieToken(r); tok != "" {
		if sess := s.oidc.ValidateToken(ctx, tok); sess != nil {
			return sess, true
		}
	}
	if tok := tokenFrom(r); tok != "" {
		if sess := s.oidc.ValidateToken(ctx, tok); sess != nil {
			return sess, true
		}
	}
	return nil, false
}

// qrLocation reuses the login geo resolver for the desktop's address. A hit in
// the 24h cache is free and is the common case: the desktop's own login resolved
// the same IP. A miss costs one bounded provider call (the resolver's 2.5s
// client timeout) so the phone still sees a location on the first scan; any
// failure degrades to the empty string, never to a failed scan.
func (s *Server) qrLocation(ip string) string {
	if s.geo == nil || ip == "" || isPrivateIP(ip) {
		return ""
	}
	if loc, ok := s.geo.cacheGet(ip); ok {
		return loc
	}
	location := ""
	if data := s.geo.fetch(ip); data != nil && (data.Status == "success" || data.Success) {
		parts := []string{}
		for _, p := range []string{data.Country, firstNonEmpty(data.RegionName, data.Region), data.City} {
			if p != "" {
				parts = append(parts, p)
			}
		}
		location = strings.TrimSpace(strings.Join(parts, ", "))
	}
	s.geo.cacheSet(ip, location)
	return location
}

// qrAuditID is the only ticket fragment allowed in audit logs: the first eight
// hex characters are enough to correlate an incident without exposing a live
// ticket that could still be redeemed.
func qrAuditID(ticket string) string {
	if len(ticket) <= 8 {
		return ticket
	}
	return ticket[:8]
}

// handleQrCreate creates a pending ticket for the desktop login page.
func (s *Server) handleQrCreate(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	// Sharing the login limiter means an IP that is brute-forcing /api/login
	// cannot keep spraying QR tickets either. The counter is read-only here:
	// creating a QR never counts as a failed login.
	if st := s.appLimiter.Status(ip); st.Locked {
		writeJSON(w, http.StatusTooManyRequests, newRateLimitBody(st.RetryAfter))
		return
	}
	if !s.store.Available() {
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
		return
	}
	ticket := newSessionToken()
	listenKey := newSessionToken()
	rec := &qrTicket{
		Ticket: ticket,
		Listen: sha256hex(listenKey),
		Status: qrStatusPending,
		Desktop: qrPeer{
			UA: truncateRunes(r.Header.Get("User-Agent"), qrUserAgentMax),
			IP: ip,
		},
		CreatedAt: time.Now().UnixMilli(),
	}
	if err := s.qrStore(r.Context(), rec, false); err != nil {
		s.log().Error("qr: 创建票据失败", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, qrCreateBody{
		Ticket:    ticket,
		ListenKey: listenKey,
		ExpiresIn: int(qrTicketTTL / time.Second),
		QRContent: s.cfg.Issuer + qrIssuerAuthPath + ticket,
	})
}

// qrWriteEvent emits one SSE frame. Status values are internal constants, so the
// JSON body is built with %q instead of a full encoder.
func qrWriteEvent(w io.Writer, status string) {
	_, _ = fmt.Fprintf(w, "event: %s\ndata: {\"status\":%q}\n\n", status, status)
}

// handleQrEvents streams ticket state changes to the desktop. It never deletes
// the ticket on disconnect: a dropped EventSource reconnects automatically, and
// treating a flaky network as "user left" would kill a valid QR code.
func (s *Server) handleQrEvents(w http.ResponseWriter, r *http.Request) {
	ticket := qrTicketParam(r)
	if ticket == "" {
		writeJSON(w, http.StatusGone, errorBody{Code: "ticket_expired", Message: "票据不存在或已过期"})
		return
	}
	if !s.store.Available() {
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
		return
	}
	rec, err := s.qrLoad(r.Context(), ticket)
	if err != nil || rec == nil {
		writeJSON(w, http.StatusGone, errorBody{Code: "ticket_expired", Message: "票据不存在或已过期"})
		return
	}
	if !qrListenValid(rec, qrListenParam(r)) {
		writeJSON(w, http.StatusUnauthorized, errorBody{Code: "invalid_listen_key", Message: "订阅密钥无效"})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	// X-Accel-Buffering tells nginx not to buffer this response. The deployment
	// also needs `proxy_buffering off` on the matching location; the header alone
	// is the part this service owns.
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher, ok := w.(http.Flusher)
	if !ok {
		// net/http's ResponseWriter always flushes; a custom wrapper that does not
		// cannot run an event stream, so fail loudly instead of silently buffering.
		s.log().Error("qr: 响应写入器不支持Flush")
		return
	}

	// First read: a ticket that is already scanned or confirmed must answer at
	// once. Registering first would leave the event in the past.
	switch rec.Status {
	case qrStatusScanned, qrStatusConfirmed:
		qrWriteEvent(w, rec.Status)
		flusher.Flush()
		return
	}

	key := qrTicketKey(ticket)
	sub := s.qrHub.register(key)
	defer s.qrHub.unregister(key, sub)

	// Second read closes the window between the first read and registration: an
	// event that landed in that gap is visible here and would otherwise wait
	// forever because its broadcast had no subscriber yet.
	rec2, err := s.qrLoad(r.Context(), ticket)
	if err != nil || rec2 == nil {
		qrWriteEvent(w, qrStatusExpired)
		flusher.Flush()
		return
	}
	switch rec2.Status {
	case qrStatusScanned, qrStatusConfirmed:
		qrWriteEvent(w, rec2.Status)
		flusher.Flush()
		return
	default:
		qrWriteEvent(w, qrStatusPending)
	}
	flusher.Flush()

	heartbeat := time.NewTicker(qrHeartbeat)
	defer heartbeat.Stop()
	deadline := time.NewTimer(qrStreamLimit)
	defer deadline.Stop()

	for {
		select {
		case <-r.Context().Done():
			// Client went away (tab closed, network drop). Keep the ticket.
			return
		case <-deadline.C:
			qrWriteEvent(w, qrStatusExpired)
			flusher.Flush()
			return
		case <-heartbeat.C:
			_, _ = io.WriteString(w, ": keepalive\n\n")
			flusher.Flush()
		case status := <-sub.events:
			if status == qrStatusClosed {
				return
			}
			qrWriteEvent(w, status)
			flusher.Flush()
			if status == qrStatusConfirmed || status == qrStatusExpired {
				return
			}
		}
	}
}

// handleQrScan marks a ticket as seen by a signed-in phone. Scanning alone never
// authorises anything: the session is only issued by handleQrConfirm.
func (s *Server) handleQrScan(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.qrPhoneSession(r); !ok {
		writeJSON(w, http.StatusUnauthorized, errorBody{Code: "unauthorized", Message: "请先登录"})
		return
	}
	if !s.store.Available() {
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
		return
	}
	ticket := qrTicketParam(r)
	if ticket == "" {
		writeJSON(w, http.StatusGone, errorBody{Code: "ticket_expired", Message: "票据不存在或已过期"})
		return
	}
	rec, err := s.qrLoad(r.Context(), ticket)
	if err != nil || rec == nil {
		writeJSON(w, http.StatusGone, errorBody{Code: "ticket_expired", Message: "票据不存在或已过期"})
		return
	}
	switch rec.Status {
	case qrStatusConfirmed:
		writeJSON(w, http.StatusConflict, errorBody{Code: "already_confirmed", Message: "该二维码已确认登录"})
		return
	case qrStatusScanned:
		// Idempotent: a phone reloading the page must not re-broadcast, or the
		// desktop would flash the "scanned" hint again.
	default:
		rec.Status = qrStatusScanned
		rec.Phone = qrPeer{
			UA: truncateRunes(r.Header.Get("User-Agent"), qrUserAgentMax),
			IP: clientIP(r),
		}
		if err := s.qrStore(r.Context(), rec, true); err != nil {
			s.log().Error("qr: 更新扫码状态失败", "error", err)
			writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
			return
		}
		s.qrHub.broadcast(qrTicketKey(ticket), qrStatusScanned)
	}
	writeJSON(w, http.StatusOK, qrScanBody{
		Status: rec.Status,
		Desktop: qrDesktopBody{
			UA:       deviceNameFromUA(rec.Desktop.UA),
			IP:       rec.Desktop.IP,
			Location: s.qrLocation(rec.Desktop.IP),
		},
		ExpiresIn: s.qrRemainingSeconds(r.Context(), ticket),
	})
}

// handleQrConfirm is the actual authorisation step. It issues the same session
// POST /api/login would, but records the *desktop's* user agent and address as
// the session origin, because the desktop is the device that will hold it.
func (s *Server) handleQrConfirm(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.qrPhoneSession(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, errorBody{Code: "unauthorized", Message: "请先登录"})
		return
	}
	if !s.store.Available() {
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
		return
	}
	ticket := qrTicketParam(r)
	if ticket == "" {
		writeJSON(w, http.StatusGone, errorBody{Code: "ticket_expired", Message: "票据不存在或已过期"})
		return
	}
	rec, err := s.qrLoad(r.Context(), ticket)
	if err != nil || rec == nil {
		writeJSON(w, http.StatusGone, errorBody{Code: "ticket_expired", Message: "票据不存在或已过期"})
		return
	}
	if rec.Status != qrStatusScanned {
		writeJSON(w, http.StatusConflict, errorBody{Code: "invalid_state", Message: "请先扫码再确认"})
		return
	}

	remember := bodyBool(readJSONBody(r), "remember")
	ctx := r.Context()
	token := newSessionToken()
	ttl := sessionTTLFor(s.cfg, remember)
	if err := s.store.Client().Set(ctx, token, s.subject, ttl).Err(); err != nil {
		s.log().Error("qr: redis SET 失败", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
		return
	}
	deviceName := qrDeviceName(rec.Desktop.UA)
	if err := s.registerSessionMetaWithOrigin(ctx, token, deviceName, rec.Desktop.UA, rec.Desktop.IP, remember, "qr"); err != nil {
		s.log().Error("qr: 会话元数据写入失败", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
		return
	}
	// Dedup compares the *desktop's* address and UA, like a normal login from
	// that browser would: an older session of the same desktop is replaced, and
	// the phone's own session (different IP/UA) is untouched.
	if err := s.dedupSameDeviceSessionsWithOrigin(ctx, token, rec.Desktop.IP, rec.Desktop.UA); err != nil {
		s.log().Error("qr: 同设备会话去重失败", "error", err)
	}

	rec.Status = qrStatusConfirmed
	rec.Sub = sess.Sub
	rec.Sid = sha256hex(token)[:16]
	rec.Remember = remember
	rec.Token = token
	if err := s.qrStore(ctx, rec, true); err != nil {
		// The session already exists; the ticket simply cannot be handed out. A
		// retry issues a fresh session and the dedup above replaces this orphan.
		s.log().Error("qr: 写入确认状态失败", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
		return
	}
	s.qrHub.broadcast(qrTicketKey(ticket), qrStatusConfirmed)
	s.log().Info("qr: 确认登录",
		"ticket", qrAuditID(ticket),
		"desktop_ip", rec.Desktop.IP,
		"phone_ip", rec.Phone.IP,
		"remember", remember,
	)
	writeJSON(w, http.StatusOK, qrStatusBody{Status: qrStatusConfirmed})
}

// handleQrToken hands the issued session token to the desktop exactly once.
// The UA check stops a leaked ticket from being redeemed in another browser:
// the ticket is public (it was in the QR code), the desktop UA is not.
func (s *Server) handleQrToken(w http.ResponseWriter, r *http.Request) {
	ticket := qrTicketParam(r)
	if ticket == "" {
		writeJSON(w, http.StatusGone, errorBody{Code: "ticket_expired", Message: "票据不存在或已过期"})
		return
	}
	if !s.store.Available() {
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
		return
	}
	rec, err := s.qrLoad(r.Context(), ticket)
	if err != nil || rec == nil {
		writeJSON(w, http.StatusGone, errorBody{Code: "ticket_expired", Message: "票据不存在或已过期"})
		return
	}
	if !qrListenValid(rec, qrListenParam(r)) {
		writeJSON(w, http.StatusUnauthorized, errorBody{Code: "invalid_listen_key", Message: "订阅密钥无效"})
		return
	}
	if rec.Status != qrStatusConfirmed {
		writeJSON(w, http.StatusConflict, errorBody{Code: "not_confirmed", Message: "尚未确认登录"})
		return
	}
	if truncateRunes(r.Header.Get("User-Agent"), qrUserAgentMax) != rec.Desktop.UA {
		writeJSON(w, http.StatusForbidden, errorBody{Code: "ua_mismatch", Message: "浏览器环境与创建票据时不一致"})
		return
	}
	// GETDEL is the one-time gate. It runs only after the state/UA checks so a
	// premature poll neither consumes the ticket nor loses the token.
	raw, err := s.store.Client().GetDel(r.Context(), qrTicketKey(ticket)).Result()
	if err != nil || raw == "" {
		writeJSON(w, http.StatusGone, errorBody{Code: "ticket_expired", Message: "票据不存在或已过期"})
		return
	}
	var final qrTicket
	if err := json.Unmarshal([]byte(raw), &final); err != nil || final.Token == "" || final.Status != qrStatusConfirmed {
		writeJSON(w, http.StatusConflict, errorBody{Code: "not_confirmed", Message: "尚未确认登录"})
		return
	}
	expiresIn := int(sessionTTLFor(s.cfg, final.Remember) / time.Second)
	if d, err := s.store.Client().TTL(r.Context(), final.Token).Result(); err == nil && d > 0 {
		expiresIn = int((d + time.Second - 1) / time.Second)
	}
	s.log().Info("qr: 下发会话令牌",
		"ticket", qrAuditID(ticket),
		"desktop_ip", rec.Desktop.IP,
	)
	writeJSON(w, http.StatusOK, qrTokenBody{Token: final.Token, ExpiresIn: expiresIn})
}

// handleQrClose revokes a ticket when the desktop page closes. Only this endpoint
// deletes a waiting ticket; an SSE disconnect must not (see handleQrEvents).
func (s *Server) handleQrClose(w http.ResponseWriter, r *http.Request) {
	ticket := qrTicketParam(r)
	if ticket == "" {
		// Idempotent by contract: nothing to delete is a success.
		writeJSON(w, http.StatusOK, qrOKBody{OK: true})
		return
	}
	if !s.store.Available() {
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
		return
	}
	rec, err := s.qrLoad(r.Context(), ticket)
	if err != nil {
		s.log().Error("qr: 读取待注销票据失败", "error", err)
	}
	if rec != nil {
		if !qrListenValid(rec, qrListenParam(r)) {
			writeJSON(w, http.StatusUnauthorized, errorBody{Code: "invalid_listen_key", Message: "订阅密钥无效"})
			return
		}
		key := qrTicketKey(ticket)
		if err := s.store.Client().Del(r.Context(), key).Err(); err != nil {
			s.log().Error("qr: 删除票据失败", "error", err)
			writeJSON(w, http.StatusServiceUnavailable, errorBody{Code: "redis_unavailable", Message: "Session store unavailable"})
			return
		}
		s.qrHub.broadcast(key, qrStatusClosed)
	}
	writeJSON(w, http.StatusOK, qrOKBody{OK: true})
}

// qrDeviceName labels the desktop session. The "· 扫码" suffix keeps it
// distinguishable from the phone's own session in the device list.
func qrDeviceName(ua string) string {
	name := deviceNameFromUA(ua)
	if name == "" {
		return "扫码登录"
	}
	return truncateRunes(name+" · 扫码", 64)
}
