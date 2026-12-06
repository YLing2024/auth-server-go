// In-process fan-out for QR ticket state changes.
//
// The QR ticket itself lives in Redis, but the SSE connection that watches it is
// pinned to the process that created it: /api/qr/create, /api/qr/events and
// /api/qr/close may land on different handlers but must share one goroutine
// registry. A single process-local map is enough because this service is
// deployed as one replica. Scaling to more replicas requires replacing this hub
// with Redis pub/sub (one channel per ticket hash); without that, a subscriber
// on the wrong replica would never receive scanned/confirmed and would only
// leave through the 130s fallback timeout.
package httpapi

import "sync"

// qrSubBuffer is the per-subscriber queue depth. A ticket produces at most three
// state events (scanned, confirmed, closed) during its 120s life, so eight slots
// absorb every legitimate burst; the limit exists only to keep a stuck writer
// from blocking broadcast.
const qrSubBuffer = 8

// qrSubscription is one live SSE connection. events carries status strings; the
// internal qrStatusClosed value tells the handler to terminate without writing
// another SSE frame.
type qrSubscription struct {
	events chan string
}

// qrHub fans ticket events out to the SSE subscribers waiting on one ticket.
type qrHub struct {
	mu   sync.Mutex
	subs map[string]map[*qrSubscription]struct{}
}

// newQrHub returns an empty hub. The map is created eagerly so register never
// needs a nil check.
func newQrHub() *qrHub {
	return &qrHub{subs: map[string]map[*qrSubscription]struct{}{}}
}

// register subscribes to one ticket hash and returns the subscription the caller
// must pass to unregister. The caller owns the lifetime; a subscription that is
// never unregistered leaks until process exit.
func (h *qrHub) register(key string) *qrSubscription {
	sub := &qrSubscription{events: make(chan string, qrSubBuffer)}
	h.mu.Lock()
	defer h.mu.Unlock()
	set := h.subs[key]
	if set == nil {
		set = map[*qrSubscription]struct{}{}
		h.subs[key] = set
	}
	set[sub] = struct{}{}
	return sub
}

// unregister removes the subscription and drops the ticket's map entry once the
// last waiter leaves. Removing an unknown subscription is a no-op so the SSE
// handler can defer it unconditionally.
func (h *qrHub) unregister(key string, sub *qrSubscription) {
	h.mu.Lock()
	defer h.mu.Unlock()
	set := h.subs[key]
	if set == nil {
		return
	}
	delete(set, sub)
	if len(set) == 0 {
		delete(h.subs, key)
	}
}

// broadcast delivers status to every subscriber of key. Delivery is
// non-blocking: if a subscriber's queue is full the oldest event is dropped so
// the newest state still arrives. Status events are monotonic
// (pending → scanned → confirmed), so keeping the newest is the correct
// degradation for a stalled reader, and it never blocks the request handler.
func (h *qrHub) broadcast(key, status string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for sub := range h.subs[key] {
		select {
		case sub.events <- status:
			continue
		default:
		}
		select {
		case <-sub.events:
		default:
		}
		select {
		case sub.events <- status:
		default:
		}
	}
}
