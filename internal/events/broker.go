// Package events provides a small in-process fan-out broker for live UI
// updates. Events are only wake-up hints; handlers still fetch the data they
// need through the normal authenticated APIs.
package events

import "sync"

// Type identifies the kind of change that happened.
type Type string

const (
	// TypeTicket means a ticket or its view state changed.
	TypeTicket Type = "ticket"
	// TypeQueue means the admin queue changed.
	TypeQueue Type = "queue"
	// TypeMessage means a ticket chat message was added.
	TypeMessage Type = "message"
)

// Event is a minimal notification sent to connected browsers.
type Event struct {
	Type     Type   `json:"type"`
	TicketID string `json:"ticket_id,omitempty"`
}

const maxSubscribers = 512

// Broker fans out events to all current subscribers.
type Broker struct {
	mu          sync.Mutex
	subscribers map[chan Event]struct{}
}

// New creates a broker.
func New() *Broker {
	return &Broker{subscribers: make(map[chan Event]struct{})}
}

// Subscribe returns a channel, a cancel function, and whether a slot was
// available. The channel is closed when cancel is called. Slow subscribers
// drop events rather than blocking ticket operations; the clients keep a
// polling fallback. The subscriber cap bounds idle SSE connections.
func (b *Broker) Subscribe() (<-chan Event, func(), bool) {
	ch := make(chan Event, 64)

	b.mu.Lock()
	if len(b.subscribers) >= maxSubscribers {
		b.mu.Unlock()
		return nil, func() {}, false
	}
	b.subscribers[ch] = struct{}{}
	b.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			b.mu.Lock()
			if _, ok := b.subscribers[ch]; ok {
				delete(b.subscribers, ch)
				close(ch)
			}
			b.mu.Unlock()
		})
	}
	return ch, cancel, true
}

// Publish sends an event to every current subscriber without blocking.
func (b *Broker) Publish(event Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subscribers {
		select {
		case ch <- event:
		default:
		}
	}
}
