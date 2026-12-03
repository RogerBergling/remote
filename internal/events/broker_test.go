package events

import (
	"testing"
	"time"
)

func TestBrokerPublishesToAllSubscribers(t *testing.T) {
	broker := New()
	first, cancelFirst, ok := broker.Subscribe()
	if !ok {
		t.Fatal("first subscription was rejected")
	}
	defer cancelFirst()
	second, cancelSecond, ok := broker.Subscribe()
	if !ok {
		t.Fatal("second subscription was rejected")
	}
	defer cancelSecond()

	broker.Publish(Event{Type: TypeTicket, TicketID: "ticket-1"})

	for name, ch := range map[string]<-chan Event{"first": first, "second": second} {
		select {
		case event := <-ch:
			if event.Type != TypeTicket || event.TicketID != "ticket-1" {
				t.Fatalf("%s event = %#v", name, event)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s subscriber did not receive the event", name)
		}
	}
}

func TestBrokerCancelIsIdempotentAndStopsDelivery(t *testing.T) {
	broker := New()
	ch, cancel, ok := broker.Subscribe()
	if !ok {
		t.Fatal("subscription was rejected")
	}
	cancel()
	cancel()

	broker.Publish(Event{Type: TypeQueue})

	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("closed subscriber received an event")
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("cancel did not close the subscriber channel")
	}
}
