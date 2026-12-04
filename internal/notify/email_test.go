package notify

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNotifyTicketSMTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	messages := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		writer := bufio.NewWriter(conn)
		write := func(line string) {
			_, _ = writer.WriteString(line + "\r\n")
			_ = writer.Flush()
		}
		write("220 test")

		var data strings.Builder
		inData := false
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" || line == ".\n" {
					inData = false
					write("250 OK")
					continue
				}
				data.WriteString(line)
				continue
			}
			command := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(command, "EHLO"):
				write("250-test")
				write("250 OK")
			case strings.HasPrefix(command, "HELO"),
				strings.HasPrefix(command, "MAIL FROM"),
				strings.HasPrefix(command, "RCPT TO"):
				write("250 OK")
			case command == "DATA":
				write("354 End data")
				inData = true
			case command == "QUIT":
				write("221 Bye")
				messages <- data.String()
				return
			default:
				write("250 OK")
			}
		}
	}()

	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portText)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	notifier := New(Config{
		Host:     host,
		Port:     port,
		From:     "remote@example.net",
		To:       "admin@example.net",
		AdminURL: "https://support.example.net/admin",
	}, logger)

	notifier.NotifyTicket(Ticket{
		Reference:   "R-TEST01",
		DisplayName: "Alice\nInjected",
		Issue:       "The printer is on fire",
		CreatedAt:   time.Now().UTC(),
	})

	select {
	case message := <-messages:
		for _, want := range []string{
			"Subject: [Remote] New support ticket R-TEST01",
			"Reference: R-TEST01",
			"Alice Injected",
			"The printer is on fire",
			"https://support.example.net/admin",
		} {
			if !strings.Contains(message, want) {
				t.Errorf("message missing %q:\n%s", want, message)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SMTP message")
	}
	notifier.Close()
}

func TestNotifyFallsBackWhenStartTLSFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	messages := make(chan string, 1)
	go func() {
	acceptLoop:
		for attempt := 0; attempt < 2; attempt++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			offerTLS := attempt == 0
			reader := bufio.NewReader(conn)
			writer := bufio.NewWriter(conn)
			write := func(line string) {
				_, _ = writer.WriteString(line + "\r\n")
				_ = writer.Flush()
			}
			write("220 test")

			var data strings.Builder
			inData := false
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					_ = conn.Close()
					continue acceptLoop
				}
				if inData {
					if line == ".\r\n" || line == ".\n" {
						inData = false
						write("250 OK")
						continue
					}
					data.WriteString(line)
					continue
				}
				command := strings.ToUpper(strings.TrimSpace(line))
				switch {
				case strings.HasPrefix(command, "EHLO"):
					write("250-test")
					if offerTLS {
						write("250 STARTTLS")
					} else {
						write("250 OK")
					}
				case command == "STARTTLS":
					write("454 TLS not available")
					_ = conn.Close()
					continue acceptLoop
				case strings.HasPrefix(command, "HELO"),
					strings.HasPrefix(command, "MAIL FROM"),
					strings.HasPrefix(command, "RCPT TO"):
					write("250 OK")
				case command == "DATA":
					write("354 End data")
					inData = true
				case command == "QUIT":
					write("221 Bye")
					messages <- data.String()
					_ = conn.Close()
					return
				default:
					write("250 OK")
				}
			}
		}
	}()

	host, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portText)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	notifier := New(Config{
		Host:     host,
		Port:     port,
		From:     "remote@example.net",
		To:       "admin@example.net",
		AdminURL: "https://support.example.net/admin",
		TLSMode:  "auto",
	}, logger)
	defer notifier.Close()

	notifier.NotifyTicket(Ticket{
		Reference:   "R-FALLBACK",
		DisplayName: "Alice",
		Issue:       "Fallback test",
		CreatedAt:   time.Now().UTC(),
	})

	select {
	case message := <-messages:
		if !strings.Contains(message, "Reference: R-FALLBACK") {
			t.Fatalf("message = %s", message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the plaintext fallback message")
	}
}

func TestBuildMessageHeaderInjection(t *testing.T) {
	message := string(buildMessage(Config{
		From:     "remote@example.net",
		To:       "admin@example.net",
		AdminURL: "https://support.example.net/admin",
	}, Ticket{
		Reference:   "R-1\r\nBcc: evil@example.net",
		DisplayName: "Alice",
		Issue:       "x",
		CreatedAt:   time.Now().UTC(),
	}))
	if strings.Contains(message, "\r\nBcc:") {
		t.Fatalf("header injection survived:\n%s", message)
	}
}
