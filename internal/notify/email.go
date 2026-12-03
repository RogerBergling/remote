// Package notify sends new-ticket email notifications over SMTP.
//
// It is deliberately small: one background worker, a bounded queue, plain text,
// and no retries. Ticket creation never waits for the SMTP server.
package notify

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	queueSize   = 32
	dialTimeout = 10 * time.Second
	sendTimeout = 20 * time.Second
)

// Config is the SMTP notification configuration.
type Config struct {
	Host     string
	Port     int
	From     string
	To       string
	Username string
	Password string
	AdminURL string
}

// Ticket is the notification payload.
type Ticket struct {
	Reference   string
	DisplayName string
	Issue       string
	CreatedAt   time.Time
}

// Notifier queues new-ticket emails.
type Notifier struct {
	cfg      Config
	logger   *slog.Logger
	queue    chan Ticket
	wg       sync.WaitGroup
	closeOne sync.Once
}

// New starts a notification worker when SMTP_HOST is configured. With no host,
// it returns a disabled notifier and does nothing.
func New(cfg Config, logger *slog.Logger) *Notifier {
	if logger == nil {
		logger = slog.Default()
	}
	n := &Notifier{
		cfg:    cfg,
		logger: logger,
	}
	if cfg.Host == "" {
		return n
	}
	n.queue = make(chan Ticket, queueSize)
	n.wg.Add(1)
	go n.worker()
	logger.Info("email notifications enabled",
		"smtp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		"to", cfg.To,
	)
	return n
}

// Enabled reports whether SMTP is configured.
func (n *Notifier) Enabled() bool { return n != nil && n.cfg.Host != "" }

// NotifyTicket queues a new-ticket email. It never blocks ticket creation.
func (n *Notifier) NotifyTicket(t Ticket) {
	if !n.Enabled() {
		return
	}
	select {
	case n.queue <- t:
	default:
		n.logger.Warn("email notification queue full", "ticket", t.Reference)
	}
}

// Close stops the worker after draining queued notifications.
func (n *Notifier) Close() {
	if n == nil || !n.Enabled() {
		return
	}
	n.closeOne.Do(func() {
		close(n.queue)
		n.wg.Wait()
	})
}

func (n *Notifier) worker() {
	defer n.wg.Done()
	for ticket := range n.queue {
		if err := n.send(ticket); err != nil {
			n.logger.Warn("send ticket email", "ticket", ticket.Reference, "error", err)
		} else {
			n.logger.Info("ticket email sent", "ticket", ticket.Reference)
		}
	}
}

func (n *Notifier) send(t Ticket) error {
	addr := net.JoinHostPort(n.cfg.Host, strconv.Itoa(n.cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(sendTimeout))

	client, err := smtp.NewClient(conn, n.cfg.Host)
	if err != nil {
		return err
	}
	defer client.Close()

	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{
			ServerName: n.cfg.Host,
			MinVersion: tls.VersionTLS12,
		}); err != nil {
			return fmt.Errorf("starttls: %w", err)
		}
	}
	if n.cfg.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", n.cfg.Username, n.cfg.Password, n.cfg.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := client.Mail(n.cfg.From); err != nil {
		return err
	}
	if err := client.Rcpt(n.cfg.To); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(buildMessage(n.cfg, t)); err != nil {
		_ = writer.Close()
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}

func buildMessage(cfg Config, t Ticket) []byte {
	subject := "[Remote] New support ticket " + sanitizeHeader(t.Reference)
	body := fmt.Sprintf(
		"New support ticket\r\n\r\n"+
			"Reference: %s\r\n"+
			"Name:      %s\r\n"+
			"Created:   %s\r\n\r\n"+
			"Issue:\r\n%s\r\n\r\n"+
			"Open the admin queue: %s\r\n",
		sanitizeHeader(t.Reference),
		sanitizeHeader(t.DisplayName),
		t.CreatedAt.UTC().Format(time.RFC3339),
		t.Issue,
		cfg.AdminURL,
	)
	return []byte(
		"From: " + sanitizeHeader(cfg.From) + "\r\n" +
			"To: " + sanitizeHeader(cfg.To) + "\r\n" +
			"Subject: " + subject + "\r\n" +
			"Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: text/plain; charset=UTF-8\r\n" +
			"Content-Transfer-Encoding: 8bit\r\n" +
			"\r\n" + body,
	)
}

func sanitizeHeader(value string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(value)
}
