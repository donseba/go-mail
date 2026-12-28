// Package mail sends e-mail: plain text, with HTML next to it, and with
// files. An app picks a Sender: SMTP is built in, Log writes messages to
// the log for development, Memory keeps them for tests, and any other
// provider implements Sender. It uses the standard library only.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Message is one e-mail. Text is required; HTML is optional.
type Message struct {
	// To are the recipients' addresses; every recipient sees them all.
	To []string
	// ReplyTo is where replies go instead of the sender, such as the
	// visitor who filled in a contact form.
	ReplyTo string
	Subject string
	// Text is the plain text body, which every mail program can show.
	Text string
	// HTML is the optional rich body, sent next to Text.
	HTML string
	// Headers are extra header fields, for example List-Unsubscribe and
	// List-Unsubscribe-Post (RFC 8058) on newsletters. Compose refuses names
	// it writes itself, such as From or Content-Type, and line breaks.
	Headers map[string]string
	// Attachments are files that go with the message, such as the PDF of
	// an invoice.
	Attachments []Attachment
}

// Attachment is a file that goes with a message.
type Attachment struct {
	// Name is the file name the recipient sees, such as invoice.pdf.
	Name string
	// ContentType is the media type, such as application/pdf; empty is
	// application/octet-stream.
	ContentType string
	Data        []byte
}

// Sender delivers messages.
type Sender interface {
	Send(ctx context.Context, message Message) error
}

// Describer is a Sender that can say how it sends, for people who check
// an app's set-up: "SMTP
// mail.example.com:587, from Site <noreply@example.com>". The description
// never holds a secret, such as a password or an API key. SMTP, Log and
// Memory implement it.
type Describer interface {
	Describe() string
}

// Log writes messages to the log instead of sending them.
type Log struct {
	Logger *slog.Logger
}

// Send implements Sender: it logs the recipients, subject, text and names
// of the files at info level and never fails, so development needs no mail server.
func (l Log) Send(_ context.Context, message Message) error {
	logger := l.Logger
	if logger == nil {
		logger = slog.Default()
	}

	args := []any{"to", strings.Join(message.To, ", "), "subject", message.Subject, "text", message.Text}

	if len(message.Attachments) > 0 {
		names := make([]string, 0, len(message.Attachments))
		for _, attachment := range message.Attachments {
			names = append(names, attachment.Name)
		}

		args = append(args, "attachments", strings.Join(names, ", "))
	}

	logger.Info("mail not sent (no sender configured)", args...)

	return nil
}

// Describe implements Describer.
func (l Log) Describe() string {
	return "the server log, not sent"
}

// Memory keeps sent messages, for tests.
type Memory struct {
	mu   sync.Mutex
	sent []Message
}

// Send implements Sender: it keeps the message for Sent and never fails.
func (m *Memory) Send(_ context.Context, message Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.sent = append(m.sent, message)

	return nil
}

// Sent returns the messages sent so far.
func (m *Memory) Sent() []Message {
	m.mu.Lock()
	defer m.mu.Unlock()

	return append([]Message(nil), m.sent...)
}

// Describe implements Describer.
func (m *Memory) Describe() string {
	return "memory, for tests, not sent"
}

// DefaultSMTPTimeout bounds one SMTP.Send when SMTP.Timeout is zero.
const DefaultSMTPTimeout = 30 * time.Second

// SMTP sends through a mail server, with PLAIN authentication when Username
// is set. STARTTLS is used when the server offers it (ports 587 and 25);
// implicit TLS on port 465 is not supported.
//
// Send stops when its context ends or after Timeout, whichever comes first,
// so a slow or hanging mail server cannot hold the caller indefinitely.
type SMTP struct {
	// Host is the mail server's name, also checked against its
	// certificate.
	Host string
	// Port is the server's port; 587 when zero.
	Port int
	// Username and Password sign in to the server; an empty Username
	// sends without signing in.
	Username string
	Password string
	// From is the sender's address, such as "Site <noreply@example.com>".
	From string
	// Timeout bounds the whole conversation with the server, from dialling
	// to QUIT. Zero uses DefaultSMTPTimeout.
	Timeout time.Duration

	// roots are the authorities a server's certificate is checked against;
	// nil is the system's. The tests trust their own server with it.
	roots *x509.CertPool
}

// Describe implements Describer: the server, its port and the From
// address, without the username and password.
func (s SMTP) Describe() string {
	port := s.Port
	if port == 0 {
		port = 587
	}

	return fmt.Sprintf("SMTP %s, from %s", net.JoinHostPort(s.Host, strconv.Itoa(port)), s.From)
}

// Send implements Sender: it delivers message to every recipient in one
// conversation with the server, from the From address.
func (s SMTP) Send(ctx context.Context, message Message) error {
	if len(message.To) == 0 {
		return errors.New("mail: no recipients")
	}

	from, err := mail.ParseAddress(s.From)
	if err != nil {
		return fmt.Errorf("mail: sender: %w", err)
	}

	port := s.Port
	if port == 0 {
		port = 587
	}

	var auth smtp.Auth
	if s.Username != "" {
		auth = smtp.PlainAuth("", s.Username, s.Password, s.Host)
	}

	body, err := Compose(s.From, message)
	if err != nil {
		return err
	}

	timeout := s.Timeout
	if timeout <= 0 {
		timeout = DefaultSMTPTimeout
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var dialer net.Dialer

	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(s.Host, fmt.Sprint(port)))
	if err != nil {
		return fmt.Errorf("mail: connect: %w", err)
	}

	// net/smtp knows no context. The deadline bounds every read and write,
	// and closing the connection when ctx is cancelled ends a conversation
	// that waits on the server.
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	err = s.converse(conn, auth, from.Address, message.To, body)
	if err == nil {
		return nil
	}

	if ctx.Err() != nil {
		return fmt.Errorf("mail: send: %w", ctx.Err())
	}

	// The connection's deadline can pass a moment before ctx reports it.
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("mail: send: %w", context.DeadlineExceeded)
	}

	return err
}

// converse is smtp.SendMail on an open connection: greeting, STARTTLS when
// offered, authentication, envelope, message and QUIT.
func (s SMTP) converse(conn net.Conn, auth smtp.Auth, from string, to []string, body []byte) error {
	client, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		_ = conn.Close()

		return err
	}

	defer func() { _ = client.Close() }()

	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: s.Host, RootCAs: s.roots}); err != nil {
			return err
		}
	}

	if auth != nil {
		if ok, _ := client.Extension("AUTH"); !ok {
			return errors.New("mail: the server does not support AUTH")
		}

		if err := client.Auth(auth); err != nil {
			return err
		}
	}

	if err := client.Mail(from); err != nil {
		return err
	}

	for _, recipient := range to {
		if err := client.Rcpt(recipient); err != nil {
			return err
		}
	}

	writer, err := client.Data()
	if err != nil {
		return err
	}

	if _, err := writer.Write(body); err != nil {
		return err
	}

	if err := writer.Close(); err != nil {
		return err
	}

	return client.Quit()
}

// reserved are the header fields Compose writes itself; Message.Headers may
// not replace them, and Bcc would leak or add recipients.
var reserved = []string{
	"bcc", "cc", "content-transfer-encoding", "content-type", "date", "from",
	"mime-version", "reply-to", "sender", "subject", "to",
}

// Compose renders a message as RFC 5322 bytes: multipart/alternative when
// HTML is set, inside multipart/mixed when there are attachments.
func Compose(from string, message Message) ([]byte, error) {
	for _, value := range append([]string{from, message.ReplyTo, message.Subject}, message.To...) {
		if strings.ContainsAny(value, "\r\n") {
			return nil, errors.New("mail: header contains a line break")
		}
	}

	extra, err := extraHeaders(message.Headers)
	if err != nil {
		return nil, err
	}

	var b bytes.Buffer

	header := func(name, value string) {
		if value != "" {
			b.WriteString(name + ": " + value + "\r\n")
		}
	}

	header("From", from)
	header("To", strings.Join(message.To, ", "))
	header("Reply-To", message.ReplyTo)
	header("Subject", mime.QEncoding.Encode("utf-8", message.Subject))
	header("Date", time.Now().Format(time.RFC1123Z))

	for _, name := range extra {
		header(name, mime.QEncoding.Encode("utf-8", message.Headers[name]))
	}

	header("MIME-Version", "1.0")

	if len(message.Attachments) == 0 {
		writeBody(&b, message)

		return b.Bytes(), nil
	}

	boundary := newBoundary()

	header("Content-Type", `multipart/mixed; boundary="`+boundary+`"`)
	b.WriteString("\r\n--" + boundary + "\r\n")
	writeBody(&b, message)

	for _, attachment := range message.Attachments {
		b.WriteString("\r\n--" + boundary + "\r\n")

		if err := writeAttachment(&b, attachment); err != nil {
			return nil, err
		}
	}

	b.WriteString("\r\n--" + boundary + "--\r\n")

	return b.Bytes(), nil
}

// newBoundary separates the parts of a multipart message; it is random, so
// that no part of one message can hold the boundary of another.
func newBoundary() string {
	return "webthings-" + rand.Text()
}

// writeBody writes the text of message, with the HTML next to it when it
// is set: the Content-Type field, the empty line and the content.
func writeBody(b *bytes.Buffer, message Message) {
	if message.HTML == "" {
		b.WriteString("Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n" + message.Text)

		return
	}

	boundary := newBoundary()

	b.WriteString("Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n")
	b.WriteString("\r\n--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n" + message.Text + "\r\n")
	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/html; charset=\"utf-8\"\r\n\r\n" + message.HTML + "\r\n")
	b.WriteString("--" + boundary + "--\r\n")
}

// base64Line is the most characters of base64 on a line (RFC 2045).
const base64Line = 76

// writeAttachment writes a file as a part: its header fields, the empty
// line and its content in base64. FormatMediaType quotes the name, and
// encodes one that is not ASCII (RFC 2231).
func writeAttachment(b *bytes.Buffer, attachment Attachment) error {
	if attachment.Name == "" || strings.ContainsAny(attachment.Name, "\r\n") {
		return fmt.Errorf("mail: invalid attachment name %q", attachment.Name)
	}

	kind := attachment.ContentType
	if kind == "" {
		kind = "application/octet-stream"
	}

	mediaType, params, err := mime.ParseMediaType(kind)
	if err != nil {
		return fmt.Errorf("mail: attachment %s: %w", attachment.Name, err)
	}

	b.WriteString("Content-Type: " + mime.FormatMediaType(mediaType, params) + "\r\n")
	b.WriteString("Content-Disposition: " +
		mime.FormatMediaType("attachment", map[string]string{"filename": attachment.Name}) + "\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")

	encoded := base64.StdEncoding.EncodeToString(attachment.Data)
	for len(encoded) > base64Line {
		b.WriteString(encoded[:base64Line] + "\r\n")
		encoded = encoded[base64Line:]
	}

	b.WriteString(encoded)

	return nil
}

// extraHeaders checks Message.Headers and returns their names in a fixed
// order. A name must be a plain field name (RFC 5322: printable ASCII
// without colon) that Compose does not write itself, and no value may hold a
// line break, so headers cannot be injected.
func extraHeaders(headers map[string]string) ([]string, error) {
	names := make([]string, 0, len(headers))

	for name, value := range headers {
		if !fieldName(name) {
			return nil, fmt.Errorf("mail: invalid header name %q", name)
		}

		if slices.Contains(reserved, strings.ToLower(name)) {
			return nil, fmt.Errorf("mail: header %s is set by the message itself", name)
		}

		if strings.ContainsAny(value, "\r\n") {
			return nil, errors.New("mail: header contains a line break")
		}

		names = append(names, name)
	}

	slices.Sort(names)

	return names, nil
}

func fieldName(name string) bool {
	if name == "" {
		return false
	}

	for _, r := range name {
		if r < 33 || r > 126 || r == ':' {
			return false
		}
	}

	return true
}

// maxAddress is the longest address SMTP can carry (RFC 5321, with the
// angle brackets of its path taken off).
const maxAddress = 254

// Valid reports whether address is a single plain e-mail address, such as
// ann@example.com: no display name or angle brackets, and with a dot in it,
// because mail is sent to addresses on the internet, not to local hosts.
func Valid(address string) bool {
	if address == "" || len(address) > maxAddress || !strings.Contains(address, ".") {
		return false
	}

	parsed, err := mail.ParseAddress(address)

	return err == nil && parsed.Name == "" && parsed.Address == address
}
