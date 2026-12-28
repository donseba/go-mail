package mail

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
)

func TestCompose(t *testing.T) {
	body, err := Compose("Site <site@example.test>", Message{
		To:      []string{"ada@example.test"},
		Subject: "Hallo wereld",
		Text:    "plain",
		HTML:    "<p>rich</p>",
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, part := range []string{"To: ada@example.test", "multipart/alternative", "plain", "<p>rich</p>"} {
		if !strings.Contains(string(body), part) {
			t.Errorf("missing %q in\n%s", part, body)
		}
	}

	_, err = Compose("site@example.test", Message{To: []string{"a@example.test"}, Subject: "x\r\nBcc: b@example.test"})
	if err == nil {
		t.Error("header injection accepted")
	}
}

func TestMemoryAndValid(t *testing.T) {
	var outbox Memory

	_ = outbox.Send(context.Background(), Message{To: []string{"a@example.test"}})

	if len(outbox.Sent()) != 1 {
		t.Fatal("not recorded")
	}

	for address, want := range map[string]bool{
		"ada@example.test":       true,
		"Ada <ada@example.test>": false,
		"ada":                    false,
		"ada@localhost":          false,
	} {
		if Valid(address) != want {
			t.Errorf("Valid(%q) != %v", address, want)
		}
	}
}

func TestComposeHeaders(t *testing.T) {
	body, err := Compose("site@example.test", Message{
		To:      []string{"ada@example.test"},
		Subject: "News",
		Text:    "plain",
		Headers: map[string]string{
			"List-Unsubscribe":      "<https://example.test/unsubscribe?t=abc>",
			"List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, part := range []string{
		"List-Unsubscribe: <https://example.test/unsubscribe?t=abc>\r\n",
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
	} {
		if !strings.Contains(string(body), part) {
			t.Errorf("missing %q in\n%s", part, body)
		}
	}

	refused := []map[string]string{
		{"X-Note": "a\r\nBcc: b@example.test"},
		{"Bcc": "b@example.test"},
		{"content-type": "text/html"},
		{"Bad Name": "x"},
		{"Bad:Name": "x"},
		{"": "x"},
	}

	for _, headers := range refused {
		_, err := Compose("site@example.test", Message{To: []string{"a@example.test"}, Text: "x", Headers: headers})
		if err == nil {
			t.Errorf("accepted %q", headers)
		}
	}
}

// TestDescribe checks that the built-in senders say how they send, and
// that SMTP leaves its credentials out.
func TestDescribe(t *testing.T) {
	smtp := SMTP{Host: "mail.example.com", Username: "site", Password: "secret-password", From: "Site <noreply@example.com>"}

	cases := map[string]Describer{
		"SMTP mail.example.com:587, from Site <noreply@example.com>": smtp,
		"SMTP [::1]:2525, from a@example.com":                        SMTP{Host: "::1", Port: 2525, From: "a@example.com"},
		"the server log, not sent":                                   Log{},
		"memory, for tests, not sent":                                &Memory{},
	}

	for want, sender := range cases {
		if got := sender.Describe(); got != want {
			t.Errorf("Describe() = %q, want %q", got, want)
		}
	}

	if description := smtp.Describe(); strings.Contains(description, "secret-password") ||
		strings.Contains(description, "site,") {
		t.Fatalf("the description shows the credentials: %q", description)
	}
}

// A message with files is multipart/mixed: the body as it is without them,
// with or without HTML, and then each file, which reads back whole.
func TestComposeAttachments(t *testing.T) {
	pdf := bytes.Repeat([]byte("%PDF-1.4 \x00\xff"), 40)

	for _, html := range []string{"", "<p>Uw factuur</p>"} {
		data, err := Compose("Shop <shop@example.com>", Message{
			To: []string{"ann@example.com"}, Subject: "Factuur", Text: "Uw factuur", HTML: html,
			Attachments: []Attachment{
				{Name: "2026-1.pdf", ContentType: "application/pdf", Data: pdf},
				{Name: "bijlage één.txt", Data: []byte("x")},
				{Name: "leeg.csv", ContentType: "text/csv", Data: nil},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		read, err := mail.ReadMessage(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}

		kind, params, err := mime.ParseMediaType(read.Header.Get("Content-Type"))
		if err != nil || kind != "multipart/mixed" {
			t.Fatalf("content type %q %v", kind, err)
		}

		parts := multipart.NewReader(read.Body, params["boundary"])

		body, err := parts.NextPart()
		if err != nil {
			t.Fatal(err)
		}

		text, _ := io.ReadAll(body)

		want := "text/plain"
		if html != "" {
			want = "multipart/alternative"
		}

		if !strings.HasPrefix(body.Header.Get("Content-Type"), want) || !strings.Contains(string(text), "Uw factuur") ||
			!strings.Contains(string(text), html) {
			t.Errorf("body %s: %s", body.Header.Get("Content-Type"), text)
		}

		for _, file := range []struct {
			name, kind string
			data       []byte
		}{{"2026-1.pdf", "application/pdf", pdf}, {"bijlage één.txt", "application/octet-stream", []byte("x")}, {"leeg.csv", "text/csv", nil}} {
			part, err := parts.NextPart()
			if err != nil {
				t.Fatal(err)
			}

			got, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, part))
			if err != nil || !bytes.Equal(got, file.data) || part.FileName() != file.name ||
				part.Header.Get("Content-Type") != file.kind {
				t.Errorf("file %q %q %v: %d bytes", part.FileName(), part.Header.Get("Content-Type"), err, len(got))
			}
		}

		if _, err := parts.NextPart(); !errors.Is(err, io.EOF) {
			t.Errorf("after the files: %v", err)
		}

		for line := range strings.SplitSeq(string(data), "\r\n") {
			// Base64 ends at 76 characters (RFC 2045); a header may be longer.
			if len(line) > 998 || len(line) > base64Line && !strings.Contains(line, ": ") {
				t.Errorf("a line of %d characters", len(line))
			}
		}
	}

	for _, bad := range []Attachment{{Data: pdf}, {Name: "a\r\nBcc: x@example.com"}, {Name: "a", ContentType: "a\r\nb: c"}} {
		message := Message{To: []string{"b@example.com"}, Attachments: []Attachment{bad}}
		if _, err := Compose("a@example.com", message); err == nil {
			t.Errorf("attachment %q accepted", bad.Name)
		}
	}
}

// The log of development names the files, not their content.
func TestLogNamesTheFiles(t *testing.T) {
	var out bytes.Buffer

	sender := Log{Logger: slog.New(slog.NewTextHandler(&out, nil))}

	for _, files := range [][]Attachment{nil, {{Name: "2026-1.pdf", Data: []byte("secret")}}} {
		out.Reset()

		if err := sender.Send(t.Context(), Message{To: []string{"ann@example.com"}, Text: "x", Attachments: files}); err != nil {
			t.Fatal(err)
		}

		if named := strings.Contains(out.String(), "attachments=2026-1.pdf"); named != (files != nil) ||
			strings.Contains(out.String(), "secret") {
			t.Errorf("%d files: %s", len(files), out.String())
		}
	}
}

func TestValid(t *testing.T) {
	for address, want := range map[string]bool{
		"ann@example.com": true, "ann+shop@mail.example.com": true,
		"": false, "ann": false, "ann@localhost": false, "Ann <ann@example.com>": false, "<ann@example.com>": false,
		"ann@example.com, bob@example.com": false, strings.Repeat("a", 250) + "@example.com": false,
	} {
		if got := Valid(address); got != want {
			t.Errorf("Valid(%q) = %v", address, got)
		}
	}
}
