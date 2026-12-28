package mail

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// secureServer is a mail server with an account: it offers STARTTLS with a
// certificate of its own for 127.0.0.1, and takes only user "shop" with
// password "geheim".
type secureServer struct {
	host  string
	port  int
	roots *x509.CertPool
	// refuse answers with an error to the command that begins with it, and
	// noAuth is a server that has no accounts.
	refuse string
	noAuth bool
	// lines are what a client said, each with whether it was encrypted.
	lines chan string
}

func startSecureServer(t *testing.T, refuse string, noAuth bool) *secureServer {
	t.Helper()

	certified := httptest.NewUnstartedServer(nil)
	certified.StartTLS()
	t.Cleanup(certified.Close)

	roots := x509.NewCertPool()
	roots.AddCert(certified.Certificate())

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	host, port, _ := net.SplitHostPort(listener.Addr().String())
	number, _ := strconv.Atoi(port)
	s := &secureServer{host: host, port: number, roots: roots, refuse: refuse, noAuth: noAuth, lines: make(chan string, 100)}

	go func() {
		defer close(s.lines)

		conn, err := listener.Accept()
		if err != nil {
			return
		}

		defer func() { _ = conn.Close() }()

		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		s.talk(conn, &tls.Config{Certificates: certified.TLS.Certificates, MinVersion: tls.VersionTLS12})
	}()

	return s
}

func (s *secureServer) talk(conn net.Conn, config *tls.Config) {
	secured := "plain: "
	reader := bufio.NewReader(conn)
	reply := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	login := base64.StdEncoding.EncodeToString([]byte("\x00shop\x00geheim"))
	inData := false

	reply("220 test")

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}

		line = strings.TrimRight(line, "\r\n")
		s.lines <- secured + line

		switch {
		case inData:
			if line == "." {
				inData = false

				reply("250 queued")
			}
		case s.refuse != "" && strings.HasPrefix(line, s.refuse):
			reply("550 no")
		case strings.HasPrefix(line, "EHLO"):
			reply("250-test")

			if !s.noAuth {
				reply("250-AUTH PLAIN")
			}

			if secured == "plain: " {
				reply("250-STARTTLS")
			}

			reply("250 8BITMIME")
		case line == "STARTTLS":
			reply("220 go on")

			wrapped := tls.Server(conn, config)
			if wrapped.Handshake() != nil {
				return
			}

			conn, reader, secured = wrapped, bufio.NewReader(wrapped), "secured: "
		case strings.HasPrefix(line, "AUTH"):
			if line != "AUTH PLAIN "+login {
				reply("535 wrong password")

				continue
			}

			reply("235 welcome")
		case line == "DATA":
			inData = true

			reply("354 go on")
		case line == "QUIT":
			reply("221 bye")

			return
		default:
			reply("250 ok")
		}
	}
}

// said is everything the client said, once it hung up.
func (s *secureServer) said() string {
	var all strings.Builder
	for line := range s.lines {
		all.WriteString(line + "\n")
	}

	return all.String()
}

func (s *secureServer) sender(password string) SMTP {
	return SMTP{
		Host: s.host, Port: s.port, Username: "shop", Password: password, From: "Shop <shop@example.test>",
		Timeout: 5 * time.Second, roots: s.roots,
	}
}

var greeting = Message{To: []string{"ada@example.test"}, Subject: "Hallo", Text: "Welkom"}

// With STARTTLS nothing but the greeting goes in the clear: signing in, the
// addresses and the message are encrypted.
func TestSMTPSignsInOverTLS(t *testing.T) {
	server := startSecureServer(t, "", false)

	if err := server.sender("geheim").Send(t.Context(), greeting); err != nil {
		t.Fatal(err)
	}

	said := server.said()

	for _, want := range []string{
		"secured: AUTH PLAIN ", "secured: MAIL FROM:<shop@example.test>", "secured: RCPT TO:<ada@example.test>", "secured: Welkom",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("no %q in\n%s", want, said)
		}
	}

	for line := range strings.Lines(said) {
		if clear, ok := strings.CutPrefix(line, "plain: "); ok && !strings.HasPrefix(clear, "EHLO") && clear != "STARTTLS\n" {
			t.Errorf("in the clear: %q", clear)
		}
	}
}

// A server whose certificate is not trusted gets no password and no mail.
func TestSMTPRefusesAnUnknownCertificate(t *testing.T) {
	server := startSecureServer(t, "", false)
	sender := server.sender("geheim")
	sender.roots = x509.NewCertPool()

	if err := sender.Send(t.Context(), greeting); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("the certificate: %v", err)
	}

	if said := server.said(); strings.Contains(said, "AUTH") || strings.Contains(said, "Welkom") {
		t.Fatalf("the server heard\n%s", said)
	}
}

// Whatever the server refuses is an error, and no message goes out.
func TestSMTPReportsARefusal(t *testing.T) {
	for name, try := range map[string]struct {
		refuse, password string
		noAuth           bool
		want             string
	}{
		"a wrong password": {password: "fout", want: "535"},
		"no accounts":      {password: "geheim", noAuth: true, want: "does not support AUTH"},
		"STARTTLS itself":  {password: "geheim", refuse: "STARTTLS", want: "550"},
		"the sender":       {password: "geheim", refuse: "MAIL", want: "550"},
		"a recipient":      {password: "geheim", refuse: "RCPT", want: "550"},
		"the message":      {password: "geheim", refuse: "DATA", want: "550"},
	} {
		t.Run(name, func(t *testing.T) {
			server := startSecureServer(t, try.refuse, try.noAuth)

			err := server.sender(try.password).Send(t.Context(), greeting)
			if err == nil || !strings.Contains(err.Error(), try.want) {
				t.Fatalf("got %v, want %q", err, try.want)
			}

			if said := server.said(); strings.Contains(said, "Welkom") {
				t.Fatalf("the message went out\n%s", said)
			}
		})
	}
}

// Nobody listens: an error, at once.
func TestSMTPWithoutAServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()

	err = SMTP{Host: "127.0.0.1", Port: port, From: "shop@example.test"}.Send(t.Context(), greeting)
	if err == nil || !strings.Contains(err.Error(), "mail: connect") {
		t.Fatalf("got %v", err)
	}
}
