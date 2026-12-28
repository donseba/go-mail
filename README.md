# go-mail

Sends e-mail from Go: plain text, with HTML next to it, and with files such as
the PDF of an invoice. Standard library only.

```go
sender := mail.SMTP{
	Host: "smtp.example.com", Username: "user", Password: password,
	From: "Shop <billing@example.com>",
}

err := sender.Send(ctx, mail.Message{
	To:      []string{"ann@example.com"},
	Subject: "Invoice 2026-1",
	Text:    "Dear Ann,\n\nHere is your invoice.\n",
	Attachments: []mail.Attachment{
		{Name: "Invoice 2026-1.pdf", ContentType: "application/pdf", Data: pdf},
	},
})
```

## Senders

`Sender` is one method, `Send(ctx, Message) error`. Three are built in:

- `SMTP` sends through a mail server, with STARTTLS when the server offers it.
  A slow server cannot hold the caller: `Send` ends with its context or after
  `Timeout` (30 seconds by default). Implicit TLS on port 465 is not supported.
- `Log` writes each message to the log, for development.
- `Memory` keeps the messages, for tests: `memory.Sent()`.

Another provider is a type with the same method.

## Messages

- `Text` is required, `HTML` is optional and is sent next to it.
- `Attachments` are files: a name, a content type and the bytes.
- `Headers` adds fields such as `List-Unsubscribe`. Names the message writes
  itself and line breaks are refused, so no header can be injected.
- `Valid(address)` checks one plain address on the internet.

It does not queue, retry or keep templates: that belongs to the app.
