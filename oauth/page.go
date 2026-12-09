package oauth

import (
	"bytes"
	"html/template"
	"net/http"
	"net/url"
)

// pageData fills the sign-in page.
type pageData struct {
	ClientName   string
	RedirectHost string
	Identity     string
	Request      string // sealed authRequest
	Error        string
	Fatal        bool // no form: the sign-in cannot go on
	Action       string
	// Heading and ReturnURL make the page that sends the browser back to the
	// client after the form (see sendBack).
	Heading   string
	ReturnURL string
}

var page = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Graylog MCP sign-in</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f4f5f7;color:#1f2328;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}
main{background:#fff;border:1px solid #d0d7de;border-radius:8px;padding:28px;max-width:440px;width:100%;box-sizing:border-box}
h1{font-size:20px;margin:0 0 14px}
p{line-height:1.45;margin:0 0 12px}
label{display:block;font-weight:600;margin:18px 0 6px}
input[type=password]{width:100%;box-sizing:border-box;padding:8px 10px;font-size:14px;border:1px solid #d0d7de;border-radius:6px}
.error{background:#ffebe9;border:1px solid #ff8182;border-radius:6px;padding:8px 10px}
.muted{color:#59636e;font-size:13px;margin-top:8px}
.buttons{display:flex;gap:8px;margin-top:18px}
button{padding:8px 16px;font-size:14px;border-radius:6px;border:1px solid #d0d7de;background:#f6f8fa;cursor:pointer}
button.primary{background:#1f883d;border-color:#1f883d;color:#fff}
</style>
</head>
<body>
<main>
{{if .Fatal}}
<h1>Cannot sign in</h1>
<p class="error">{{.Error}}</p>
{{else if .ReturnURL}}
<h1>{{.Heading}}</h1>
<p>Returning to <strong>{{.RedirectHost}}</strong>. If nothing happens, <a href="{{.ReturnURL}}">continue to {{.ClientName}}</a>.</p>
{{else}}
<h1>Connect {{.ClientName}} to Graylog</h1>
<p><strong>{{.ClientName}}</strong> asks to search Graylog with your permissions. After you connect, you return to <strong>{{.RedirectHost}}</strong>.</p>
{{with .Identity}}<p class="muted">Signed in to Cloudflare Access as {{.}}.</p>{{end}}
{{with .Error}}<p class="error">{{.}}</p>{{end}}
<form method="post" action="{{.Action}}">
<input type="hidden" name="request" value="{{.Request}}">
<label for="graylog_token">Graylog access token</label>
<input type="password" id="graylog_token" name="graylog_token" autocomplete="off" spellcheck="false" required autofocus>
<p class="muted">Create one in Graylog: your user menu, Edit Tokens. The server stores nothing: the token travels only inside the encrypted credentials your client keeps.</p>
<div class="buttons">
<button class="primary" type="submit" name="action" value="allow">Connect</button>
<button type="submit" name="action" value="deny" formnovalidate>Cancel</button>
</div>
</form>
{{end}}
</main>
</body>
</html>
`))

// renderSignIn shows the sign-in form for req, with an optional error.
func (s *Server) renderSignIn(w http.ResponseWriter, r *http.Request, status int, req authRequest, sealed, errMsg string) {
	data := pageData{
		ClientName: req.ClientName,
		Identity:   identityFrom(r.Context()),
		Request:    sealed,
		Error:      errMsg,
		Action:     AuthorizePath,
	}
	if u, err := url.Parse(req.RedirectURI); err == nil {
		data.RedirectHost = u.Host
	}
	renderPage(w, status, data, "'self'")
}

// renderReturn shows the page that sends the browser to target, req's
// redirect URI with the answer for the client.
func (s *Server) renderReturn(w http.ResponseWriter, req authRequest, target, heading string) {
	data := pageData{ClientName: req.ClientName, Heading: heading, ReturnURL: target}
	if u, err := url.Parse(target); err == nil {
		data.RedirectHost = u.Host
	}
	renderPage(w, http.StatusOK, data, "'none'")
}

// renderError shows a page that ends the sign-in with msg.
func (s *Server) renderError(w http.ResponseWriter, status int, msg string) {
	renderPage(w, status, pageData{Error: msg, Fatal: true}, "'none'")
}

func renderPage(w http.ResponseWriter, status int, data pageData, formAction string) {
	var buf bytes.Buffer
	if err := page.Execute(&buf, data); err != nil {
		http.Error(w, "cannot render the page", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action "+formAction)
	w.WriteHeader(status)
	w.Write(buf.Bytes()) //nolint:errcheck
}
