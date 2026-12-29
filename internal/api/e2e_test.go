package api

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/freifunkMUC/wg-access-server/proto/proto"
	"github.com/freifunkMUC/wg-access-server/proto/proto/protoconnect"
)

// startServer runs the real binary and logs in through the web login, the
// way the browser does. It needs the server binary, so it only runs when
// WG_BINARY points at one (the CI builds it first).
func startServer(t *testing.T, port string, flags ...string) (string, *http.Client) {
	t.Helper()
	binary := os.Getenv("WG_BINARY")
	if binary == "" {
		t.Skip("WG_BINARY not set")
	}

	args := append([]string{"serve",
		"--no-wireguard-enabled", "--no-dns-enabled", "--no-https-enabled",
		"--port", port, "--storage", "memory://", "--admin-password", "hunter2"}, flags...)
	cmd := exec.Command(binary, args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })

	base := "http://localhost:" + port
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// wait for the server
	for i := 0; i < 50; i++ {
		if res, err := client.Get(base + "/health"); err == nil {
			_ = res.Body.Close()
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	// log in the way the login page does
	res, err := client.PostForm(base+"/signin/simpleauth", url.Values{
		"username": {"admin"}, "password": {"hunter2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if len(jar.Cookies(mustParse(t, base))) == 0 {
		t.Fatal("no session cookie after the login")
	}

	return base, client
}

// TestConnectAgainstARunningServer calls the API with the gRPC-Web protocol,
// the one of the browser client up to v1.7.
func TestConnectAgainstARunningServer(t *testing.T) {
	base, client := startServer(t, "18099")

	devices := protoconnect.NewDevicesClient(client, base+"/api", connect.WithGRPCWeb())

	added, err := devices.AddDevice(context.Background(), connect.NewRequest(&proto.AddDeviceReq{
		Name:      "laptop",
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}))
	if err != nil {
		t.Fatalf("AddDevice over gRPC-Web against the running server failed: %v", err)
	}
	t.Logf("added device %q with address %q", added.Msg.Name, added.Msg.Address)

	listed, err := devices.ListDevices(context.Background(), connect.NewRequest(&proto.ListDevicesReq{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Msg.Items) != 1 {
		t.Fatalf("got %d devices, want 1", len(listed.Msg.Items))
	}
	t.Logf("listed %d device(s): %s", len(listed.Msg.Items), listed.Msg.Items[0].Name)

	server := protoconnect.NewServerClient(client, base+"/api", connect.WithGRPCWeb())
	info, err := server.Info(context.Background(), connect.NewRequest(&proto.InfoReq{}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(info.Msg.AllowedIps, "0.0.0.0/0") {
		t.Errorf("unexpected server info: %+v", info.Msg)
	}
	t.Logf("server info: allowedIps=%q isAdmin=%v", info.Msg.AllowedIps, info.Msg.IsAdmin)
}

// bearer is an HTTP client that sends an API token and nothing else - no
// session cookie, like a script.
type bearer struct {
	token string
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// TestAPITokensAgainstARunningServer creates a token in a browser session and
// uses it the way a script would: the plain Connect protocol, no cookie.
func TestAPITokensAgainstARunningServer(t *testing.T) {
	base, session := startServer(t, "18097", "--enable-api-tokens")
	ctx := context.Background()

	created, err := protoconnect.NewTokensClient(session, base+"/api", connect.WithGRPCWeb()).
		CreateToken(ctx, connect.NewRequest(&proto.CreateTokenReq{Name: "e2e"}))
	if err != nil {
		t.Fatal(err)
	}
	secret := created.Msg.Secret

	script := &http.Client{Transport: bearer{secret}}
	info, err := protoconnect.NewServerClient(script, base+"/api").Info(ctx, connect.NewRequest(&proto.InfoReq{}))
	if err != nil {
		t.Fatalf("the token does not work: %v", err)
	}
	if !info.Msg.IsAdmin || !info.Msg.ApiTokensEnabled {
		t.Errorf("isAdmin = %v, apiTokensEnabled = %v: want the admin's token on a server with tokens", info.Msg.IsAdmin, info.Msg.ApiTokensEnabled)
	}

	_, err = protoconnect.NewTokensClient(script, base+"/api").
		CreateToken(ctx, connect.NewRequest(&proto.CreateTokenReq{Name: "child"}))
	if code := connect.CodeOf(err); code != connect.CodePermissionDenied {
		t.Errorf("a token created a token: code = %v, want %v", code, connect.CodePermissionDenied)
	}

	// a wrong token is refused, not sent to the sign-in page
	wrong := &http.Client{Transport: bearer{"wgas_wrong"}}
	_, err = protoconnect.NewServerClient(wrong, base+"/api").Info(ctx, connect.NewRequest(&proto.InfoReq{}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Errorf("wrong token: code = %v (%v), want %v", code, err, connect.CodeUnauthenticated)
	}

	// the web UI does not take tokens
	noRedirect := &http.Client{
		Transport:     bearer{secret},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := noRedirect.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusTemporaryRedirect || res.Header.Get("Location") != "/signin" {
		t.Errorf("web UI with a token: %d to %q, want the redirect to /signin", res.StatusCode, res.Header.Get("Location"))
	}

	_, err = protoconnect.NewTokensClient(session, base+"/api", connect.WithGRPCWeb()).
		DeleteToken(ctx, connect.NewRequest(&proto.DeleteTokenReq{Id: created.Msg.Token.Id}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = protoconnect.NewServerClient(script, base+"/api").Info(ctx, connect.NewRequest(&proto.InfoReq{}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Errorf("revoked token: code = %v, want %v", code, connect.CodeUnauthenticated)
	}
}

// Without --enable-api-tokens a token is refused even if one exists.
func TestAPITokensAreOffByDefault(t *testing.T) {
	base, _ := startServer(t, "18096")
	script := &http.Client{Transport: bearer{"wgas_anything"}}
	_, err := protoconnect.NewServerClient(script, base+"/api").Info(context.Background(), connect.NewRequest(&proto.InfoReq{}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Errorf("code = %v, want %v", code, connect.CodeUnauthenticated)
	}
}

// A browser marks where a request comes from (Sec-Fetch-Site). Another site
// must not be able to sign a user in or out, or call the API, in their name.
func TestCrossSiteRequestsAreRefused(t *testing.T) {
	base, session := startServer(t, "18095")

	send := func(method, path, fetchSite, contentType, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Sec-Fetch-Site", fetchSite)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		client := *session
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	form := "application/x-www-form-urlencoded"

	for _, tc := range []struct {
		name, method, path, site, contentType, body string
		want                                        int
	}{
		{"sign in from another site", "POST", "/signin/simpleauth", "cross-site", form, "username=admin&password=hunter2", http.StatusForbidden},
		{"API call from another site", "POST", "/api/proto.Server/Info", "cross-site", "application/json", "{}", http.StatusForbidden},
		{"sign out from another site", "POST", "/signout", "cross-site", form, "", http.StatusForbidden},
		{"sign out by GET only asks", "GET", "/signout", "cross-site", "", "", http.StatusOK},
		{"API call from the web UI", "POST", "/api/proto.Server/Info", "same-origin", "application/json", "{}", http.StatusOK},
		{"sign out from the web UI", "POST", "/signout", "same-origin", form, "", http.StatusSeeOther},
	} {
		if got := send(tc.method, tc.path, tc.site, tc.contentType, tc.body); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}
}

// signInAgain signs the admin in once more, as from a second browser.
func signInAgain(t *testing.T, base string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	// the cookie comes with the redirect; the page behind it is not needed
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.PostForm(base+"/signin/simpleauth", url.Values{
		"username": {"admin"}, "password": {"hunter2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if len(jar.Cookies(mustParse(t, base))) == 0 {
		t.Fatal("no session cookie after the second login")
	}
	return client
}

// heldRequest sends the headers of an API call and keeps its body back, the
// way a slow client does. finish sends the body and returns the answer.
func heldRequest(t *testing.T, base string, procedure string, authorization http.Header, body string) (finish func() (int, string)) {
	t.Helper()
	target := mustParse(t, base)
	conn, err := net.Dial("tcp", target.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	head := "POST /api/" + procedure + " HTTP/1.1\r\nHost: " + target.Host + "\r\n" +
		"Content-Type: application/json\r\nConnection: close\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	for name, values := range authorization {
		for _, value := range values {
			head += name + ": " + value + "\r\n"
		}
	}
	if _, err := conn.Write([]byte(head + "\r\n")); err != nil {
		t.Fatal(err)
	}
	// long enough for the server to have read the headers and let the
	// request in
	time.Sleep(500 * time.Millisecond)

	return func() (int, string) {
		t.Helper()
		if _, err := conn.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		answer, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(answer)
	}
}

// A request is let in when its headers arrive, and a client decides when the
// body follows. Whatever ended the session or the token in between has to
// hold for the request as well: it must not add a device or make a token for
// somebody who was just signed out.
func TestARequestHeldOpenDoesNotOutliveItsSessionOrToken(t *testing.T) {
	base, first := startServer(t, "18094", "--enable-api-tokens", "--http-host", "127.0.0.1")
	ctx := context.Background()
	cookies := func(client *http.Client) http.Header {
		header := http.Header{}
		for _, cookie := range client.Jar.Cookies(mustParse(t, base)) {
			header.Add("Cookie", cookie.Name+"="+cookie.Value)
		}
		return header
	}
	device := `{"name":"held","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`

	// a token for the last part, made while the first session is still good
	created, err := protoconnect.NewTokensClient(first, base+"/api", connect.WithGRPCWeb()).
		CreateToken(ctx, connect.NewRequest(&proto.CreateTokenReq{Name: "script"}))
	if err != nil {
		t.Fatal(err)
	}

	// the same check lets a request through whose session is still good
	status, answer := heldRequest(t, base, "proto.Devices/AddDevice", cookies(first),
		`{"name":"kept","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="}`)()
	if status != http.StatusOK {
		t.Fatalf("a held request of a session that is still good: status %d %s, want %d", status, answer, http.StatusOK)
	}

	addDevice := heldRequest(t, base, "proto.Devices/AddDevice", cookies(first), device)
	createToken := heldRequest(t, base, "proto.Tokens/CreateToken", cookies(first), `{"name":"held"}`)

	// the owner signs in elsewhere and ends every other session
	second := signInAgain(t, base)
	ended, err := protoconnect.NewSessionsClient(second, base+"/api", connect.WithGRPCWeb()).
		DeleteOtherSessions(ctx, connect.NewRequest(&proto.DeleteOtherSessionsReq{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("ended %d other session(s)", ended.Msg.GetEnded())

	for name, finish := range map[string]func() (int, string){"AddDevice": addDevice, "CreateToken": createToken} {
		status, answer := finish()
		t.Logf("held %s after the session ended: %d %s", name, status, answer)
		if status != http.StatusUnauthorized || !strings.Contains(answer, "unauthenticated") {
			t.Errorf("held %s after the session ended: status %d %s, want %d and the code unauthenticated", name, status, answer, http.StatusUnauthorized)
		}
	}

	// the same for a request that came with a token which is then revoked
	withToken := heldRequest(t, base, "proto.Devices/AddDevice", http.Header{"Authorization": {"Bearer " + created.Msg.Secret}}, device)
	tokens := protoconnect.NewTokensClient(second, base+"/api", connect.WithGRPCWeb())
	if _, err := tokens.DeleteToken(ctx, connect.NewRequest(&proto.DeleteTokenReq{Id: created.Msg.Token.Id})); err != nil {
		t.Fatal(err)
	}
	status, answer = withToken()
	t.Logf("held AddDevice after the token was revoked: %d %s", status, answer)
	if status != http.StatusUnauthorized || !strings.Contains(answer, "unauthenticated") {
		t.Errorf("held AddDevice after the token was revoked: status %d %s, want %d and the code unauthenticated", status, answer, http.StatusUnauthorized)
	}

	// nothing of it is there
	devices, err := protoconnect.NewDevicesClient(second, base+"/api", connect.WithGRPCWeb()).
		ListDevices(ctx, connect.NewRequest(&proto.ListDevicesReq{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range devices.Msg.Items {
		if device.Name == "held" {
			t.Error("a request held open across the end of its session or token added a device")
		}
	}
	listed, err := tokens.ListTokens(ctx, connect.NewRequest(&proto.ListTokensReq{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Msg.Items) != 0 {
		t.Errorf("%d token(s) are left, want none: the held request made one", len(listed.Msg.Items))
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
