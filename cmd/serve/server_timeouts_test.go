package serve

import (
	"net"
	"net/http"
	"testing"
	"time"
)

// A client that asks for something and never reads the answer kept its
// connection for as long as it liked: no timeout covered writing.
func TestAResponseNobodyReadsIsGivenUp(t *testing.T) {
	previous := writeTimeout
	writeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { writeTimeout = previous })

	done := make(chan error, 1)
	// more than the socket buffers hold, so that the write has to wait
	server := newServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := w.Write(make([]byte, 64<<20))
		done <- err
	}))
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: server.test\r\n\r\n")); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-done:
		if err == nil {
			t.Error("the whole response was written although nobody read it")
		}
	case <-time.After(5 * time.Second):
		t.Error("the server is still writing to a client that does not read")
	}
}

// The limit must not cut off what legitimately takes long: reading the
// request, and a sign-in waiting a minute for its turn.
func TestTheWriteTimeoutLeavesRoomForWaiting(t *testing.T) {
	if least := readTimeout + 2*time.Minute; writeTimeout < least {
		t.Errorf("writeTimeout is %s, want at least %s", writeTimeout, least)
	}
}
