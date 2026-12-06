package helpertest

import (
	"context"
	"net"
	"testing"
)

// newPair makes the two ends of one TCP loopback connection, in memory as far as
// the test is concerned: nothing leaves the machine. TCP is the one stream
// transport every system has, so the same fake runs on all of them (decision D13);
// one test runs it over a real socketpair where the system has one.
func newPair() (goEnd, helperEnd net.Conn, err error) {
	listener, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = listener.Close() }()
	type accepted struct {
		conn net.Conn
		err  error
	}
	got := make(chan accepted, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		got <- accepted{conn, acceptErr}
	}()
	dialled, err := new(net.Dialer).DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		return nil, nil, err
	}
	peer := <-got
	if peer.err != nil {
		_ = dialled.Close()
		return nil, nil, peer.err
	}
	return dialled, peer.conn, nil
}

// Pair returns the two ends of a loopback connection, Go's and the helper's. Both
// close when the test ends.
func Pair(t testing.TB) (goEnd, helperEnd net.Conn) {
	t.Helper()
	goEnd, helperEnd, err := newPair()
	if err != nil {
		t.Fatalf("helpertest: make a loopback pair: %v", err)
	}
	t.Cleanup(func() {
		_ = goEnd.Close()
		_ = helperEnd.Close()
	})
	return goEnd, helperEnd
}
