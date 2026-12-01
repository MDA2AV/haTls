// hatls-goclient talks to an echo server with Go's own TLS 1.3 stack, a
// second implementation next to the OpenSSL-based clients in the tests.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "server address")
	ca := flag.String("ca", "", "PEM file with the server's certificate")
	size := flag.Int("size", 100000, "bytes to send and read back per connection")
	conns := flag.Int("n", 1, "connections, one after another")
	flag.Parse()

	pem, err := os.ReadFile(*ca)
	if err != nil {
		fail("%v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fail("no certificate in %s", *ca)
	}
	cfg := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13}
	msg := bytes.Repeat([]byte("haTls from Go. "), *size/15+1)[:*size]

	for i := 0; i < *conns; i++ {
		c, err := tls.Dial("tcp", *addr, cfg)
		if err != nil {
			fail("connection %d: %v", i, err)
		}
		st := c.ConnectionState()
		if st.Version != tls.VersionTLS13 || st.CipherSuite != tls.TLS_AES_128_GCM_SHA256 {
			fail("connection %d: version %x suite %x", i, st.Version, st.CipherSuite)
		}
		werr := make(chan error, 1)
		go func() {
			_, err := c.Write(msg)
			werr <- err
		}()
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			fail("connection %d: read: %v", i, err)
		}
		if err := <-werr; err != nil {
			fail("connection %d: write: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			fail("connection %d: echo differs", i)
		}
		// close_notify, then the server's own close_notify ends the stream.
		if err := c.CloseWrite(); err != nil {
			fail("connection %d: close write: %v", i, err)
		}
		if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			fail("connection %d: wanted a clean EOF, got %d bytes, %v", i, n, err)
		}
		c.Close()
	}
	fmt.Printf("go: %d connections, %d bytes echoed on each, TLS 1.3 AES-128-GCM\n", *conns, *size)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "go: "+format+"\n", args...)
	os.Exit(1)
}
