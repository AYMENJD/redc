package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/quic-go/quic-go/http3"
)

const loopback = "127.0.0.1:0"

func certificate(caPath string) (tls.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "RedC benchmark CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	issuer, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, err
	}

	server := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    ca.NotBefore,
		NotAfter:     ca.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, server, issuer, &serverKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}, nil
}

func tcpListener() net.Listener {
	listener, err := net.Listen("tcp4", loopback)
	if err != nil {
		log.Fatal(err)
	}
	return listener
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: bench-server STATE_DIRECTORY")
	}

	dir := os.Args[1]
	cert, err := certificate(filepath.Join(dir, "ca.pem"))
	if err != nil {
		log.Fatal(err)
	}

	large := bytes.Repeat([]byte("x"), 1<<20)
	mux := http.NewServeMux()
	tiny := func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "1")
	}
	mux.HandleFunc("GET /tiny", tiny)
	mux.HandleFunc("GET /delay", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Millisecond)
		tiny(w, r)
	})
	mux.HandleFunc("GET /large", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1048576")
		w.Write(large)
	})
	mux.HandleFunc("GET /websocket", echoWebSocket)
	mux.HandleFunc("GET /sse", sendEvents)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Bench-Connection", r.RemoteAddr)
		w.Header().Set("X-Bench-Protocol", r.Proto)
		mux.ServeHTTP(w, r)
	})

	h1, tls1, h2 := tcpListener(), tcpListener(), tcpListener()
	h3, err := net.ListenPacket("udp4", loopback)
	if err != nil {
		log.Fatal(err)
	}

	newHTTPServer := func(allowHTTP2 bool) *http.Server {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(allowHTTP2)
		return &http.Server{
			Handler:           handler,
			Protocols:         protocols,
			TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}},
			ReadHeaderTimeout: 10 * time.Second,
		}
	}
	quic := &http3.Server{
		Handler:   handler,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}

	go func() { log.Fatal(newHTTPServer(false).Serve(h1)) }()
	go func() { log.Fatal(newHTTPServer(false).ServeTLS(tls1, "", "")) }()
	go func() { log.Fatal(newHTTPServer(true).ServeTLS(h2, "", "")) }()
	go func() { log.Fatal(quic.Serve(h3)) }()

	ready, err := json.Marshal(map[string]string{
		"h1":        "http://" + h1.Addr().String(),
		"tls":       "https://" + tls1.Addr().String(),
		"h2":        "https://" + h2.Addr().String(),
		"h3":        "https://" + h3.LocalAddr().String(),
		"websocket": "ws://" + h1.Addr().String(),
		"sse":       "http://" + h1.Addr().String(),
		"go":        runtime.Version(),
	})
	if err != nil {
		log.Fatal(err)
	}
	pending := filepath.Join(dir, "ready.tmp")
	if err := os.WriteFile(pending, ready, 0600); err != nil {
		log.Fatal(err)
	}
	if err := os.Rename(pending, filepath.Join(dir, "ready.json")); err != nil {
		log.Fatal(err)
	}

	select {}
}
