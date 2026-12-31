package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ca, err := newLabCA()
	if err != nil {
		log.Fatal(err)
	}
	if err := ca.writePEM(os.Getenv("LAB_CA_OUT")); err != nil {
		log.Fatal(err)
	}
	for _, service := range []struct {
		port      int
		handler   http.Handler
		tlsMode   bool
		certDays  int
		wrongHost bool
		tlsDelay  time.Duration
		h2        bool
	}{
		{18081, delayed(1200 * time.Millisecond), true, 365, false, 0, true},
		{18082, ok(), false, 0, false, 0, false},
		{18083, ok(), true, 365, false, 500 * time.Millisecond, false},
		{18084, ok(), true, 5, false, 0, false},
		{18085, ok(), true, 365, true, 0, false},
		{18086, ok(), false, 0, false, 0, false},
		{18087, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:18088/second", http.StatusFound)
		}), false, 0, false, 0, false},
		{18088, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/second" {
				http.Redirect(w, r, "/third", http.StatusFound)
				return
			}
			if r.URL.Path == "/third" {
				http.Redirect(w, r, "/final", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("ok"))
		}), false, 0, false, 0, false},
	} {
		startHTTP(ctx, ca, service.port, service.handler, service.tlsMode, service.certDays, service.wrongHost, service.tlsDelay, service.h2)
	}
	startDNS(ctx)
	<-ctx.Done()
}

func ok() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
}
func delayed(d time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(d):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case <-r.Context().Done():
		}
	})
}

func startHTTP(ctx context.Context, ca *labCA, port int, handler http.Handler, useTLS bool, days int, wrongHost bool, handshakeDelay time.Duration, h2 bool) {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	if useTLS {
		cert, err := ca.issue(days, wrongHost)
		if err != nil {
			log.Fatal(err)
		}
		protos := []string{"http/1.1"}
		if h2 {
			protos = []string{"h2", "http/1.1"}
		}
		server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: protos, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case <-time.After(handshakeDelay):
				return nil, nil
			case <-hello.Context().Done():
				return nil, hello.Context().Err()
			}
		}}
		listener = tls.NewListener(listener, server.TLSConfig)
	}
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Print(err)
		}
	}()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
}

type labCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
}

func newLabCA() (*labCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "lagtrace lab CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &labCA{cert: cert, key: key, der: der}, nil
}

func (ca *labCA) writePEM(path string) error {
	if path == "" {
		return nil
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der}), 0644)
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func (ca *labCA) issue(days int, wrongHost bool) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	name := "127.0.0.1"
	if wrongHost {
		name = "other.lab"
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Duration(days) * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{name}}
	if !wrongHost {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.der}, PrivateKey: key}, nil
}

func startDNS(ctx context.Context) {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		if len(req.Question) == 0 {
			response.Rcode = dns.RcodeFormatError
			_ = w.WriteMsg(response)
			return
		}
		q := req.Question[0]
		switch q.Name {
		case "slow.lab.":
			time.Sleep(400 * time.Millisecond)
		case "silent.lab.":
			return
		case "servfail.lab.":
			response.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(response)
			return
		case "loop.lab.", "pool.lab.":
			target := map[string]string{"loop.lab.": "pool.lab.", "pool.lab.": "loop.lab."}[q.Name]
			response.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 30}, Target: target}}
			_ = w.WriteMsg(response)
			return
		}
		if q.Name != "slow.lab." && q.Name != "broken.lab." && q.Name != "split.lab." {
			response.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(response)
			return
		}
		header := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: 30}
		switch q.Qtype {
		case dns.TypeA:
			header.Rrtype = dns.TypeA
			response.Answer = []dns.RR{&dns.A{Hdr: header, A: net.ParseIP("127.0.0.1").To4()}}
		case dns.TypeAAAA:
			if q.Name == "broken.lab." {
				header.Rrtype = dns.TypeAAAA
				response.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: net.ParseIP("100::1")}}
			}
		}
		_ = w.WriteMsg(response)
	})
	for _, network := range []string{"udp", "tcp"} {
		server := &dns.Server{Addr: ":15353", Net: network, Handler: handler}
		go func() {
			if err := server.ListenAndServe(); err != nil {
				log.Print(err)
			}
		}()
		go func() { <-ctx.Done(); _ = server.Shutdown() }()
	}
}
