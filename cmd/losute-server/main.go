package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"github.com/ProjectEio/LosuteServer/channel"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	key := flag.String("key", "node.pem", "Ed25519 PKCS8 PEM file")
	httpAddr := flag.String("http", "127.0.0.1:18746", "HTTP / WS listen address, empty disables")
	cert := flag.String("https-cert", "", "optional HTTPS certificate")
	httpsKey := flag.String("https-key", "", "optional HTTPS key")
	tcp := flag.String("tcp", "", "optional TCP listen address")
	udp := flag.String("udp", "", "optional UDP listen address")
	ttl := flag.Duration("ttl", 10*time.Minute, "invitation lifetime")
	capacity := flag.Int("capacity", 128, "maximum simultaneous connections")
	flag.Parse()
	data, err := os.ReadFile(*key)
	if err != nil {
		log.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		log.Fatal("missing private key")
	}
	material, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	private, ok := material.(ed25519.PrivateKey)
	if !ok {
		log.Fatal("invalid key type")
	}
	b, err := channel.NewBroker(private, *ttl, *capacity)
	if err != nil {
		log.Fatal(err)
	}
	if *httpAddr == "" && *tcp == "" && *udp == "" {
		log.Fatal("no listener configured")
	}
	if *tcp != "" {
		l, err := net.Listen("tcp", *tcp)
		if err != nil {
			log.Fatal(err)
		}
		go func() { log.Fatal(b.Serve(l)) }()
	}
	if *udp != "" {
		l, err := channel.ListenUDP(*udp)
		if err != nil {
			log.Fatal(err)
		}
		go func() { log.Fatal(b.Serve(l)) }()
	}
	if *httpAddr != "" {
		srv := http.Server{Addr: *httpAddr, Handler: b.Handler(), MaxHeaderBytes: 8192, ReadHeaderTimeout: 6 * time.Second, ReadTimeout: 12 * time.Second, IdleTimeout: 1 * time.Minute}
		if *cert != "" || *httpsKey != "" {
			log.Fatal(srv.ListenAndServeTLS(*cert, *httpsKey))
		}
		log.Fatal(srv.ListenAndServe())
	}
	select {}
}
