package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"time"

	"knock-knock/internal/spa"
)

func main() {
	serverIP := flag.String("server", "127.0.0.1", "Server IP address")
	knockPort := flag.Int("knock-port", 31337, "UDP port the server listens on")
	targetPort := flag.Int("port", 0, "Target port to temporarily open (required)")
	pubKeyPath := flag.String("pub-key", "rsa_public.pem", "Path to server's RSA public key")
	hmacKeyPath := flag.String("hmac-key", "hmac.key", "Path to shared HMAC secret key")
	flag.Parse()

	if *targetPort < 1 || *targetPort > 65535 {
		log.Fatal("Please provide a valid -port (1-65535)")
	}

	pubKey, err := spa.LoadPublicKey(*pubKeyPath)
	if err != nil {
		log.Fatalf("Failed to load public key: %v", err)
	}
	hmacKey, err := spa.LoadHMACKey(*hmacKeyPath)
	if err != nil {
		log.Fatalf("Failed to load HMAC key: %v", err)
	}

	// 1. Build message = "<DD.MM.YYYY.HH.MM>:<port>" in UTC.
	now := time.Now()
	message := spa.BuildKnockMessage(now, *targetPort)

	// 2. Hash message with shared secret key using HMAC-SHA256.
	clientHMAC := spa.ComputeHMAC(hmacKey, message)

	// 3. Put port + client HMAC into JSON and encrypt with server's RSA public key.
	token := spa.KnockToken{
		Port: *targetPort,
		HMAC: hex.EncodeToString(clientHMAC),
	}
	plaintext, err := json.Marshal(token)
	if err != nil {
		log.Fatalf("JSON marshal failed: %v", err)
	}
	if len(plaintext) > spa.MaxPlaintextBytes {
		log.Fatalf("Token too large (%d bytes) for RSA-2048 OAEP", len(plaintext))
	}

	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pubKey, plaintext, nil)
	if err != nil {
		log.Fatalf("RSA encryption failed: %v", err)
	}

	// 4. Send encrypted packet over UDP.
	addr := net.JoinHostPort(*serverIP, fmt.Sprintf("%d", *knockPort))
	conn, err := net.Dial("udp", addr)
	if err != nil {
		log.Fatalf("UDP dial failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write(ciphertext); err != nil {
		log.Fatalf("UDP send failed: %v", err)
	}

	log.Printf("Sent encrypted knock (%d bytes) for message %q to %s",
		len(ciphertext), string(message), addr)
}
