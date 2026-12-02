package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"
)

func main() {
	// 1. Generate a 2048-bit RSA keypair.
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("RSA key generation failed: %v", err)
	}

	// 2. Save private key in PKCS8 PEM format (keep on server only).
	privBytes, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		log.Fatalf("Marshal private key failed: %v", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})
	if err := os.WriteFile("rsa_private.pem", privPEM, 0600); err != nil {
		log.Fatalf("Write rsa_private.pem failed: %v", err)
	}

	// 3. Save public key in PKIX PEM format (share with client).
	pubBytes, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		log.Fatalf("Marshal public key failed: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	if err := os.WriteFile("rsa_public.pem", pubPEM, 0644); err != nil {
		log.Fatalf("Write rsa_public.pem failed: %v", err)
	}

	// 4. Generate 32-byte shared HMAC secret (share with both client and server).
	hmacKey := make([]byte, 32)
	if _, err := rand.Read(hmacKey); err != nil {
		log.Fatalf("HMAC key generation failed: %v", err)
	}
	if err := os.WriteFile("hmac.key", hmacKey, 0600); err != nil {
		log.Fatalf("Write hmac.key failed: %v", err)
	}

	log.Println("Generated keys successfully:")
	log.Println("  - rsa_private.pem  (Server only — keep secret!)")
	log.Println("  - rsa_public.pem   (Share with Client)")
	log.Println("  - hmac.key         (Share with both Client and Server — keep secret!)")
}
