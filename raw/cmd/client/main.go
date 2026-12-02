package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"time"

	"knock-knock/internal/spa"
)

func getRealCoordinates() (float64, float64, error) {
	client := &http.Client{Timeout: 3 * time.Second}

	// Try ipapi.co first, then ip-api.com as fallback.
	if resp, err := client.Get("https://ipapi.co/json/"); err == nil {
		defer resp.Body.Close()
		var data struct {
			Latitude  float64 `json:"latitude"`
			Longitude float64 `json:"longitude"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&data); err == nil && (data.Latitude != 0 || data.Longitude != 0) {
			return math.Round(data.Latitude*1e6) / 1e6, math.Round(data.Longitude*1e6) / 1e6, nil
		}
	}

	if resp, err := client.Get("http://ip-api.com/json/"); err == nil {
		defer resp.Body.Close()
		var data struct {
			Lat float64 `json:"lat"`
			Lon float64 `json:"lon"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&data); err == nil && (data.Lat != 0 || data.Lon != 0) {
			return math.Round(data.Lat*1e6) / 1e6, math.Round(data.Lon*1e6) / 1e6, nil
		}
	}

	return 0, 0, fmt.Errorf("could not auto-detect lat/lon; pass -lat and -lon manually")
}

func main() {
	serverIP := flag.String("server", "127.0.0.1", "Server IP address")
	knockPort := flag.Int("knock-port", 31337, "UDP port the server listens on")
	targetPort := flag.Int("port", 0, "Target port to temporarily open (required)")
	latFlag := flag.Float64("lat", math.NaN(), "Latitude (auto-detected if omitted)")
	lonFlag := flag.Float64("lon", math.NaN(), "Longitude (auto-detected if omitted)")
	pubKeyPath := flag.String("pub-key", "rsa_public.pem", "Path to server's RSA public key")
	hmacKeyPath := flag.String("hmac-key", "hmac.key", "Path to shared HMAC secret key")
	flag.Parse()

	if *targetPort < 1 || *targetPort > 65535 {
		log.Fatal("Please provide a valid -port (1-65535)")
	}

	lat, lon := *latFlag, *lonFlag
	if math.IsNaN(lat) || math.IsNaN(lon) {
		var err error
		lat, lon, err = getRealCoordinates()
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("Detected coordinates: lat=%.6f, lon=%.6f", lat, lon)
	}

	pubKey, err := spa.LoadPublicKey(*pubKeyPath)
	if err != nil {
		log.Fatalf("Failed to load public key: %v", err)
	}
	hmacKey, err := spa.LoadHMACKey(*hmacKeyPath)
	if err != nil {
		log.Fatalf("Failed to load HMAC key: %v", err)
	}

	// 1. Build JSON payload with timestamp (anti-replay), port, and real lat/lon.
	payload := spa.Payload{
		Timestamp: float64(time.Now().UnixNano()) / 1e9,
		Port:      *targetPort,
		Lat:       lat,
		Lon:       lon,
	}
	msgBytes, err := json.Marshal(payload)
	if err != nil {
		log.Fatalf("JSON marshal failed: %v", err)
	}

	// 2. Compute 32-byte HMAC-SHA256 tag over the message.
	tag := spa.ComputeHMAC(hmacKey, msgBytes)
	plaintext := append(tag, msgBytes...)
	if len(plaintext) > spa.MaxPlaintextBytes {
		log.Fatalf("Payload too large (%d bytes) for RSA-2048 OAEP", len(plaintext))
	}

	// 3. Encrypt [HMAC tag + JSON] with the server's RSA public key (OAEP-SHA256).
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pubKey, plaintext, nil)
	if err != nil {
		log.Fatalf("RSA encryption failed: %v", err)
	}

	// 4. Fire as a single silent UDP packet.
	addr := net.JoinHostPort(*serverIP, fmt.Sprintf("%d", *knockPort))
	conn, err := net.Dial("udp", addr)
	if err != nil {
		log.Fatalf("UDP dial failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write(ciphertext); err != nil {
		log.Fatalf("UDP send failed: %v", err)
	}

	log.Printf("Sent RSA+HMAC knock (%d bytes) to %s requesting port %d (lat=%.6f, lon=%.6f)",
		len(ciphertext), addr, *targetPort, lat, lon)
}
