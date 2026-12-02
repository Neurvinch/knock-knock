package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"knock-knock/internal/spa"
)

func runFirewallCmd(args []string, dryRun bool) error {
	if dryRun {
		log.Printf("[DRY-RUN] Would execute: %s", strings.Join(args, " "))
		return nil
	}
	cmd := exec.Command(args[0], args[1:]...)
	return cmd.Run()
}

func firewallArgs(action, clientIP string, port int) ([]string, error) {
	ruleName := fmt.Sprintf("SPA_Allow_%s_%d", clientIP, port)
	switch runtime.GOOS {
	case "windows":
		if action == "open" {
			return []string{
				"netsh", "advfirewall", "firewall", "add", "rule",
				"name=" + ruleName,
				"dir=in", "action=allow", "protocol=TCP",
				"localport=" + strconv.Itoa(port),
				"remoteip=" + clientIP,
			}, nil
		}
		return []string{
			"netsh", "advfirewall", "firewall", "delete", "rule",
			"name=" + ruleName,
		}, nil
	case "linux":
		if action == "open" {
			return []string{
				"ufw", "allow", "from", clientIP, "to", "any",
				"port", strconv.Itoa(port), "proto", "tcp",
			}, nil
		}
		return []string{
			"ufw", "delete", "allow", "from", clientIP, "to", "any",
			"port", strconv.Itoa(port), "proto", "tcp",
		}, nil
	default:
		return nil, fmt.Errorf("unsupported OS: %s", runtime.GOOS)
	}
}

func handlePacket(
	data []byte,
	senderIP string,
	privKey *rsa.PrivateKey,
	hmacKey []byte,
	dryRun bool,
	centerLat, centerLon, radiusKM float64,
	useGeofence bool,
) {
	// 1. Decrypt with Server's RSA private key. Invalid packets are dropped silently.
	plaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privKey, data, nil)
	if err != nil || len(plaintext) <= spa.HMACTagBytes {
		return
	}

	// 2. Verify HMAC-SHA256 in constant time.
	receivedTag := plaintext[:spa.HMACTagBytes]
	msgBytes := plaintext[spa.HMACTagBytes:]
	expectedTag := spa.ComputeHMAC(hmacKey, msgBytes)
	if !hmac.Equal(receivedTag, expectedTag) {
		log.Printf("[DROPPED] Invalid HMAC from %s", senderIP)
		return
	}

	// 3. Parse JSON payload and validate fields.
	var payload spa.Payload
	if err := json.Unmarshal(msgBytes, &payload); err != nil {
		return
	}
	if payload.Port < 1 || payload.Port > 65535 {
		return
	}
	if payload.Lat < -90 || payload.Lat > 90 || payload.Lon < -180 || payload.Lon > 180 {
		return
	}

	now := float64(time.Now().UnixNano()) / 1e9
	age := math.Abs(now - payload.Timestamp)
	if age > spa.MaxClockSkew.Seconds() {
		log.Printf("[DROPPED] Stale knock from %s (age=%.2fs)", senderIP, age)
		return
	}

	if useGeofence {
		dist := spa.HaversineKM(payload.Lat, payload.Lon, centerLat, centerLon)
		if dist > radiusKM {
			log.Printf("[DROPPED] Outside geofence from %s: (%.4f, %.4f) is %.1f km away (max %.1f km)",
				senderIP, payload.Lat, payload.Lon, dist, radiusKM)
			return
		}
	}

	parsedIP := net.ParseIP(senderIP)
	if parsedIP == nil {
		return
	}
	safeIP := parsedIP.String()

	log.Printf("[VERIFIED] Knock from %s (lat=%.6f, lon=%.6f) for port %d",
		safeIP, payload.Lat, payload.Lon, payload.Port)

	// 4. Open firewall port for sender IP.
	openCmd, err := firewallArgs("open", safeIP, payload.Port)
	if err != nil {
		log.Printf("[ERROR] %v", err)
		return
	}
	if err := runFirewallCmd(openCmd, dryRun); err != nil {
		log.Printf("[ERROR] Firewall open failed (need Admin/root?): %v", err)
		return
	}
	log.Printf("[OPEN] Port %d opened for %s for %s", payload.Port, safeIP, spa.OpenDuration)

	// 5. Schedule automatic closure after 30 seconds without blocking the listener.
	time.AfterFunc(spa.OpenDuration, func() {
		closeCmd, err := firewallArgs("close", safeIP, payload.Port)
		if err != nil {
			return
		}
		if err := runFirewallCmd(closeCmd, dryRun); err != nil {
			log.Printf("[ERROR] Failed to close port %d for %s: %v", payload.Port, safeIP, err)
			return
		}
		log.Printf("[CLOSED] Port %d closed for %s", payload.Port, safeIP)
	})
}

func main() {
	host := flag.String("host", "0.0.0.0", "Interface to bind")
	knockPort := flag.Int("knock-port", 31337, "UDP port to listen on")
	privKeyPath := flag.String("priv-key", "rsa_private.pem", "Path to server's RSA private key")
	hmacKeyPath := flag.String("hmac-key", "hmac.key", "Path to shared HMAC secret key")
	centerLat := flag.Float64("center-lat", math.NaN(), "Optional geofence center latitude")
	centerLon := flag.Float64("center-lon", math.NaN(), "Optional geofence center longitude")
	radiusKM := flag.Float64("radius-km", 50.0, "Allowed geofence radius in km")
	dryRun := flag.Bool("dry-run", false, "Print firewall commands instead of executing them")
	flag.Parse()

	privKey, err := spa.LoadPrivateKey(*privKeyPath)
	if err != nil {
		log.Fatalf("Failed to load private key: %v", err)
	}
	hmacKey, err := spa.LoadHMACKey(*hmacKeyPath)
	if err != nil {
		log.Fatalf("Failed to load HMAC key: %v", err)
	}

	useGeofence := !math.IsNaN(*centerLat) && !math.IsNaN(*centerLon)

	listenAddr := net.JoinHostPort(*host, strconv.Itoa(*knockPort))
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		log.Fatalf("Cannot bind UDP %s (%v). Try another port with -knock-port.", listenAddr, err)
	}
	defer pc.Close()

	mode := "LIVE FIREWALL"
	if *dryRun {
		mode = "DRY-RUN"
	}
	log.Printf("SPA Server (Go RSA+HMAC) listening silently on UDP %s (%s)", listenAddr, mode)

	buf := make([]byte, 2048)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			log.Printf("[ERROR] ReadFrom failed: %v", err)
			continue
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		packet := make([]byte, n)
		copy(packet, buf[:n])

		go handlePacket(
			packet,
			udpAddr.IP.String(),
			privKey,
			hmacKey,
			*dryRun,
			*centerLat,
			*centerLon,
			*radiusKM,
			useGeofence,
		)
	}
}
