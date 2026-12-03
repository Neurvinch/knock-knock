package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

func windowsNetshPath() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "netsh.exe")
}

func firewallArgs(action, clientIP string, port int) ([]string, error) {
	ruleName := fmt.Sprintf("SPA_Allow_%s_%d", clientIP, port)
	switch runtime.GOOS {
	case "windows":
		netsh := windowsNetshPath()
		if action == "open" {
			return []string{
				"netsh", "advfirewall", "firewall", "add", "rule",
				netsh, "advfirewall", "firewall", "add", "rule",
				"name=" + ruleName,
				"dir=in", "action=allow", "protocol=TCP",
				"localport=" + strconv.Itoa(port),
				"remoteip=" + clientIP,
			}, nil
		}
		return []string{
			"netsh", "advfirewall", "firewall", "delete", "rule",
			netsh, "advfirewall", "firewall", "delete", "rule",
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

func verifyClientHMAC(clientHMAC, hmacKey []byte, port int) (bool, string) {
	now := time.Now()
	// Check current minute, and previous minute in case the minute rolled over in transit.
	for _, t := range []time.Time{now, now.Add(-1 * time.Minute)} {
		serverMsg := spa.BuildKnockMessage(t, port)
		serverHMAC := spa.ComputeHMAC(hmacKey, serverMsg)
		if hmac.Equal(clientHMAC, serverHMAC) {
			return true, string(serverMsg)
		}
	}
	return false, ""
}

func handlePacket(
	data []byte,
	senderIP string,
	privKey *rsa.PrivateKey,
	hmacKey []byte,
	dryRun bool,
) {
	// 1. Decrypt the client's RSA-encrypted token using the Server's private key.
	plaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privKey, data, nil)
	if err != nil {
		return
	}

	var token spa.KnockToken
	if err := json.Unmarshal(plaintext, &token); err != nil {
		return
	}
	if token.Port < 1 || token.Port > 65535 {
		return
	}

	clientHMAC, err := hex.DecodeString(token.HMAC)
	if err != nil || len(clientHMAC) != spa.HMACTagBytes {
		return
	}

	// 2. Server builds its own message = "<DD.MM.YYYY.HH.MM>:<port>", computes
	//    serverHMAC, and compares clientHMAC == serverHMAC in constant time.
	ok, matchedMsg := verifyClientHMAC(clientHMAC, hmacKey, token.Port)
	if !ok {
		log.Printf("[DROPPED] clientHMAC != serverHMAC from %s (port=%d)", senderIP, token.Port)
		return
	}

	parsedIP := net.ParseIP(senderIP)
	if parsedIP == nil {
		return
	}
	safeIP := parsedIP.String()

	log.Printf("[VERIFIED] clientHMAC == serverHMAC from %s (message=%q)", safeIP, matchedMsg)

	// 3. Open firewall port for sender IP.
	openCmd, err := firewallArgs("open", safeIP, token.Port)
	if err != nil {
		log.Printf("[ERROR] %v", err)
		return
	}
	if err := runFirewallCmd(openCmd, dryRun); err != nil {
		log.Printf("[ERROR] Firewall open failed (need Admin/root?): %v", err)
		return
	}
	log.Printf("[OPEN] Port %d opened for %s for %s", token.Port, safeIP, spa.OpenDuration)

	// 4. Schedule automatic closure after 30 seconds.
	time.AfterFunc(spa.OpenDuration, func() {
		closeCmd, err := firewallArgs("close", safeIP, token.Port)
		if err != nil {
			return
		}
		if err := runFirewallCmd(closeCmd, dryRun); err != nil {
			log.Printf("[ERROR] Failed to close port %d for %s: %v", token.Port, safeIP, err)
			return
		}
		log.Printf("[CLOSED] Port %d closed for %s", token.Port, safeIP)
	})
}

func main() {
	host := flag.String("host", "0.0.0.0", "Interface to bind")
	knockPort := flag.Int("knock-port", 31337, "UDP port to listen on")
	privKeyPath := flag.String("priv-key", "rsa_private.pem", "Path to server's RSA private key")
	hmacKeyPath := flag.String("hmac-key", "hmac.key", "Path to shared HMAC secret key")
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

		go handlePacket(packet, udpAddr.IP.String(), privKey, hmacKey, *dryRun)
	}
}
