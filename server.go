package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	socks5Version = 0x05
	cmdConnect    = 0x01
	addrTypeIPv4  = 0x01
	addrTypeDomain = 0x03
	addrTypeIPv6  = 0x04
)

// ---------- CryptoManager (unchanged) ----------
type CryptoManager struct {
	encryptionKey []byte
}

func NewCryptoManager(password string) *CryptoManager {
	hash := sha256.Sum256([]byte(password))
	return &CryptoManager{encryptionKey: hash[:]}
}

func (cm *CryptoManager) Encrypt(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(cm.encryptionKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

func (cm *CryptoManager) Decrypt(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(cm.encryptionKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

// ---------- EncryptedStream ----------
type EncryptedStream struct {
	stream *quic.Stream
	crypto *CryptoManager
}

func NewEncryptedStream(stream *quic.Stream, crypto *CryptoManager) *EncryptedStream {
	return &EncryptedStream{
		stream: stream,
		crypto: crypto,
	}
}

func (es *EncryptedStream) Read(buf []byte) (int, error) {
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(es.stream, lenBuf); err != nil {
		return 0, err
	}
	dataLen := binary.BigEndian.Uint32(lenBuf)
	if dataLen > 65536 {
		return 0, fmt.Errorf("data too large: %d", dataLen)
	}
	encryptedData := make([]byte, dataLen)
	if _, err := io.ReadFull(es.stream, encryptedData); err != nil {
		return 0, err
	}
	plaintext, err := es.crypto.Decrypt(encryptedData)
	if err != nil {
		return 0, err
	}
	n := copy(buf, plaintext)
	return n, nil
}

func (es *EncryptedStream) Write(data []byte) (int, error) {
	encrypted, err := es.crypto.Encrypt(data)
	if err != nil {
		return 0, err
	}
	lenBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lenBuf, uint32(len(encrypted)))
	if _, err := es.stream.Write(lenBuf); err != nil {
		return 0, err
	}
	if _, err := es.stream.Write(encrypted); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (es *EncryptedStream) Close() error {
	return es.stream.Close()
}

// ---------- SOCKS5Server ----------
type SOCKS5Server struct {
	listener     *quic.Listener
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	users        map[string]string            // username -> password
	bootstrapCrypto *CryptoManager            // used for initial handshake
}

func loadUsers(filepath string) (map[string]string, error) {
	data, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}
	users := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		users[parts[0]] = parts[1]
	}
	return users, nil
}

func generateTLSConfig() *tls.Config {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		panic(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"socks5-quic"},
	}
}

func NewSOCKS5Server(addr, usersFile, bootstrapPassword string) (*SOCKS5Server, error) {
	users, err := loadUsers(usersFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load users: %w", err)
	}
	tlsConfig := generateTLSConfig()
	listener, err := quic.ListenAddr(addr, tlsConfig, &quic.Config{
		MaxIdleTimeout: 300 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &SOCKS5Server{
		listener:     listener,
		ctx:          ctx,
		cancel:       cancel,
		users:        users,
		bootstrapCrypto: NewCryptoManager(bootstrapPassword),
	}, nil
}

func (s *SOCKS5Server) Run() error {
	for {
		conn, err := s.listener.Accept(s.ctx)
		if err != nil {
			return err
		}
		s.wg.Add(1)
		go s.handleQUICConnection(conn)
	}
}

func (s *SOCKS5Server) handleQUICConnection(conn *quic.Conn) {
	defer s.wg.Done()
	defer conn.CloseWithError(0, "closed")
	log.Printf("New QUIC connection from %s", conn.RemoteAddr())
	for {
		stream, err := conn.AcceptStream(s.ctx)
		if err != nil {
			log.Printf("Failed to accept stream: %v", err)
			return
		}
		go func(stream *quic.Stream) {
			defer stream.Close()
			encryptedStream := NewEncryptedStream(stream, s.bootstrapCrypto)
			if err := s.handleSocks5(encryptedStream); err != nil {
				log.Printf("SOCKS5 handshake failed: %v", err)
			}
		}(stream)
	}
}

// handleSocks5 performs:
// 1. Method negotiation (only username/password method 0x02)
// 2. Username/password authentication (RFC 1929)
// 3. Switch to user-specific crypto
// 4. Read SOCKS5 request and proxy
func (s *SOCKS5Server) handleSocks5(stream *EncryptedStream) error {
	buf := make([]byte, 258)

	// ---------- 1. Method negotiation ----------
	n, err := stream.Read(buf)
	if err != nil {
		return fmt.Errorf("read method negotiation: %w", err)
	}
	if n < 3 || buf[0] != socks5Version || buf[1] != 1 || buf[2] != 0x02 {
		return fmt.Errorf("expected only username/password method (0x02)")
	}
	if _, err := stream.Write([]byte{socks5Version, 0x02}); err != nil {
		return fmt.Errorf("send method response: %w", err)
	}

	// ---------- 2. Username/password auth ----------
	n, err = stream.Read(buf)
	if err != nil {
		return fmt.Errorf("read credentials: %w", err)
	}
	if n < 3 || buf[0] != 0x01 {
		return fmt.Errorf("invalid auth packet")
	}
	ulen := int(buf[1])
	if n < 2+ulen+1 {
		return fmt.Errorf("incomplete auth packet")
	}
	username := string(buf[2 : 2+ulen])
	plen := int(buf[2+ulen])
	if n < 2+ulen+1+plen {
		return fmt.Errorf("incomplete auth packet")
	}
	password := string(buf[2+ulen+1 : 2+ulen+1+plen])

	storedPwd, ok := s.users[username]
	if !ok || storedPwd != password {
		stream.Write([]byte{0x01, 0x01}) // auth failure
		return fmt.Errorf("authentication failed for user: %s", username)
	}
	if _, err := stream.Write([]byte{0x01, 0x00}); err != nil {
		return fmt.Errorf("send auth success: %w", err)
	}
	log.Printf("User %s authenticated", username)

	// ---------- 3. Switch to user-specific crypto ----------
	userCrypto := NewCryptoManager(storedPwd)
	stream.crypto = userCrypto

	// ---------- 4. Read SOCKS5 request (connect) ----------
	n, err = stream.Read(buf)
	if err != nil {
		return fmt.Errorf("read SOCKS5 request: %w", err)
	}
	if n < 10 {
		return fmt.Errorf("request too short: %d", n)
	}
	if buf[0] != socks5Version {
		return fmt.Errorf("unsupported SOCKS version: %d", buf[0])
	}
	if buf[1] != cmdConnect {
		return fmt.Errorf("unsupported command: %d", buf[1])
	}

	destAddr, destPort, err := s.parseRequest(buf[:n])
	if err != nil {
		return fmt.Errorf("parse request: %w", err)
	}
	log.Printf("Connecting to target: %s:%s", destAddr, destPort)

	targetAddr := net.JoinHostPort(destAddr, destPort)
	targetConn, err := net.DialTimeout("tcp", targetAddr, 30*time.Second)
	if err != nil {
		log.Printf("Failed to connect to target: %v", err)
		s.sendErrorResponse(stream, 0x01)
		return err
	}
	defer targetConn.Close()

	if err := s.sendSuccessResponse(stream); err != nil {
		return fmt.Errorf("send success response: %w", err)
	}

	log.Printf("Proxying encrypted traffic to %s", targetAddr)
	errChan := make(chan error, 2)
	go func() {
		_, err := io.Copy(targetConn, stream)
		errChan <- err
	}()
	go func() {
		_, err := io.Copy(stream, targetConn)
		errChan <- err
	}()
	<-errChan
	return nil
}

func (s *SOCKS5Server) parseRequest(data []byte) (string, string, error) {
	addrType := data[3]
	var addr string
	switch addrType {
	case addrTypeIPv4:
		if len(data) < 10 {
			return "", "", fmt.Errorf("IPv4 address too short")
		}
		addr = net.IP(data[4:8]).String()
	case addrTypeDomain:
		domainLen := int(data[4])
		if len(data) < 5+domainLen+2 {
			return "", "", fmt.Errorf("domain name too short")
		}
		addr = string(data[5 : 5+domainLen])
	case addrTypeIPv6:
		if len(data) < 22 {
			return "", "", fmt.Errorf("IPv6 address too short")
		}
		addr = net.IP(data[4:20]).String()
	default:
		return "", "", fmt.Errorf("unsupported address type: %d", addrType)
	}
	port := binary.BigEndian.Uint16(data[len(data)-2:])
	return addr, strconv.Itoa(int(port)), nil
}

func (s *SOCKS5Server) sendSuccessResponse(stream *EncryptedStream) error {
	response := make([]byte, 10)
	response[0] = socks5Version
	response[1] = 0x00
	response[2] = 0x00
	response[3] = addrTypeIPv4
	copy(response[4:8], net.IPv4(0, 0, 0, 0))
	binary.BigEndian.PutUint16(response[8:10], 0)
	_, err := stream.Write(response)
	return err
}

func (s *SOCKS5Server) sendErrorResponse(stream *EncryptedStream, errCode byte) {
	response := []byte{socks5Version, errCode, 0x00, addrTypeIPv4, 0, 0, 0, 0, 0, 0}
	stream.Write(response)
}

func (s *SOCKS5Server) Close() error {
	s.cancel()
	err := s.listener.Close()
	s.wg.Wait()
	return err
}

func main() {
	usersFile := "users.txt"
	bootstrapPassword := "bootstrap-secret"  // must match client's bootstrap key
	server, err := NewSOCKS5Server("0.0.0.0:8443", usersFile, bootstrapPassword)
	if err != nil {
		log.Fatal(err)
	}
	defer server.Close()
	log.Println("SOCKS5 over QUIC server with multi‑user auth listening on :8443")
	log.Printf("Bootstrap password: %s", bootstrapPassword)
	log.Printf("Users loaded from: %s", usersFile)
	if err := server.Run(); err != nil {
		log.Fatal(err)
	}
}