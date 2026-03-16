package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/crypto/chacha20poly1305"
)

const filePrefix = "sg1:"

// LocalStore implements SecretStore using ChaCha20-Poly1305 encrypted JSON blob.
type LocalStore struct {
	name    string
	path    string
	keyPath string
	mu      sync.Mutex
}

func NewLocalStore(name, path, keyPath string) *LocalStore {
	return &LocalStore{
		name:    name,
		path:    path,
		keyPath: keyPath,
	}
}

func (s *LocalStore) Name() string { return s.name }

// GenerateKey creates a new random key and writes it to keyPath.
func GenerateKey(keyPath string) error {
	dir := filepath.Dir(keyPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("creating key directory: %w", err)
	}

	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generating key: %w", err)
	}

	if err := os.WriteFile(keyPath, key, 0600); err != nil {
		return fmt.Errorf("writing key: %w", err)
	}
	return nil
}

func (s *LocalStore) loadKey() ([]byte, error) {
	key, err := os.ReadFile(s.keyPath)
	if err != nil {
		if os.IsNotExist(err) {
			if err := GenerateKey(s.keyPath); err != nil {
				return nil, err
			}
			return os.ReadFile(s.keyPath)
		}
		return nil, fmt.Errorf("reading key: %w", err)
	}
	if len(key) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("invalid key size: got %d, want %d", len(key), chacha20poly1305.KeySize)
	}
	return key, nil
}

func (s *LocalStore) encrypt(data []byte) (string, error) {
	key, err := s.loadKey()
	if err != nil {
		return "", err
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", fmt.Errorf("creating cipher: %w", err)
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generating nonce: %w", err)
	}

	ciphertext := aead.Seal(nonce, nonce, data, nil)
	return filePrefix + hex.EncodeToString(ciphertext), nil
}

func (s *LocalStore) decrypt(encoded string) ([]byte, error) {
	if !strings.HasPrefix(encoded, filePrefix) {
		return nil, fmt.Errorf("invalid file format: missing prefix")
	}

	key, err := s.loadKey()
	if err != nil {
		return nil, err
	}

	data, err := hex.DecodeString(encoded[len(filePrefix):])
	if err != nil {
		return nil, fmt.Errorf("decoding hex: %w", err)
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}

	if len(data) < aead.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce := data[:aead.NonceSize()]
	ciphertext := data[aead.NonceSize():]

	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypting: %w", err)
	}

	return plaintext, nil
}

func (s *LocalStore) lockFile() (*os.File, error) {
	lockPath := s.path + ".lock"
	dir := filepath.Dir(lockPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func unlockFile(f *os.File) {
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	f.Close()
}

func (s *LocalStore) readSecrets() (map[string]string, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]string), nil
		}
		return nil, err
	}

	content := strings.TrimSpace(string(data))
	if content == "" {
		return make(map[string]string), nil
	}

	plaintext, err := s.decrypt(content)
	if err != nil {
		return nil, err
	}

	secrets := make(map[string]string)
	if err := json.Unmarshal(plaintext, &secrets); err != nil {
		return nil, fmt.Errorf("parsing secrets: %w", err)
	}
	return secrets, nil
}

func (s *LocalStore) writeSecrets(secrets map[string]string) error {
	data, err := json.Marshal(secrets)
	if err != nil {
		return err
	}

	encrypted, err := s.encrypt(data)
	if err != nil {
		return err
	}

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	// Atomic write: write to temp, then rename
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(encrypted), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *LocalStore) Get(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock, err := s.lockFile()
	if err != nil {
		return "", err
	}
	defer unlockFile(lock)

	secrets, err := s.readSecrets()
	if err != nil {
		return "", err
	}

	val, ok := secrets[key]
	if !ok {
		return "", ErrNotFound
	}
	return val, nil
}

func (s *LocalStore) Set(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock, err := s.lockFile()
	if err != nil {
		return err
	}
	defer unlockFile(lock)

	secrets, err := s.readSecrets()
	if err != nil {
		return err
	}

	secrets[key] = value
	return s.writeSecrets(secrets)
}

func (s *LocalStore) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock, err := s.lockFile()
	if err != nil {
		return err
	}
	defer unlockFile(lock)

	secrets, err := s.readSecrets()
	if err != nil {
		return err
	}

	if _, ok := secrets[key]; !ok {
		return ErrNotFound
	}

	delete(secrets, key)
	return s.writeSecrets(secrets)
}

func (s *LocalStore) List() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock, err := s.lockFile()
	if err != nil {
		return nil, err
	}
	defer unlockFile(lock)

	secrets, err := s.readSecrets()
	if err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		keys = append(keys, k)
	}
	return keys, nil
}

// ReEncrypt reads secrets with the current key, then re-encrypts with a new key.
func (s *LocalStore) ReEncrypt(newKeyPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	lock, err := s.lockFile()
	if err != nil {
		return err
	}
	defer unlockFile(lock)

	secrets, err := s.readSecrets()
	if err != nil {
		return err
	}

	// Switch to new key
	oldKeyPath := s.keyPath
	s.keyPath = newKeyPath

	if err := s.writeSecrets(secrets); err != nil {
		s.keyPath = oldKeyPath
		return err
	}

	return nil
}

// ReadRaw returns the raw encrypted file contents
func (s *LocalStore) ReadRaw() ([]byte, error) {
	return os.ReadFile(s.path)
}

func (s *LocalStore) KeyPath() string { return s.keyPath }
func (s *LocalStore) Path() string    { return s.path }
