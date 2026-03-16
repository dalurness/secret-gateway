package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// ExternalBinaryStore implements SecretStore via an external binary using JSON stdio protocol.
type ExternalBinaryStore struct {
	name   string
	binary string
}

type extRequest struct {
	Op    string `json:"op"`
	Key   string `json:"key,omitempty"`
	Value string `json:"value,omitempty"`
}

type extResponse struct {
	OK    bool     `json:"ok"`
	Value string   `json:"value,omitempty"`
	Keys  []string `json:"keys,omitempty"`
	Error string   `json:"error,omitempty"`
}

func NewExternalBinaryStore(name, binary string) *ExternalBinaryStore {
	return &ExternalBinaryStore{name: name, binary: binary}
}

func (s *ExternalBinaryStore) Name() string { return s.name }

func (s *ExternalBinaryStore) exec(req extRequest) (*extResponse, error) {
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(s.binary)
	cmd.Stdin = bytes.NewReader(data)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("provider binary failed: %s: %w", stderr.String(), err)
	}

	var resp extResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("parsing provider response: %w", err)
	}

	if !resp.OK {
		if resp.Error == "not found" {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("provider error: %s", resp.Error)
	}

	return &resp, nil
}

func (s *ExternalBinaryStore) Get(key string) (string, error) {
	resp, err := s.exec(extRequest{Op: "get", Key: key})
	if err != nil {
		return "", err
	}
	return resp.Value, nil
}

func (s *ExternalBinaryStore) Set(key, value string) error {
	_, err := s.exec(extRequest{Op: "set", Key: key, Value: value})
	return err
}

func (s *ExternalBinaryStore) Delete(key string) error {
	_, err := s.exec(extRequest{Op: "delete", Key: key})
	return err
}

func (s *ExternalBinaryStore) List() ([]string, error) {
	resp, err := s.exec(extRequest{Op: "list"})
	if err != nil {
		return nil, err
	}
	return resp.Keys, nil
}

// ExternalHTTPStore implements SecretStore via an HTTP REST endpoint.
type ExternalHTTPStore struct {
	name    string
	baseURL string
	headers map[string]string
	client  *http.Client
}

func NewExternalHTTPStore(name, baseURL string, headers map[string]string) *ExternalHTTPStore {
	return &ExternalHTTPStore{
		name:    name,
		baseURL: strings.TrimRight(baseURL, "/"),
		headers: headers,
		client:  &http.Client{Timeout: 30 * time.Second},
	}
}

func (s *ExternalHTTPStore) Name() string { return s.name }

func (s *ExternalHTTPStore) doRequest(method, path string, body interface{}) (*extResponse, error) {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequest(method, s.baseURL+path, bodyReader)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var result extResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("parsing HTTP store response: %w", err)
	}

	if !result.OK {
		if result.Error == "not found" {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("HTTP store error: %s", result.Error)
	}

	return &result, nil
}

func (s *ExternalHTTPStore) Get(key string) (string, error) {
	resp, err := s.doRequest("GET", "/"+key, nil)
	if err != nil {
		return "", err
	}
	return resp.Value, nil
}

func (s *ExternalHTTPStore) Set(key, value string) error {
	_, err := s.doRequest("PUT", "/"+key, map[string]string{"value": value})
	return err
}

func (s *ExternalHTTPStore) Delete(key string) error {
	_, err := s.doRequest("DELETE", "/"+key, nil)
	return err
}

func (s *ExternalHTTPStore) List() ([]string, error) {
	resp, err := s.doRequest("GET", "/", nil)
	if err != nil {
		return nil, err
	}
	return resp.Keys, nil
}
