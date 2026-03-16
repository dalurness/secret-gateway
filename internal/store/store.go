package store

import "errors"

var (
	ErrNotFound = errors.New("secret not found")
	ErrReadOnly = errors.New("store is read-only")
)

// SecretStore is the interface all secret backends must implement.
type SecretStore interface {
	Name() string
	Get(key string) (string, error)
	Set(key, value string) error
	Delete(key string) error
	List() ([]string, error)
}

// SecretRegistry holds an ordered list of stores and performs cascading reads.
type SecretRegistry struct {
	stores []SecretStore
}

func NewRegistry() *SecretRegistry {
	return &SecretRegistry{}
}

func (r *SecretRegistry) AddStore(s SecretStore) {
	r.stores = append(r.stores, s)
}

func (r *SecretRegistry) Stores() []SecretStore {
	return r.stores
}

// Get searches stores in order and returns the first match.
func (r *SecretRegistry) Get(key string) (string, error) {
	for _, s := range r.stores {
		val, err := s.Get(key)
		if err == nil {
			return val, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return "", err
		}
	}
	return "", ErrNotFound
}

// GetFromStore retrieves from a specific named store.
func (r *SecretRegistry) GetFromStore(key, storeName string) (string, error) {
	for _, s := range r.stores {
		if s.Name() == storeName {
			return s.Get(key)
		}
	}
	return "", ErrNotFound
}

// Set writes to the first store by default, or a named store.
func (r *SecretRegistry) Set(key, value string) error {
	if len(r.stores) == 0 {
		return errors.New("no stores configured")
	}
	return r.stores[0].Set(key, value)
}

func (r *SecretRegistry) SetInStore(key, value, storeName string) error {
	for _, s := range r.stores {
		if s.Name() == storeName {
			return s.Set(key, value)
		}
	}
	return ErrNotFound
}

func (r *SecretRegistry) Delete(key string) error {
	if len(r.stores) == 0 {
		return errors.New("no stores configured")
	}
	return r.stores[0].Delete(key)
}

func (r *SecretRegistry) DeleteFromStore(key, storeName string) error {
	for _, s := range r.stores {
		if s.Name() == storeName {
			return s.Delete(key)
		}
	}
	return ErrNotFound
}

func (r *SecretRegistry) List() ([]string, error) {
	if len(r.stores) == 0 {
		return nil, errors.New("no stores configured")
	}
	return r.stores[0].List()
}

func (r *SecretRegistry) ListFromStore(storeName string) ([]string, error) {
	for _, s := range r.stores {
		if s.Name() == storeName {
			return s.List()
		}
	}
	return nil, ErrNotFound
}

func (r *SecretRegistry) ListAll() (map[string][]string, error) {
	result := make(map[string][]string)
	for _, s := range r.stores {
		keys, err := s.List()
		if err != nil {
			return nil, err
		}
		result[s.Name()] = keys
	}
	return result, nil
}

func (r *SecretRegistry) GetStore(name string) SecretStore {
	for _, s := range r.stores {
		if s.Name() == name {
			return s
		}
	}
	return nil
}
