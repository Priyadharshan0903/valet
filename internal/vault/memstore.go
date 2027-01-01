package vault

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// MemStore is an in-memory SecretStore. It copies records in and out, so
// callers can't mutate stored bytes through a slice they hold. Its contents
// are lost when the process exits.
type MemStore struct {
	mu   sync.RWMutex
	recs map[string]SecretRecord
}

var _ SecretStore = (*MemStore)(nil)

func NewMemStore() *MemStore {
	return &MemStore{recs: make(map[string]SecretRecord)}
}

func (s *MemStore) Put(ctx context.Context, rec SecretRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if rec.Name == "" {
		return errors.New("vault: secret name is empty")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recs[rec.Name].Revision != rec.Revision {
		return ErrConflict
	}
	rec = rec.clone()
	rec.Revision = rec.nextRevision()
	s.recs[rec.Name] = rec
	return nil
}

func (s *MemStore) Get(ctx context.Context, name string) (SecretRecord, error) {
	if err := ctx.Err(); err != nil {
		return SecretRecord{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.recs[name]
	if !ok {
		return SecretRecord{}, ErrNotFound
	}
	return rec.clone(), nil
}

func (s *MemStore) List(ctx context.Context) ([]SecretMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SecretMeta, 0, len(s.recs))
	for _, rec := range s.recs {
		out = append(out, rec.Meta())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *MemStore) Delete(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.recs[name]; !ok {
		return ErrNotFound
	}
	delete(s.recs, name)
	return nil
}

func (s *MemStore) Touch(ctx context.Context, name string, usedAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.recs[name]
	if !ok {
		return ErrNotFound
	}
	rec.LastUsedAt = usedAt
	s.recs[name] = rec
	return nil
}

func (s *MemStore) DropPrevious(ctx context.Context, name string, rotatedAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.recs[name]; ok && rec.RotatedAt.Equal(rotatedAt) {
		rec.Previous = nil
		s.recs[name] = rec
	}
	return nil
}
