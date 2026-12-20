// Package bridge implements the Paymos-to-ntfy webhook bridge: bounded
// ownership-leased replay deduplication, SSRF- and header-injection-hardened
// ntfy publishing, and the fail-closed HTTP webhook server.
package bridge

import (
	"container/list"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Paymos-labs/paymos-ntfy/internal/paymos"
)

const (
	// DefaultReplayMaxEntries is the default maximum number of tracked event IDs.
	DefaultReplayMaxEntries = 10000

	// MaxReplayEntriesLimit caps memory usage of the in-memory replay store.
	MaxReplayEntriesLimit = 1000000

	// DefaultReplayTTL is the default deduplication window for processed event IDs.
	DefaultReplayTTL = 24 * time.Hour

	// MinReplayTTL is the minimum allowed replay deduplication TTL.
	MinReplayTTL = time.Second

	// MaxReplayTTL is the maximum allowed replay deduplication TTL.
	MaxReplayTTL = 7 * 24 * time.Hour
)

type replayEntry struct {
	eventID    string
	ownerToken string
	expiresAt  time.Time
	elem       *list.Element
}

// InMemoryReplayStore is a thread-safe, bounded, TTL-expiring webhook event
// deduplication store with ownership-token leases.
//
// Callers acquire a lease via TryAcquire(eventID). If downstream delivery fails
// (for example, upstream ntfy >= 500 or network error), callers roll back the
// lease via Release(eventID, ownerToken) so Paymos retries deliver cleanly
// without risking deletion of a newer lease acquired by another delivery.
type InMemoryReplayStore struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	clock      func() time.Time
	entries    map[string]*replayEntry
	order      *list.List
	seq        atomic.Uint64
}

// NewInMemoryReplayStore constructs a validated bounded InMemoryReplayStore.
func NewInMemoryReplayStore(maxEntries int, ttl time.Duration, clock func() time.Time) (*InMemoryReplayStore, error) {
	if maxEntries < 1 || maxEntries > MaxReplayEntriesLimit {
		return nil, fmt.Errorf("replay maxEntries must be between 1 and %d", MaxReplayEntriesLimit)
	}
	if ttl < MinReplayTTL || ttl > MaxReplayTTL {
		return nil, fmt.Errorf("replay TTL must be between %s and %s", MinReplayTTL, MaxReplayTTL)
	}
	if clock == nil {
		clock = time.Now
	}
	return &InMemoryReplayStore{
		maxEntries: maxEntries,
		ttl:        ttl,
		clock:      clock,
		entries:    make(map[string]*replayEntry),
		order:      list.New(),
	}, nil
}

// TryAcquire atomically attempts to acquire a deduplication lease for eventID.
// Returns (ownerToken, true, nil) on first acquisition, or ("", false, nil) if
// eventID already has an active (non-expired) lease.
func (s *InMemoryReplayStore) TryAcquire(eventID string) (ownerToken string, acquired bool, err error) {
	if !paymos.ValidateWebhookIdentifier(eventID) {
		return "", false, errors.New("invalid webhook event_id for replay store")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock()
	s.purgeExpiredLocked(now)

	if existing, ok := s.entries[eventID]; ok {
		if now.Before(existing.expiresAt) {
			return "", false, nil
		}
		s.removeLocked(existing)
	}

	for len(s.entries) >= s.maxEntries {
		front := s.order.Front()
		if front == nil {
			break
		}
		oldest, _ := front.Value.(*replayEntry)
		if oldest != nil {
			s.removeLocked(oldest)
		} else {
			s.order.Remove(front)
		}
	}

	token := s.nextOwnerToken()
	entry := &replayEntry{
		eventID:    eventID,
		ownerToken: token,
		expiresAt:  now.Add(s.ttl),
	}
	entry.elem = s.order.PushBack(entry)
	s.entries[eventID] = entry
	return token, true, nil
}

// Release removes the deduplication lease for eventID ONLY if the current lease
// is still owned by ownerToken (constant-time comparison). Returns true iff the
// lease was released.
func (s *InMemoryReplayStore) Release(eventID, ownerToken string) bool {
	if eventID == "" || ownerToken == "" {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.entries[eventID]
	if !ok {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(existing.ownerToken), []byte(ownerToken)) != 1 {
		return false
	}
	s.removeLocked(existing)
	return true
}

// Len returns the count of active non-expired leases currently tracked.
func (s *InMemoryReplayStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(s.clock())
	return len(s.entries)
}

func (s *InMemoryReplayStore) purgeExpiredLocked(now time.Time) {
	for {
		front := s.order.Front()
		if front == nil {
			return
		}
		entry, _ := front.Value.(*replayEntry)
		if entry == nil {
			s.order.Remove(front)
			continue
		}
		if now.Before(entry.expiresAt) {
			return
		}
		s.removeLocked(entry)
	}
}

func (s *InMemoryReplayStore) removeLocked(entry *replayEntry) {
	delete(s.entries, entry.eventID)
	if entry.elem != nil {
		s.order.Remove(entry.elem)
		entry.elem = nil
	}
}

func (s *InMemoryReplayStore) nextOwnerToken() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err == nil {
		return hex.EncodeToString(raw[:])
	}
	// Deterministic fallback only if OS entropy fails unexpectedly.
	n := s.seq.Add(1)
	return fmt.Sprintf("lease-%d-%d", s.clock().UnixNano(), n)
}
