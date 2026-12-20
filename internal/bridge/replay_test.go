package bridge_test

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Paymos-labs/paymos-ntfy/internal/bridge"
)

func TestReplayStoreOwnershipLeasesTTLAndBounds(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }

	store, err := bridge.NewInMemoryReplayStore(3, 10*time.Second, clock)
	if err != nil {
		t.Fatalf("NewInMemoryReplayStore: %v", err)
	}

	tok1, ok, err := store.TryAcquire("evt_1")
	if err != nil || !ok || tok1 == "" {
		t.Fatalf("first TryAcquire failed: tok=%q ok=%v err=%v", tok1, ok, err)
	}

	// Duplicate blocked while active.
	if tokDup, okDup, errDup := store.TryAcquire("evt_1"); errDup != nil || okDup || tokDup != "" {
		t.Fatalf("duplicate TryAcquire must be rejected: tok=%q ok=%v err=%v", tokDup, okDup, errDup)
	}

	// Wrong owner token cannot release active lease!
	if store.Release("evt_1", "wrong-owner-token") {
		t.Fatal("wrong owner token must not release lease")
	}
	if store.Len() != 1 {
		t.Fatalf("lease must remain active after wrong-token Release, len=%d", store.Len())
	}

	// Correct owner token releases lease and permits clean retry.
	if !store.Release("evt_1", tok1) {
		t.Fatal("correct owner token must release lease")
	}
	tok2, ok, err := store.TryAcquire("evt_1")
	if err != nil || !ok || tok2 == "" || tok2 == tok1 {
		t.Fatalf("re-acquire after release failed: tok2=%q ok=%v err=%v", tok2, ok, err)
	}

	// Advance clock past TTL -> expired lease allows fresh acquisition; old token cannot release new lease!
	now = now.Add(11 * time.Second)
	tok3, ok, err := store.TryAcquire("evt_1")
	if err != nil || !ok || tok3 == tok2 {
		t.Fatalf("re-acquire after TTL expiry failed: tok3=%q ok=%v err=%v", tok3, ok, err)
	}
	if store.Release("evt_1", tok2) {
		t.Fatal("expired owner token must NEVER release a newer lease")
	}

	// Capacity bound evicts oldest when exceeding maxEntries=3.
	for i := 2; i <= 5; i++ {
		if _, acquired, err := store.TryAcquire(fmt.Sprintf("evt_%d", i)); err != nil || !acquired {
			t.Fatalf("acquire evt_%d failed: %v", i, err)
		}
	}
	if store.Len() != 3 {
		t.Fatalf("replay store must stay bounded at maxEntries=3, got %d", store.Len())
	}
}

func TestReplayStoreConcurrentRaceSafety(t *testing.T) {
	store, err := bridge.NewInMemoryReplayStore(1000, time.Minute, nil)
	if err != nil {
		t.Fatalf("NewInMemoryReplayStore: %v", err)
	}

	const workers = 32
	var wins atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			if _, ok, err := store.TryAcquire("evt_race_1"); err == nil && ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()

	if wins.Load() != 1 {
		t.Fatalf("exactly 1 goroutine must win TryAcquire, got %d", wins.Load())
	}
}
