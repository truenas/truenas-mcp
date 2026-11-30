package tasks

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func lockTestPoller(t *testing.T, ids ...string) (*Poller, *TaskStore) {
	t.Helper()
	store := NewTaskStore()
	for _, id := range ids {
		if err := store.Add(workingTask(id)); err != nil {
			t.Fatal(err)
		}
	}
	return NewPoller(nil, store, PollerConfig{PollInterval: time.Hour}), store
}

// waitRefs waits until the task's poll lock has n holders and waiters.
func waitRefs(t *testing.T, p *Poller, id string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p.locksMu.Lock()
		refs := 0
		if e := p.taskLocks[id]; e != nil {
			refs = e.refs
		}
		p.locksMu.Unlock()
		if refs == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("task %s lock never reached %d refs", id, n)
}

// Background polls and on-demand refreshes of one task never run at the
// same time.
func TestPollLockSerialisesRefreshAndBackgroundPoll(t *testing.T) {
	p, store := lockTestPoller(t, "t1")
	var inside, maxInside int32
	p.pollTask = func(*Task) {
		n := atomic.AddInt32(&inside, 1)
		for {
			m := atomic.LoadInt32(&maxInside)
			if n <= m || atomic.CompareAndSwapInt32(&maxInside, m, n) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		atomic.AddInt32(&inside, -1)
	}
	task, _ := store.Get("t1")
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); p.pollOne(context.Background(), task) }()
		go func() { defer wg.Done(); p.refreshOne(context.Background(), task) }()
	}
	wg.Wait()
	if m := atomic.LoadInt32(&maxInside); m != 1 {
		t.Errorf("up to %d polls of one task ran at once, want 1", m)
	}
	p.locksMu.Lock()
	left := len(p.taskLocks)
	p.locksMu.Unlock()
	if left != 0 {
		t.Errorf("%d task locks left after all polls finished", left)
	}
}

// A poll that waited for the lock re-reads the task, and does nothing when
// the poll before it finished the task.
func TestPollSkipsTaskFinishedWhileWaiting(t *testing.T) {
	p, store := lockTestPoller(t, "t1")
	stale, _ := store.Get("t1") // working copy taken before the task finished
	done, _ := store.Get("t1")
	done.Status = TaskStatusCompleted
	if err := store.Update(done); err != nil {
		t.Fatal(err)
	}

	polled := 0
	p.pollTask = func(*Task) { polled++ }
	p.pollOne(context.Background(), stale)
	p.refreshOne(context.Background(), stale)
	if polled != 0 {
		t.Errorf("finished task polled %d times from a stale working copy, want 0", polled)
	}
	if got, _ := store.Get("t1"); got.Status != TaskStatusCompleted {
		t.Errorf("status = %s, want completed", got.Status)
	}
}

// Concurrent on-demand refreshes that wait behind a running read share it
// instead of each making their own.
func TestConcurrentRefreshesShareOneRead(t *testing.T) {
	p, store := lockTestPoller(t, "t1")
	release := make(chan struct{})
	var calls int32
	p.pollTask = func(*Task) {
		if atomic.AddInt32(&calls, 1) == 1 {
			<-release
		}
	}
	task, _ := store.Get("t1")
	first := make(chan struct{})
	go func() { defer close(first); p.refreshOne(context.Background(), task) }()
	waitRefs(t, p, "t1", 1)
	for atomic.LoadInt32(&calls) == 0 {
		time.Sleep(time.Millisecond)
	}

	const waiters = 50
	var wg sync.WaitGroup
	for i := 0; i < waiters; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); p.refreshOne(context.Background(), task) }()
	}
	waitRefs(t, p, "t1", waiters+1)
	close(release)
	wg.Wait()
	<-first
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("%d refreshes made %d reads, want 1 shared read", waiters+1, n)
	}

	// A refresh that starts after that read finished reads again.
	p.refreshOne(context.Background(), task)
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Errorf("later refresh: reads = %d, want 2", n)
	}
	// Background polls always read.
	p.pollOne(context.Background(), task)
	if n := atomic.LoadInt32(&calls); n != 3 {
		t.Errorf("background poll: reads = %d, want 3", n)
	}
}

// A refresh waiting behind a slow poll of the same task gives up when its
// own context ends.
func TestRefreshHonoursContextWhileWaitingForLock(t *testing.T) {
	p, store := lockTestPoller(t, "t1")
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	p.pollTask = func(*Task) {
		once.Do(func() { close(started) })
		<-release
	}
	task, _ := store.Get("t1")
	bg := make(chan struct{})
	go func() { defer close(bg); p.pollOne(context.Background(), task) }()
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); p.refreshOne(ctx, task) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("refreshOne kept waiting for the lock after its context ended")
	}
	close(release)
	<-bg
	waitRefs(t, p, "t1", 0)
}
