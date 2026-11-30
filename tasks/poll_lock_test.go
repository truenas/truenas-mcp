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
	p.pollTask = func(*Task) bool {
		n := atomic.AddInt32(&inside, 1)
		for {
			m := atomic.LoadInt32(&maxInside)
			if n <= m || atomic.CompareAndSwapInt32(&maxInside, m, n) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		atomic.AddInt32(&inside, -1)
		return true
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
	p.pollTask = func(*Task) bool { polled++; return true }
	p.pollOne(context.Background(), stale)
	p.refreshOne(context.Background(), stale)
	if polled != 0 {
		t.Errorf("finished task polled %d times from a stale working copy, want 0", polled)
	}
	if got, _ := store.Get("t1"); got.Status != TaskStatusCompleted {
		t.Errorf("status = %s, want completed", got.Status)
	}
}

// Concurrent on-demand refreshes share reads, but only a read that began
// after they started waiting: the read already in flight when they arrived
// is not shared (it may predate the call), the next one is.
func TestConcurrentRefreshesShareOneRead(t *testing.T) {
	p, store := lockTestPoller(t, "t1")
	release := make(chan struct{})
	var calls int32
	p.pollTask = func(*Task) bool {
		if atomic.AddInt32(&calls, 1) == 1 {
			<-release
		}
		return true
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
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Errorf("%d refreshes made %d reads, want 2: the in-flight read is not shared, the next one is", waiters+1, n)
	}

	// A refresh that starts after those reads finished reads again.
	p.refreshOne(context.Background(), task)
	if n := atomic.LoadInt32(&calls); n != 3 {
		t.Errorf("later refresh: reads = %d, want 3", n)
	}
	// Background polls always read.
	p.pollOne(context.Background(), task)
	if n := atomic.LoadInt32(&calls); n != 4 {
		t.Errorf("background poll: reads = %d, want 4", n)
	}
}

// A read that begins after a refresh started waiting is shared when it
// succeeds and not when it fails. holdAndPoll takes the task's lock first,
// lets a refresh queue behind it, and then polls under the lock, so the
// read deterministically begins after the refresh started waiting.
func TestRefreshSharesOnlySuccessfulReads(t *testing.T) {
	for _, tc := range []struct {
		name      string
		bgReadOK  bool
		wantReads int32
	}{
		{"successful background read is shared", true, 1},
		{"failed background read is not shared", false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, store := lockTestPoller(t, "t1")
			var calls int32
			p.pollTask = func(*Task) bool {
				if atomic.AddInt32(&calls, 1) == 1 {
					return tc.bgReadOK
				}
				return true
			}
			task, _ := store.Get("t1")
			holdAndPoll(t, p, task, func() { p.refreshOne(context.Background(), task) })
			if n := atomic.LoadInt32(&calls); n != tc.wantReads {
				t.Errorf("reads = %d, want %d", n, tc.wantReads)
			}
		})
	}
}

// holdAndPoll takes task's poll lock, starts waiter and waits until it is
// queued for the lock, runs a background poll under the held lock, then
// releases it and waits for waiter to return.
func holdAndPoll(t *testing.T, p *Poller, task *Task, waiter func()) {
	t.Helper()
	entry, _, unlock, err := p.lockTask(context.Background(), task.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); waiter() }()
	waitRefs(t, p, task.TaskID, 2)
	p.pollLocked(context.Background(), entry, task, false)
	unlock()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("waiter did not return")
	}
}

// A refresh waiting behind a slow poll of the same task gives up when its
// own context ends.
func TestRefreshHonoursContextWhileWaitingForLock(t *testing.T) {
	p, store := lockTestPoller(t, "t1")
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	p.pollTask = func(*Task) bool {
		once.Do(func() { close(started) })
		<-release
		return true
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
