package tasks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/truenas/truenas-mcp/truenas"
)

// jobServer is a minimal TrueNAS fake: auth.login_ex succeeds and
// core.get_jobs answers with jobs, or fails with rpcErr when it is set.
type jobServer struct {
	mu          sync.Mutex
	jobs        []interface{}
	rpcErr      map[string]interface{}
	getJobCalls int
}

func (f *jobServer) set(fn func(f *jobServer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *jobServer) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.getJobCalls
}

func (f *jobServer) serve(w http.ResponseWriter, r *http.Request) {
	conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	for {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := conn.ReadJSON(&req); err != nil {
			return
		}
		f.mu.Lock()
		resp := map[string]interface{}{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "auth.login_ex":
			resp["result"] = map[string]interface{}{"response_type": "SUCCESS"}
		case "core.get_jobs":
			f.getJobCalls++
			if f.rpcErr != nil {
				resp["error"] = f.rpcErr
			} else {
				resp["result"] = f.jobs
			}
		default:
			resp["result"] = nil
		}
		f.mu.Unlock()
		if err := conn.WriteJSON(resp); err != nil {
			return
		}
	}
}

func newJobServerManager(t *testing.T) (*Manager, *jobServer) {
	t.Helper()
	f := &jobServer{}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	endpoint := "wss" + strings.TrimPrefix(srv.URL, "https") + "/api/current"
	client, err := truenas.NewClientWithOptions(endpoint, "1-testkey", &tls.Config{RootCAs: roots}, truenas.Options{APIUser: "svc"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	mgr := NewManager(client, PollerConfig{PollInterval: time.Hour, CleanupInterval: time.Hour})
	t.Cleanup(mgr.Shutdown)
	return mgr, f
}

func runningJob(id int, percent float64) map[string]interface{} {
	return map[string]interface{}{
		"id": id, "method": "vm.stop", "state": "RUNNING",
		"time_started": map[string]interface{}{"$date": 1_700_000_000_000},
		"progress":     map[string]interface{}{"percent": percent, "description": "working"},
	}
}

// Through the real core.get_jobs path (GetFresh, which tasks_get calls):
// concurrent refreshes queued behind a successful read that began after
// they started waiting share it and make no core.get_jobs call of their
// own; behind a failed read, they read again themselves.
func TestGetFreshSharesRealReads(t *testing.T) {
	for _, tc := range []struct {
		name     string
		bgFails  bool
		maxCalls int
	}{
		{"successful read is shared", false, 1},
		{"failed read is not shared", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr, f := newJobServerManager(t)
			f.set(func(f *jobServer) { f.jobs = []interface{}{runningJob(42, 10)} })
			task, err := mgr.CreateJobTask(context.Background(), "stop_vm", nil, 42, 5*time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if tc.bgFails {
				f.set(func(f *jobServer) {
					f.rpcErr = map[string]interface{}{"code": -32000, "message": "simulated read error"}
				})
			}
			before := f.calls()

			const waiters = 20
			results := make(chan *Task, waiters)
			p := mgr.poller
			entry, _, unlock, err := p.lockTask(context.Background(), task.TaskID)
			if err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for i := 0; i < waiters; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					got, err := mgr.GetFresh(context.Background(), task.TaskID)
					if err != nil {
						t.Error(err)
						return
					}
					results <- got
				}()
			}
			waitRefs(t, p, task.TaskID, waiters+1)
			latest, _ := mgr.store.Get(task.TaskID)
			p.pollLocked(context.Background(), entry, latest, false)
			// After the background read the job moves on; a refresh that
			// reads for itself sees 60%.
			f.set(func(f *jobServer) { f.rpcErr = nil; f.jobs = []interface{}{runningJob(42, 60)} })
			unlock()
			wg.Wait()
			close(results)

			calls := f.calls() - before
			if calls > tc.maxCalls {
				t.Errorf("%d core.get_jobs calls for one background poll and %d tasks_get refreshes, want at most %d", calls, waiters, tc.maxCalls)
			}
			if tc.bgFails && calls < 2 {
				t.Errorf("core.get_jobs calls = %d: the refreshes shared a failed read instead of reading again", calls)
			}
			for got := range results {
				if got.Status != TaskStatusWorking {
					t.Errorf("status = %s, want working", got.Status)
				}
			}
		})
	}
}
