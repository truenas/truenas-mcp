package tasks

import (
	"context"
	"fmt"
	"log"
	"runtime/debug"
	"time"

	"github.com/google/uuid"
	"github.com/truenas/truenas-mcp/internal/safego"
	"github.com/truenas/truenas-mcp/truenas"
)

// Manager orchestrates task lifecycle and background polling
type Manager struct {
	client *truenas.Client
	store  *TaskStore
	poller *Poller
	config PollerConfig
	ctx    context.Context
	cancel context.CancelFunc

	// cleanExpired removes expired tasks; nil means the store's. Tests
	// replace it to inject failures.
	cleanExpired func()
}

// NewManager creates a new task manager
func NewManager(client *truenas.Client, config PollerConfig) *Manager {
	ctx, cancel := context.WithCancel(context.Background())

	store := NewTaskStore()
	store.SetRetention(config.Retention)
	store.SetMaxFinished(config.MaxFinished)
	poller := NewPoller(client, store, config)

	return &Manager{
		client: client,
		store:  store,
		poller: poller,
		config: config,
		ctx:    ctx,
		cancel: cancel,
	}
}

// Start begins background polling and cleanup
func (m *Manager) Start() {
	// Start the poller
	go m.poller.Run(m.ctx)

	// Start cleanup routine
	go m.cleanupLoop()
}

// Shutdown gracefully stops background operations
func (m *Manager) Shutdown() {
	m.cancel()
}

// cleanupLoop periodically removes expired tasks
func (m *Manager) cleanupLoop() {
	ticker := time.NewTicker(m.config.CleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.cleanOnce()
		}
	}
}

// TaskOption customises a task at creation.
type TaskOption func(*Task)

// WithAppHealthCheck makes a job task verify the app after the job succeeds:
// the task stays "working" until app.query reports the app RUNNING (with no crashed or
// starting container), and fails with "job finished but app is <state>"
// if that does not happen within timeout. It also records a bounded job
// summary on the task.
func WithAppHealthCheck(appName string, timeout time.Duration) TaskOption {
	return func(t *Task) {
		t.VerifyApp = appName
		t.VerifyTimeout = timeout
	}
}

// WithExpectedMethod sets the job method the tool's start call creates,
// so identity checks use the same source as the write plan.
func WithExpectedMethod(method string) TaskOption {
	return func(t *Task) {
		t.expectedMethod = method
	}
}

// WithJobOutcome makes a job task report what outcome derives from the
// finished job row as its status message and result, for jobs whose
// success alone does not say what happened (a replication that had
// nothing to send still succeeds).
func WithJobOutcome(outcome func(job map[string]interface{}) (message string, result interface{})) TaskOption {
	return func(t *Task) {
		t.outcome = outcome
	}
}

// WithJobVerify runs fn once the job reaches SUCCESS, allowing a post-job
// check to either complete the task with a custom message and result or
// fail it (for example when an uploaded file's size does not match).
func WithJobVerify(fn func(ctx context.Context, job map[string]interface{}) (status TaskStatus, message string, result interface{})) TaskOption {
	return func(t *Task) {
		t.verifyJob = fn
	}
}

// PollNow polls every active task once, outside the background schedule.
func (m *Manager) PollNow() {
	m.poller.pollAllTasks(m.ctx)
}

// cleanOnce runs one cleanup pass. A panic is logged to stderr and the next
// tick tries again, so the loop never dies silently.
func (m *Manager) cleanOnce() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("task cleanup panicked: %s\n%s", safego.Describe(r), debug.Stack())
		}
	}()
	if m.cleanExpired != nil {
		m.cleanExpired()
		return
	}
	m.store.CleanExpired()
}

// CreateJobTask creates a task for a job-based operation. It reads the job
// once to record its identity (method and start time) and the client's
// session generation, so that the poller can tell the job apart from a later
// job that reuses its id after a middleware restart.
func (m *Manager) CreateJobTask(ctx context.Context, toolName string, args map[string]interface{}, jobID int, ttl time.Duration, opts ...TaskOption) (*Task, error) {
	task := &Task{
		TaskID:        uuid.New().String(),
		Status:        TaskStatusWorking,
		CreatedAt:     time.Now(),
		LastUpdatedAt: time.Now(),
		TTL:           int64(ttl.Seconds()),
		PollInterval:  int64(m.config.PollInterval.Seconds()),
		OperationType: OperationTypeJob,
		JobID:         &jobID,
		ToolName:      toolName,
		Arguments:     args,
	}

	for _, opt := range opts {
		opt(task)
	}

	if m.client != nil {
		m.poller.recordIdentity(ctx, task)
	}

	if err := m.store.Add(task); err != nil {
		return nil, fmt.Errorf("failed to store task: %w", err)
	}

	return task, nil
}

// CreateLocalTask creates a working task for an operation whose first part
// runs in this server (a download, say) before it starts a TrueNAS job. The
// poller leaves it alone until AttachJob gives it the job; until then the
// caller reports progress with SetLocalMessage and ends it with FailLocal.
// ttl bounds the whole operation, the local part included.
func (m *Manager) CreateLocalTask(toolName string, args map[string]interface{}, ttl time.Duration, message string, opts ...TaskOption) (*Task, error) {
	task := &Task{
		TaskID:        uuid.New().String(),
		Status:        TaskStatusWorking,
		StatusMessage: message,
		CreatedAt:     time.Now(),
		LastUpdatedAt: time.Now(),
		TTL:           int64(ttl.Seconds()),
		PollInterval:  int64(m.config.PollInterval.Seconds()),
		OperationType: OperationTypeJob,
		ToolName:      toolName,
		Arguments:     args,
	}
	for _, opt := range opts {
		opt(task)
	}
	if err := m.store.Add(task); err != nil {
		return nil, fmt.Errorf("failed to store task: %w", err)
	}
	return task.clone(), nil
}

// errJobAttached refuses a local update to a task that already tracks a job.
var errJobAttached = fmt.Errorf("task already tracks a TrueNAS job")

// localTask returns the stored copy of a task created by CreateLocalTask
// that has no job yet.
func (m *Manager) localTask(taskID string) (*Task, error) {
	task, err := m.store.Get(taskID)
	if err != nil {
		return nil, err
	}
	if task.Status.Terminal() {
		return nil, ErrTaskFinished
	}
	if task.JobID != nil {
		return nil, errJobAttached
	}
	return task, nil
}

// SetLocalMessage sets the status message of a local task that has no job
// yet.
func (m *Manager) SetLocalMessage(taskID, message string) error {
	task, err := m.localTask(taskID)
	if err != nil {
		return err
	}
	if task.StatusMessage == message {
		return nil
	}
	task.StatusMessage = message
	return m.store.Update(task)
}

// FailLocal ends a local task that has no job yet as failed with message.
func (m *Manager) FailLocal(taskID, message string) error {
	task, err := m.localTask(taskID)
	if err != nil {
		return err
	}
	task.Status = TaskStatusFailed
	task.StatusMessage = message
	log.Printf("task %s (%s): %s", task.TaskID, task.ToolName, message)
	return m.store.Update(task)
}

// AttachJob hands a local task over to the poller, which tracks jobID from
// now on as it does for CreateJobTask. opts are applied first.
func (m *Manager) AttachJob(ctx context.Context, taskID string, jobID int, message string, opts ...TaskOption) error {
	task, err := m.localTask(taskID)
	if err != nil {
		return err
	}
	for _, opt := range opts {
		opt(task)
	}
	task.JobID = &jobID
	task.StatusMessage = message
	if m.client != nil {
		m.poller.recordIdentity(ctx, task)
	}
	return m.store.Update(task)
}

// Get retrieves a task by ID
func (m *Manager) Get(taskID string) (*Task, error) {
	return m.store.Get(taskID)
}

// GetFresh retrieves a task by ID, refreshing a non-terminal job task from
// TrueNAS first so callers see the current job state instead of waiting for
// the next background poll interval.
func (m *Manager) GetFresh(ctx context.Context, taskID string) (*Task, error) {
	task, err := m.store.Get(taskID)
	if err != nil {
		return nil, err
	}
	if !task.Status.Terminal() && task.OperationType == OperationTypeJob && task.JobID != nil && m.client != nil {
		m.poller.refreshOne(ctx, task)
		if fresh, err := m.store.Get(taskID); err == nil {
			return fresh, nil
		}
	}
	return task, nil
}

// List returns tasks with pagination
func (m *Manager) List(cursor string, limit int) ([]*Task, string, error) {
	return m.store.List(cursor, limit)
}
