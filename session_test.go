package bydev

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 명세 2절(1.2.2) — 잠금을 보유한 채 포트를 부르지 않는다. 로거 · 난수가 State()를 읽어도 호출이 끝나야 한다. 예전에는 Start가 Random.UUID를,
// 지문 계산이 Random.UUID · Logger.Warn을 s.mu 안에서 불러 그 포트가 State()를 읽으면 멈췄다.

// stateReader는 부를 때마다 세션 상태를 읽는 로거 · 난수다.
type stateReader struct {
	session atomic.Pointer[Session]
	warns   atomic.Int32
	uuids   atomic.Int32
}

func (r *stateReader) read() {
	if s := r.session.Load(); s != nil {
		_ = s.State()
	}
}

func (r *stateReader) Debug(string, ...any) {}
func (r *stateReader) Info(string, ...any)  {}
func (r *stateReader) Warn(string, ...any) {
	r.read()
	r.warns.Add(1)
}
func (r *stateReader) Float64() float64 {
	r.read()
	return 0.5
}
func (r *stateReader) UUID() string {
	r.read()
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", r.uuids.Add(1))
}

// emptyFingerprint는 기기 식별자를 주지 못한다 — SDK가 실행 동안만 쓰는 ID로 물러난다(명세 10절).
type emptyFingerprint struct{}

func (emptyFingerprint) Read(context.Context) (string, error) { return "", nil }

// idleScheduler는 예약을 받기만 하고 돌리지 않는다 — 시작한 획득이 네트워크로 나가지 않게.
type idleScheduler struct{}

func (idleScheduler) AfterFunc(time.Duration, func()) func()      { return func() {} }
func (idleScheduler) Sleep(context.Context, time.Duration) error  { return nil }
func (idleScheduler) Wait(context.Context, <-chan struct{}) error { return nil }

func stateReadingSession(t *testing.T) (*Session, *stateReader) {
	t.Helper()
	reader := &stateReader{}
	client, err := New(Config{
		BaseURL: "http://127.0.0.1:1", ClientID: "cli_01J9M0Y6X4N3Q8ZD5R2KT7VCPW", ProductID: "prod_01J9KZ3F7W2X8YQ4N6M5R1TBCD",
		Scopes: []string{"session.write"},
		Device: &DeviceInfo{Name: "TEST-PC", Platform: "WINDOWS"},
		Ports:  Ports{Store: MemoryStore(nil), Scheduler: idleScheduler{}, Random: reader, Fingerprint: emptyFingerprint{}, Logger: reader},
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := client.Session()
	if err != nil {
		t.Fatal(err)
	}
	reader.session.Store(session)
	return session, reader
}

// within은 run이 끝나기를 기다린다 — 멈추면(교착) 시험 실패다.
func within(t *testing.T, what string, run func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		run()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: 5초 안에 끝나지 않았다 — 잠금을 보유한 채 포트를 불렀다", what)
	}
}

func TestPortsReadingStateDoNotDeadlock(t *testing.T) {
	session, reader := stateReadingSession(t)
	within(t, "Start", session.Start)
	if got := session.State().Type(); got != "Starting" {
		t.Fatalf("상태 %s, want Starting", got)
	}
	within(t, "지문 계산(물러남)", func() { session.fingerprintHash(context.Background()) })
	if got := reader.warns.Load(); got != 1 {
		t.Fatalf("warn %d번, want 1", got)
	}
}

func TestFallbackFingerprintAdoptedOnce(t *testing.T) {
	session, reader := stateReadingSession(t)
	const callers = 16
	hashes := make([]string, callers)
	gate := make(chan struct{})
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			hashes[i] = session.fingerprintHash(context.Background())
		}()
	}
	close(gate)
	within(t, "동시 지문 계산", wg.Wait)
	for i, hash := range hashes {
		if hash != hashes[0] {
			t.Fatalf("지문 %d = %s, want %s — 동시에 물러나도 ID는 하나다", i, hash, hashes[0])
		}
	}
	if got := reader.warns.Load(); got != 1 {
		t.Fatalf("warn %d번, want 1", got)
	}
}
