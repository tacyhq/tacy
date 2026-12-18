//go:build linux

package runner_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tacyhq/tacy/harness"
	"github.com/tacyhq/tacy/runner"
)

// Throwaway gate measurements (the checks before the runner shape is frozen: the old life's teardown, the restart), run by the gate's
// runsc-pertask-gate.sh beside runsc-pertask.sh. Each skips without its variables.

// TestGateTeardown: sandboxes in a row on runner-01; after each, the time agentd's side saw the runner's side close
// (Sandbox.Close returned), printed as Unix nanoseconds for the host's cgroup poller (the old life's last process gone).
func TestGateTeardown(t *testing.T) {
	n := os.Getenv("TACY_GATE_TEARDOWN")
	if n == "" {
		t.Skip("TACY_GATE_TEARDOWN=<count>: the gate's teardown measurement")
	}
	var count int
	fmt.Sscan(n, &count)
	one := perTaskSet(t, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	for i := range count {
		local, remote, err := runner.SocketPair()
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Now()
		sb, err := one.Create(ctx, "brain", remote)
		remote.Close()
		if err != nil {
			local.Close()
			t.Fatalf("sandbox %d: %v", i+1, err)
		}
		created := time.Now()
		o, err := brainTask(ctx, local)
		if err != nil || o.State != harness.OutcomeSucceeded {
			t.Fatalf("sandbox %d: task %v %v", i+1, o.State, err)
		}
		local.Close()
		c0 := time.Now()
		if err := sb.Close(); err != nil {
			t.Fatalf("sandbox %d close: %v", i+1, err)
		}
		c1 := time.Now()
		fmt.Printf("gate teardown: i=%d create_start_ns=%d create_ms=%d close_call_ns=%d closed_ns=%d close_ms=%d\n",
			i+1, t0.UnixNano(), created.Sub(t0).Milliseconds(), c0.UnixNano(), c1.UnixNano(), c1.Sub(c0).Milliseconds())
	}
}

// TestGateOOM: agentd holds a brain on runner-01 while the script makes runner-00's cgroup run out of memory; the held
// brain then runs a task (one runner's out-of-memory kill leaves the others).
func TestGateOOM(t *testing.T) {
	sync := os.Getenv("TACY_GATE_OOM_SYNC")
	if sync == "" {
		t.Skip("TACY_GATE_OOM_SYNC: the gate's out-of-memory check")
	}
	one := perTaskSet(t, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	local, remote, err := runner.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	sb, err := one.Create(ctx, "brain", remote)
	remote.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	os.WriteFile(filepath.Join(sync, "hold-oom"), nil, 0o644)
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(sync, "oomed")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no out-of-memory signal within 2 minutes")
		}
	}
	o, err := brainTask(ctx, local)
	if err != nil || o.State != harness.OutcomeSucceeded {
		t.Fatalf("runner-01's held brain after runner-00's out-of-memory kill: %v %v", o.State, err)
	}
	fmt.Println("gate oom: runner-01's held brain ran a task after runner-00's out-of-memory kill")
}
