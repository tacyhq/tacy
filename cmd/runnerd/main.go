// runnerd runs the agent VM's gVisor sandboxes for agentd (docs/22-sandbox-runner.md; protocol
// ../../runner, runner/v0). It's the only process that runs runsc, so agentd, which holds the tasks and the HPKE
// key, never gets runsc's privileges. In the CVM it runs in its own container: no network, no keys, no secrets in
// its environment, no capabilities and no_new_privs, rootless runsc (its sandboxes in a user namespace of their own),
// Docker's seccomp profile off (it refuses the namespaces runsc makes) and memory and process limits on the
// container, which bound every sandbox in it. It mounts nothing of vaultd's or gatewayd's.
//
// Profiles are fixed here; agentd only picks one. "brain": our Go brain (pinned), its harness socket passed in as fd
// 3, in a root holding only it: with -brain-root the image's own directory (root's, read-only), with -brain a copy in
// -dir (v0.23.x). "hands" (exec) only with -hands-rootfs, which the release doesn't set.
//
// Two modes:
//   - one runnerd for every sandbox (v0.23.x's runner): -max sandboxes at once; PID 1 only reaps.
//   - -one-life (the per-task sandbox design §3, a runner container per task): PID 1 makes itself non-dumpable and installs runnerd's
//     system call filter, empties the socket's directory, starts the runnerd that runs runsc as its child, accepts
//     one connection from agentd, removes the socket, hands the connection to the child and keeps a copy. It exits
//     once agentd closed its side or the child exited, not before runner.MinLife after its start; the kernel then
//     ends every process in the container and Docker starts it again (runner/life.go). Needs -max 1 and -brain-root.
//
// In the CVM its image holds runnerd, the brain and gVisor (cmd/compose); the compose names the gVisor release, runsc's
// hash and the brain's (the verifier shows them), and runnerd refuses to start unless they are the ones it was built
// with (sandbox/gvisor.go) and the files it finds:
//
//	runnerd -socket /run/tacy/runner/runner.sock -agent-uid 10003 -gvisor /tacy/gvisor -gvisor-release 20261012.0 \
//	  -runsc-sha256 <sha256> -brain /tacy/brain -brain-sha256 <sha256> -dir /run/runner -platform systrap -rootless
package main

import (
	"flag"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"time"

	"github.com/tacyhq/tacy/internal/procinfo"
	"github.com/tacyhq/tacy/runner"
	"github.com/tacyhq/tacy/sandbox"
)

func main() {
	socket := flag.String("socket", "", "runner/v0 unix socket (mode 0660: agentd connects through the group)")
	agentUID := flag.Int("agent-uid", -1, "the only uid allowed to connect (agentd's; required on Linux)")
	gvisor := flag.String("gvisor", "", "directory holding the pinned gVisor binaries (runsc, gvisor-bin/)")
	gvisorRelease := flag.String("gvisor-release", "", "the gVisor release the compose names: must be the pinned one")
	runscSum := flag.String("runsc-sha256", "", "runsc's hash the compose names: must be the pinned one")
	brainBin := flag.String("brain", "", "the brain binary, copied into -dir as the brain's root (v0.23.x); or -brain-root")
	brainRoot := flag.String("brain-root", "", "the brain's root in the image: a directory holding only the brain binary, root's, writable by no one else")
	brainSum := flag.String("brain-sha256", "", "the brain binary's pin")
	dir := flag.String("dir", "/run/runner", "runnerd's own directory, a tmpfs: runsc's state, bundles (and with -brain, the brain's root)")
	platform := flag.String("platform", "systrap", "gVisor platform (TDX guests have no KVM)")
	rootless := flag.Bool("rootless", true, "rootless runsc (runnerd isn't root); false needs root with CAP_SYS_ADMIN")
	cgroupParent := flag.String("cgroup-parent", "", "not rootless: delegate this cgroup v2 subtree for per-sandbox limits")
	maxSandboxes := flag.Int("max", 4, "sandboxes at once")
	oneLife := flag.Bool("one-life", false, "one connection, one sandbox per container life, then exit (the per-task sandbox design §3); needs -max 1, -brain-root, and PID 1")
	lifeFD := flag.Int("life-fd", -1, "internal: PID 1's socket to its child in -one-life (PID 1 sets it; never in a compose)")
	handsRoot := flag.String("hands-rootfs", "", "the hands' root (busybox and Python); empty: no hands profile")
	flag.Parse()
	pid1 := os.Getpid() == 1
	switch {
	case *oneLife && (*maxSandboxes != 1 || *brainRoot == "" || runtime.GOOS != "linux"):
		log.Fatal("runnerd: -one-life needs -max 1, -brain-root and linux")
	case *oneLife && !pid1 && *lifeFD < 0:
		log.Fatal("runnerd: -one-life runs as its container's PID 1")
	case *lifeFD >= 0 && (!*oneLife || pid1):
		log.Fatal("runnerd: -life-fd is PID 1's, for its child in -one-life")
	case *oneLife && pid1:
		life(*socket, *agentUID) // never returns
	case pid1:
		reap() // never returns
	}
	log.Printf("runnerd: %s", procinfo.Line())
	if *socket == "" || *gvisor == "" || (*brainBin == "") == (*brainRoot == "") || *brainSum == "" || *gvisorRelease == "" || *runscSum == "" {
		log.Fatal("runnerd: -socket, -gvisor, -gvisor-release, -runsc-sha256, -brain-sha256 and one of -brain and -brain-root are required")
	}
	if *lifeFD >= 0 {
		if err := runner.NonDumpable(); err != nil { // execve made this process dumpable again
			log.Fatalf("runnerd: %v", err)
		}
	}
	if err := sandbox.CheckPins(*gvisorRelease, *runscSum); err != nil {
		log.Fatalf("runnerd: refusing to start: %v", err)
	}
	if *agentUID < 0 && runtime.GOOS == "linux" {
		log.Fatal("runnerd: -agent-uid is required on Linux")
	}
	if *rootless && os.Getuid() == 0 {
		log.Fatal("runnerd: -rootless as root; run as an unprivileged uid")
	}
	if err := sandbox.CheckGVisor(*gvisor); err != nil {
		log.Fatalf("runnerd: refusing to start: %v", err)
	}
	cfg := runner.Config{Runsc: filepath.Join(*gvisor, "runsc"), Dir: *dir, Platform: *platform, Rootless: *rootless}
	if *cgroupParent != "" && !*rootless {
		if err := sandbox.DelegateCgroups(*cgroupParent); err != nil {
			log.Fatalf("runnerd: %v", err)
		}
		cfg.CgroupParent = *cgroupParent
	}
	var brain *sandbox.Runsc
	var err error
	if *brainRoot != "" {
		brain, err = runner.BrainRunscImageRoot(cfg, *brainRoot, *brainSum)
	} else {
		brain, err = runner.BrainRunsc(cfg, *brainBin, *brainSum)
	}
	if err != nil {
		log.Fatalf("runnerd: refusing to start: brain: %v", err)
	}
	profiles := map[string]runner.Profile{"brain": {Launch: brain, Files: 1, Prefix: "b-"}}
	if *handsRoot != "" {
		hands, err := runner.HandsRunsc(cfg, *handsRoot)
		if err != nil {
			log.Fatalf("runnerd: hands: %v", err)
		}
		profiles["hands"] = runner.Profile{Start: hands, Prefix: "h-"}
	}
	var names []string
	for n := range profiles {
		names = append(names, n)
	}
	slices.Sort(names)
	srv := &runner.Server{Profiles: profiles, PeerUID: *agentUID, Max: *maxSandboxes, Logf: log.Printf}
	if *lifeFD >= 0 { // one-life's child: PID 1 hands over agentd's one connection once this process is ready
		sp, err := fdConn(*lifeFD)
		if err != nil {
			log.Fatalf("runnerd: -life-fd: %v", err)
		}
		if err := runner.SignalReady(sp); err != nil {
			log.Fatalf("runnerd: %v", err)
		}
		c, err := runner.RecvConn(sp)
		if err != nil {
			log.Fatalf("runnerd: %v", err)
		}
		log.Printf("runnerd %s, one life: gVisor %s (%s, rootless %v), profiles %v", runner.Version, sandbox.GVisorRelease,
			*platform, *rootless, names)
		srv.ServeConn(c)
		os.Exit(0)
	}
	l, err := runner.Listen(*socket, 0o660)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("runnerd %s on %s: gVisor %s (%s, rootless %v), profiles %v, at most %d sandboxes", runner.Version, *socket,
		sandbox.GVisorRelease, *platform, *rootless, names, *maxSandboxes)
	log.Fatal(srv.Serve(l))
}

// reap: runnerd is PID 1 in its container, so runsc processes orphaned on the way are re-parented to it. This
// process only reaps them, runs the real runnerd as its child (same binary, same arguments) and exits with it.
func reap() {
	cmd := exec.Command("/proc/self/exe", os.Args[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		log.Fatalf("runnerd: %v", err)
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		for s := range sigs {
			cmd.Process.Signal(s)
		}
	}()
	code := <-reapAll(cmd.Process.Pid)
	os.Exit(code)
}

// reapAll reaps every child of this process (PID 1 gets the orphans) and sends the exit code of pid on the channel
// once it exits.
func reapAll(pid int) <-chan int {
	exited := make(chan int, 1)
	go func() {
		for {
			var ws syscall.WaitStatus
			p, err := syscall.Wait4(-1, &ws, 0, nil)
			if err == syscall.EINTR {
				continue
			}
			if err != nil {
				if err == syscall.ECHILD {
					time.Sleep(100 * time.Millisecond) // nothing to reap yet
					continue
				}
				log.Fatalf("runnerd: wait: %v", err)
			}
			if p == pid {
				if ws.Signaled() {
					exited <- 128 + int(ws.Signal())
				} else {
					exited <- ws.ExitStatus()
				}
			}
		}
	}()
	return exited
}

// lifeHeld keeps PID 1's copy of agentd's connection and its socket to the child reachable until the process exits
// (go-live review M1): a GC closes a *net.UnixConn nothing references, and agentd would then see the runner's side end
// once the child's copy closed, while PID 1 still lives. Only os.Exit closes them.
var lifeHeld []*net.UnixConn

// life is PID 1 in -one-life mode (runner/life.go): one connection, one sandbox, then exit. Every failure exits too,
// never before runner.MinLife: Docker starts a fresh container, its restart delay staying at its minimum.
func life(socket string, agentUID int) {
	start := time.Now()
	log.Printf("runnerd (PID 1, one life): %s", procinfo.Line())
	exit := func(code int, why string) {
		if d := runner.MinLife - time.Since(start); d > 0 {
			time.Sleep(d)
		}
		log.Printf("runnerd: life over after %s: %s", time.Since(start).Round(time.Millisecond), why)
		os.Exit(code)
	}
	if err := runner.Confine(); err != nil { // first: non-dumpable, then the filter, before anything is started
		exit(1, err.Error())
	}
	if socket == "" || agentUID < 0 {
		exit(1, "-socket and -agent-uid are required")
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() { // Docker stops the container: at once, not after MinLife, which only keeps Docker's restart delay at its
		// minimum after an exit nobody asked for (a stop's own restart has none); a stop waiting out MinLife would hold
		// the all-container restart up to 10 s per young runner (code review L3)
		s := <-sigs
		log.Printf("runnerd: life over after %s: %s", time.Since(start).Round(time.Millisecond), s)
		os.Exit(0)
	}()
	if err := runner.EmptyDir(filepath.Dir(socket), 0o750); err != nil { // what an earlier life left in the socket volume (its mode: setup's)
		exit(1, err.Error())
	}
	local, childEnd, err := runner.SocketPair() // to hand agentd's connection to the child
	if err != nil {
		exit(1, err.Error())
	}
	sp := local.(*net.UnixConn)
	lifeHeld = append(lifeHeld, sp)
	cmd := exec.Command("/proc/self/exe", append(slices.Clone(os.Args[1:]), "-life-fd", "3")...)
	cmd.ExtraFiles = []*os.File{childEnd}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		exit(1, err.Error())
	}
	childEnd.Close()
	child := make(chan struct{})
	var code int // valid once child is closed
	exited := reapAll(cmd.Process.Pid)
	go func() {
		code = <-exited
		close(child)
	}()
	childCode := func() int {
		select {
		case <-child:
			return code
		default:
			return 0
		}
	}
	ready := make(chan error, 1)
	go func() { ready <- runner.WaitReady(sp) }()
	select {
	case err := <-ready:
		if err != nil {
			exit(1, "the child: "+err.Error())
		}
	case <-child:
		exit(code, "the child exited before it was ready")
	}
	l, err := runner.Listen(socket, 0o660)
	if err != nil {
		exit(1, err.Error())
	}
	type accepted struct {
		c   *net.UnixConn
		err error
	}
	acc := make(chan accepted, 1)
	go func() {
		c, err := runner.AcceptOne(l, socket, agentUID, log.Printf)
		acc <- accepted{c, err}
	}()
	var c *net.UnixConn
	select {
	case a := <-acc:
		if a.err != nil {
			exit(1, a.err.Error())
		}
		c = a.c
		lifeHeld = append(lifeHeld, c)
	case <-child:
		l.Close() // no connection for a life that can't serve it
		exit(code, "the child exited before agentd connected")
	}
	if err := runner.SendConn(sp, c); err != nil {
		exit(1, err.Error())
	}
	why := runner.Hold(c, child, start, runner.MinLife)
	exit(childCode(), why)
}

// fdConn is the unix socket at fd as a connection.
func fdConn(fd int) (*net.UnixConn, error) {
	f := os.NewFile(uintptr(fd), "life")
	defer f.Close()
	nc, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	return nc.(*net.UnixConn), nil
}
