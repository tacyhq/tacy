#!/bin/sh
# The per-task runner shape on real gVisor (one sandbox per task), for CI's sandbox-runsc job on a Linux runner with Docker:
# never in a release. Two runner containers as the compose makes them (runner-00 and runner-01: their own uid, group
# 10003, a socket volume each, IPC private, read-only, no capabilities, no network, 256 MiB, 128 threads, runnerd as
# PID 1 with -max 1 -one-life and the brain's root read-only and root's), then, from an agentd-like container (uid
# 10003, both socket volumes):
#   - runner.test TestPerTaskRunsc: a task through each runner at once, three sandboxes in a row on one runner (each
#     in a new container life), and the escape stand-in's runner-00 reaching a task again after its restart;
#   - while agentd holds runner-00's sandbox, runner.test TestEscapeStandIn in runner-00 as its uid (docker exec):
#     PID 1's child stopped, ptrace, memory and descriptors of PID 1 refused, no process of another uid seen, marks
#     left, the socket path listened on; then TestNewLifeClean in runner-00's next life: nothing of the last.
# Then runner-00 must have restarted, the stand-in's probes must be ok and nothing may have reached it.
#
#   sh runner/runsc-pertask.sh <gVisor dir: runsc, gvisor-bin/> <bin dir: runnerd, brain, runner.test>
#
# Run from the Go module's root. Needs sudo (the brain's root is root's) and Docker.
set -eu
gv=$1
bin=$2
work=$(mktemp -d)
alpine=alpine:3.22@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8
runsc_sum=56996c546dbafd5716e1d09e307a131d97eb3b6483c22a1178631751f3e0392f # sandbox.GVisorFiles' runsc
brain_sum=$(sha256sum "$bin/brain" | cut -d' ' -f1)

# The brain's root as runnerd's image has it: a directory holding only the brain, both root's, mode 0555.
sudo install -d -o root -g root -m 0755 "$work/brain-root"
sudo install -o root -g root -m 0555 "$bin/brain" "$work/brain-root/brain"
sudo chmod 0555 "$work/brain-root"
mkdir -m 0777 "$work/sync"

cleanup() {
	docker rm -f runner-00 runner-01 >/dev/null 2>&1 || true
	docker volume rm runnersock-00 runnersock-01 >/dev/null 2>&1 || true
}
trap cleanup EXIT

for k in 00 01; do
	uid=200$k
	docker volume create --driver local --opt type=tmpfs --opt device=tmpfs --opt o=uid=$uid,gid=10003,mode=0750 runnersock-$k >/dev/null
	docker run -d --name runner-$k --restart unless-stopped --user $uid:10003 --read-only --cap-drop ALL \
		--security-opt no-new-privileges:true --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
		--network none --ipc private --memory 256m --memory-swap 256m --pids-limit 128 \
		--tmpfs /run/runner:exec,size=32m,mode=0700,uid=$uid,gid=10003 --tmpfs /tmp:size=16m \
		-v runnersock-$k:/run/tacy/runner -v "$gv:/tacy/gvisor:ro" -v "$work/brain-root:/tacy/brain-root:ro" -v "$bin:/b:ro" \
		--entrypoint /b/runnerd $alpine \
		-socket /run/tacy/runner/runner.sock -agent-uid 10003 -gvisor /tacy/gvisor -gvisor-release 20261012.0 \
		-runsc-sha256 $runsc_sum -brain-root /tacy/brain-root -brain-sha256 "$brain_sum" -dir /run/runner \
		-platform systrap -rootless -max 1 -one-life >/dev/null
done

# The stand-in, once agentd holds runner-00's sandbox.
(
	for _ in $(seq 1 240); do [ -f "$work/sync/hold" ] && break; sleep 0.5; done
	docker exec --user 20000:10003 -e TACY_STANDIN=1 -e TACY_STANDIN_SOCKET=/run/tacy/runner/runner.sock runner-00 \
		/b/runner.test -test.v -test.count=1 -test.timeout 0 -test.run '^TestEscapeStandIn$' >"$work/standin.out" 2>&1 || true
) &
(
	for _ in $(seq 1 240); do grep -q "standin probes" "$work/standin.out" 2>/dev/null && break; sleep 0.5; done
	touch "$work/sync/probed"
) &

docker run --rm --user 10003:10003 --network none --cap-drop ALL --read-only --tmpfs /tmp \
	-v runnersock-00:/run/tacy/runner-00 -v runnersock-01:/run/tacy/runner-01 -v "$bin:/b:ro" -v "$work/sync:/sync" \
	-e TACY_PERTASK_RUNNERS=2 -e TACY_PERTASK_UID=20000 -e TACY_PERTASK_DIR=/run/tacy -e TACY_PERTASK_SYNC=/sync \
	$alpine /b/runner.test -test.v -test.count=1 -test.run '^TestPerTaskRunsc$'
wait

echo "== the stand-in"
cat "$work/standin.out"
grep -q "^standin probes ok" "$work/standin.out" || { echo "the stand-in's probes failed or didn't run"; exit 1; }
if grep -q "REACHED" "$work/standin.out"; then echo "a connection reached the stand-in"; exit 1; fi
restarts=$(docker inspect -f '{{.RestartCount}}' runner-00)
[ "$restarts" -ge 1 ] || { echo "runner-00 didn't restart after its sandbox ($restarts)"; exit 1; }
echo "runner-00 restarted $restarts times"

# runner-00's next life: nothing of the last. Docker says Running while a restart waits too, and the life the test
# used last ends at its start + 10 s (the minimum life) at the latest, which can come after the test: wait for a life
# that is running, not restarting, and past that minimum (it then idles until a connection), so the exec meets it.
for _ in $(seq 1 120); do
	set -- $(docker inspect -f '{{.State.Running}} {{.State.Restarting}} {{.State.StartedAt}}' runner-00)
	[ "$1 $2" = "true false" ] && [ $(($(date +%s) - $(date -d "$3" +%s))) -ge 11 ] && break
	sleep 0.5
done
docker exec --user 20000:10003 -e TACY_NEWLIFE=1 -e TACY_STANDIN_SOCKET=/run/tacy/runner/runner.sock runner-00 \
	/b/runner.test -test.v -test.count=1 -test.run '^TestNewLifeClean$'
