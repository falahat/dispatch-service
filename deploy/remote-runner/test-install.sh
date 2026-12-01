#!/usr/bin/env bash
# Functional unit rendering only; this fixture starts no services or containers.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
export HOME=$temporary/home
mkdir -p "$HOME" "$temporary/bin"
export PATH=$temporary/bin:$PATH
# The renderer's host identity is controlled; the surrounding test container may
# use UID 0 inside its rootless user namespace.
cat >"$temporary/bin/id" <<'SH'
#!/bin/sh
test "$1" = -u
printf '1000\n'
SH
cat >"$temporary/bin/podman" <<'SH'
#!/bin/sh
case "$1" in
  info) printf 'true\n';;
  image) printf 'sha256:%064d\n' 1;;
  secret)
    test -p /dev/stdin || exit 125
    cat >/dev/null;;
  run)
    case " $* " in
      *' keygen '*) printf '%064d\n' 0;;
      *' seal '*) cat >/dev/null;;
      *) exit 92;;
    esac;;
  *) exit 91;;
esac
SH
cat >"$temporary/bin/systemctl" <<'SH'
#!/bin/sh
case "$2" in
  is-active) exit 3;;
  daemon-reload) exit 0;;
  enable) echo "$4" >>"$HOME/started"; rm -f "$HOME/$4.inactive";;
  start) echo "$3" >>"$HOME/started"; rm -f "$HOME/$3.inactive";;
  show)
    # A stopping unit reads active once more, then inactive.
    if test -e "$HOME/$3.stopping"; then mv "$HOME/$3.stopping" "$HOME/$3.inactive"; echo ActiveState=active
    elif test -e "$HOME/$3.inactive"; then echo ActiveState=inactive; else echo ActiveState=active; fi
    echo Result=success;;
  *) exit 91;;
esac
SH
cat >"$temporary/bin/tailworker" <<'SH'
#!/bin/sh
case "$1" in
  resolve) printf '{"host":"local"}\n';;
  image) echo "$*" >>"$HOME/images";;
  *) exit 91;;
esac
SH
chmod 700 "$temporary/bin/"*
cat >"$temporary/runner.env" <<'ENV'
NAME=first
RUNNER_IMAGE=runner:reviewed
COMPUTE_IMAGE=compute:reviewed
PLANE_ADDR=app-plane
LANES=embed
GPU=0
MODEL_EGRESS=0
MEMORY=4g
CPUS=2
ENV
bash "$here/install.sh" --env "$temporary/runner.env" --machine owned
units=$HOME/.config/containers/systemd
grep -Fx 'UserNS=keep-id:uid=1000,gid=1000' "$units/first-runner.container"
grep -Fx 'Volume=first-work.volume:/work:U' "$units/first-runner.container"
grep -Fx 'Volume=first-work.volume:/work:U' "$units/first-compute.container"
grep -Fx 'Environment=DISPATCHER_ADDR=app-plane:7443' "$units/first-runner.container"
grep -Fx 'Internal=true' "$units/first-invoke.network"
grep -Fx "Image=sha256:$(printf '%064d' 1)" "$units/first-compute.container"
grep -Fx 'PodmanArgs=--memory=4g --memory-swap=4g --cpus=2 --pids-limit=8192' "$units/first-compute.container"
test ! -e "$units/first-model.network"
test ! -e "$units/first-smokescreen.container"
sed 's/NAME=first/NAME=second/' "$temporary/runner.env" >"$temporary/second.env"
bash "$here/install.sh" --env "$temporary/second.env" --machine owned
cp "$units/second-runner.container" "$temporary/second.saved"
sed -i 's/GPU=0/GPU=1/; s/MODEL_EGRESS=0/MODEL_EGRESS=1/' "$temporary/runner.env"
printf '%s\n' 'SMOKESCREEN_IMAGE=proxy:reviewed' 'MODEL_SUBNET=172.30.0.0/24' \
    'COMPUTE_ENV="PUBLIC_SETTING=value"' 'COMPUTE_ARGS="--public value"' \
    'COMPUTE_SECRETS="first-provider,target=provider"' >>"$temporary/runner.env"
printf 'fixture-only\n' >"$temporary/provider"; chmod 600 "$temporary/provider"
bash "$here/install.sh" --env "$temporary/runner.env" --machine owned --secret provider "$temporary/provider"
grep -Fx 'AddDevice=nvidia.com/gpu=all' "$units/first-compute.container"
grep -Fx 'ReadOnly=true' "$units/first-compute.container"
grep -Fx 'Tmpfs=/run:rw,nosuid,nodev,noexec,mode=0755' "$units/first-compute.container"
grep -Fx 'Volume=/var/lib/tailworker/locks:/var/lib/tailworker/locks:ro' "$units/first-compute.container"
grep -Fx 'Environment=SMOKESCREEN_ROLE_NETS=172.30.0.0/24=model' "$units/first-smokescreen.container"
# Quadlet applies [Install] when it generates units, so compute starts its guard at boot.
# Units only want each other and restart on failure: a requirement would fail its
# dependents for good when a unit fails at boot. Nothing is part of compute: a
# compute may exit after every response (INVOKE.md), and its runner must outlive it.
sed -n '/^\[Unit\]$/,/^$/p' "$units/first-smokescreen.container" | grep -Fx 'Before=first-compute.service'
sed -n '/^\[Install\]$/,/^$/p' "$units/first-smokescreen.container" | grep -Fx 'WantedBy=first-compute.service'
for dependency in Wants After; do
    sed -n '/^\[Unit\]$/,/^$/p' "$units/first-runner.container" | grep -Fx "$dependency=first-compute.service"
done
for role in runner smokescreen; do
    sed -n '/^\[Service\]$/,/^$/p' "$units/first-$role.container" | grep -Fx 'Restart=on-failure'
done
# A compute may exit 0 after each response for a fresh process (INVOKE.md).
sed -n '/^\[Service\]$/,/^$/p' "$units/first-compute.container" | grep -Fx 'Restart=always'
if grep -E '^(Requires|RequiredBy|BindsTo|PartOf)=' "$units"/first-*.container; then exit 1; fi
grep -Fx 'Exec="--public" "value"' "$units/first-compute.container"
# Podman's default secret mount is root-owned 0444; the kit mounts each for compute's user alone.
grep -Fx 'Secret=first-provider,target=provider,type=mount,uid=1000,gid=1000,mode=0400' "$units/first-compute.container"
test "$(grep -c '^Secret=' "$units/first-compute.container")" = 1
for secrets in first-provider,mode=0444 first-provider,uid=0 first-provider,type=env \
    first-provider,target=provider,mode=0444 First-provider first-provider,target=provider,; do
    sed '/^COMPUTE_SECRETS=/d' "$temporary/runner.env" >"$temporary/secrets.env"
    printf 'COMPUTE_SECRETS="%s"\n' "$secrets" >>"$temporary/secrets.env"
    if bash "$here/install.sh" --env "$temporary/secrets.env" --machine owned --secret provider "$temporary/provider"; then exit 1; fi
done
grep -Fx 'Internal=true' "$units/first-model.network"
test -f "$HOME/.config/plane-runners/first/smokescreen/allowlist.yaml"
test -f "$HOME/.config/plane-runners/first/smokescreen/config.yaml"
for role in model llm; do
    sed "/^EGRESS_ROLE=/d" "$temporary/runner.env" >"$temporary/role.env"
    test "$role" = model || printf 'EGRESS_ROLE=%s
' "$role" >>"$temporary/role.env"
    bash "$here/install.sh" --env "$temporary/role.env" --machine owned --secret provider "$temporary/provider"
    grep -Fx "Environment=SMOKESCREEN_ROLE_NETS=172.30.0.0/24=$role" "$units/first-smokescreen.container"
done
for role in ingest default Model llm,model '' ' llm'; do
    printf 'EGRESS_ROLE="%s"
' "$role" | cat "$temporary/runner.env" - >"$temporary/role.env"
    if bash "$here/install.sh" --env "$temporary/role.env" --machine owned --secret provider "$temporary/provider"; then exit 1; fi
done
bash "$here/install.sh" --env "$temporary/runner.env" --machine owned --secret provider "$temporary/provider"
cmp "$temporary/second.saved" "$units/second-runner.container"
bash "$here/enroll.sh" --name first --machine owned --signer 'printf signed-fixture' --lanes embed --note fixture
test "$(<"$HOME/started")" = first-runner.service
sed -i 's/GPU=1/GPU=0/; s/MODEL_EGRESS=1/MODEL_EGRESS=0/' "$temporary/runner.env"
bash "$here/install.sh" --env "$temporary/runner.env" --machine owned
test ! -e "$units/first-smokescreen.container"
test ! -e "$units/first-model.network"
cmp "$temporary/second.saved" "$units/second-runner.container"
cat >"$temporary/runner" <<'SH'
#!/bin/sh
case "$1" in
  keygen)
    test ! -e "$3"
    python3 - "$3" <<'PY'
import hashlib, json, pathlib, sys
path = pathlib.Path(sys.argv[1])
public = hashlib.sha256(str(path).encode()).hexdigest()
path.write_text(json.dumps(dict(pubkey_hex=public, seed_b64='fixture-only')))
path.chmod(0o600)
print(public)
PY
    ;;
  seal)
    test -f "$3"; cat >/dev/null
    python3 - "$3" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1]); value = json.loads(path.read_text())
value['biscuit'] = 'signed-fixture'; path.write_text(json.dumps(value))
PY
    ;;
  *) exit 92;;
esac
SH
chmod 700 "$temporary/runner"
cat >"$temporary/command.env" <<'ENV'
NAME=command
DISPATCHER_ADDR=100.64.0.1:7443
CAS_URL=http://100.64.0.1:8443
LANES=build
RUNNER_NODE=worker
WORK_ROOT=/work/jobs
COMMAND='/usr/bin/python3 /work/executor.py'
COUNT=2
NO_DEADLINE=1
GPU_QUEUED=1
GPUS=all
GPU_LOCK=/var/lib/tailworker/locks/gpu
ROOTS=runs=/work/runs,trees=/work/trees
ENV
bash "$here/install.sh" --env "$temporary/command.env" --machine owned --runner "$temporary/runner"
unit=$HOME/.config/systemd/user/command-runner@.service
grep -F -- '"--no-deadline" "--gpu-queued" "--gpus"' "$unit"
grep -F -- '"--gpus" "all" "--gpu-lock" "/var/lib/tailworker/locks/gpu" "--root" "runs=/work/runs" "--root" "trees=/work/trees"' "$unit"
grep -F -- '"/usr/bin/python3" "/work/executor.py"' "$unit"
bash "$here/enroll.sh" --name command --machine owned --signer 'printf signed-fixture' --note command
grep -Fx command-runner@1.service "$HOME/started"
grep -Fx command-runner@2.service "$HOME/started"
if bash "$here/enroll.sh" --name command --machine owned --signer 'printf signed-fixture' --note duplicate; then
    echo 'existing credentials were replaced' >&2; exit 1
fi
cat >"$temporary/client.py" <<'PY'
import json, pathlib, sys, time
home = pathlib.Path.home()
operation = sys.argv[1]
with (home / 'operations').open('a') as log:
    log.write(operation + '\n')
# A drained runner hears its drain and stops. An unheard runner never does; the
# dispatcher's last contact with it stays recent for the number of fleet reads
# written in $HOME/unheard. A reconnecting runner reads offline for the number of
# fleet reads written in $HOME/reconnecting, and hears a drain sent meanwhile only
# once it is heard again.
unheard = home / 'unheard'
reconnecting = home / 'reconnecting'
online = True
if operation == 'fleet' and unheard.exists():
    reads = int(unheard.read_text())
    unheard.write_text(str(reads - 1))
    online = reads > 0
if operation == 'fleet' and reconnecting.exists():
    reads = int(reconnecting.read_text())
    online = reads == 0
    if online:
        reconnecting.unlink()
        for drained in home.glob('*.service.drained'):
            drained.rename(drained.with_suffix('.stopping'))
    else:
        reconnecting.write_text(str(reads - 1))
rows = []
for path in sorted((home / '.config/plane-runners/command/cred').glob('*.json')):
    identity = json.loads(path.read_text())['pubkey_hex']
    if operation == 'drain' and identity == sys.argv[2] and not unheard.exists():
        heard = '.drained' if reconnecting.exists() else '.stopping'
        (home / ('command-runner@' + path.stem + '.service' + heard)).touch()
    rows.append(dict(runner_id=identity, online=online, draining=False,
                     quarantined=False, last_seen_ts=time.time_ns() // 1000000))
print(json.dumps(dict(runners=rows) if operation == 'fleet' else {}))
PY
cp "$HOME/.config/plane-runners/command/cred/1.json" "$temporary/credential.saved"
client="python3 $temporary/client.py"
bash "$here/worker.sh" apply --env "$temporary/command.env" --machine owned \
    --runner "$temporary/runner" --client "$client" --signer 'exit 99' --note update >"$temporary/status.json"
cmp "$temporary/credential.saved" "$HOME/.config/plane-runners/command/cred/1.json"
grep -Fx drain "$HOME/operations"
grep -Fx resume "$HOME/operations"
bash "$here/worker.sh" status --name command --machine owned --client "$client" >"$temporary/status.json"
python3 - "$temporary/status.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1]))
assert value['ready'] and len(value['runners']) == 2
assert 'seed_b64' not in open(sys.argv[1]).read()
PY
# A runner reconnecting after the coordinator restarts reads offline until it is heard
# again: apply waits for it to hear its drain and stop, and status waits for it to be
# heard, rather than taking it for gone.
printf '6\n' >"$HOME/reconnecting"
bash "$here/worker.sh" apply --env "$temporary/command.env" --machine owned \
    --runner "$temporary/runner" --client "$client" --signer 'exit 99' --note reconnect >"$temporary/status.json"
test ! -e "$HOME/reconnecting"
printf '4\n' >"$HOME/reconnecting"
bash "$here/worker.sh" status --name command --machine owned --client "$client" >"$temporary/status.json"
test ! -e "$HOME/reconnecting"
sed 's/LANES=build/LANES=other/' "$temporary/command.env" >"$temporary/changed.env"
cp "$HOME/operations" "$temporary/operations.saved"
if bash "$here/worker.sh" apply --env "$temporary/changed.env" --machine owned \
    --runner "$temporary/runner" --client "$client" --signer 'exit 99' --note invalid; then exit 1; fi
test "$(grep -c drain "$HOME/operations")" = "$(grep -c drain "$temporary/operations.saved")"
# A runner still at its boot gate never hears its drain: once the fleet has shown
# it offline for the reconnect grace (1 s here), apply stops with the drain in
# place, replacing and resuming nothing.
printf '1\n' >"$HOME/unheard"
cp "$HOME/operations" "$temporary/operations.saved"
cp "$HOME/started" "$temporary/started.saved"
status=0
timeout 60 bash "$here/worker.sh" apply --env "$temporary/command.env" --machine owned \
    --runner "$temporary/runner" --client "$client" --signer 'exit 99' --note unheard \
    --reconnect-grace 1 2>"$temporary/unheard.err" || status=$?
test "$status" = 1
grep -F 'worker: command-runner@1.service is running, but the dispatcher has not heard from it for over 1 s' "$temporary/unheard.err"
tail -n +"$(($(wc -l <"$temporary/operations.saved") + 1))" "$HOME/operations" >"$temporary/unheard.operations"
# The drains, then fleet reads only: one while it was heard, then those of the grace.
head -n 2 "$temporary/unheard.operations" | cmp - <(printf '%s\n' drain drain)
test "$(tail -n +3 "$temporary/unheard.operations" | sort -u)" = fleet
test "$(tail -n +3 "$temporary/unheard.operations" | wc -l)" -ge 3
cmp "$temporary/started.saved" "$HOME/started"
echo 'remote-runner unit rendering: green'
