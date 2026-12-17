#!/usr/bin/env python3
"""Chaos drill for the dev fleet in the kind cluster. While containers log
numbered lines, it does to the nodes and pods what production does to them.
Then it compares what reached Elasticsearch with what was written.

    python3 tools/perf/drills/chaos/chaos.py all --minutes 30 [--seed N]
    python3 tools/perf/drills/chaos/chaos.py setup | run | finish | check | teardown

It runs on the workstation and drives kubectl (context kind-logagent) and
podman (the kind nodes are podman containers). workload.yaml routes the chaos
namespace to the sinks `es` and `loki`. The agents' ConfigMap must define
both, with `es` as an elasticsearch sink with index "logs-k8s-%{namespace}".
setup exits if no line arrives there. The drill writes everything it does and
observes to tools/perf/data/chaos/<stamp>/ (--out sets another directory):
events.jsonl, with one line per action for its start and its end, and
report.json from the check. --only a_node_kill,a_agent_kill limits the
actions. --no-cluster-restart skips the restart of every node. finish stops
the writing but keeps the containers, so that the check can read their log
files on the nodes. teardown removes them.

The drill picks actions at random, one every 10-40 s, at most three at a time
and never two on one node (gen.pl and workload.yaml describe the containers):
  agent     SIGKILL; delete the pod (SIGTERM); SIGSTOP for 10-40 s (the
            liveness probe may kill it); a rollout of the whole DaemonSet;
            drop all network traffic of the agent's pod for 20-60 s;
            no agent on the node for 4-5 min (three rotations of a fast pod),
            or for about 8 min, which is longer than the kubelet keeps a
            rotated file
  node      graceful reboot (podman stop/start); hard kill (podman kill);
            power loss (freeze the agent and containerd, cut off the tail of
            every drill log that was only in the page cache, then hard kill);
            restart the kubelet; restart containerd
  cluster   stop the apiserver's node for 30-60 s; stop and start every node
            (once, in the middle of the run)
  services  scale Elasticsearch, Loki or the OTLP collector to 0 for 30-120 s;
            scale the agents' control plane to 0, or SIGKILL one replica
  workload  delete a pod (or force-delete it: SIGKILL); roll a deployment;
            drain a node of drill pods and uncordon it
Running the whole time: containers that crash (crashy), and Jobs whose pods
are deleted when they finish.

The check: each run (one container instance, one stream) wrote seqs 1..N, and
its ledger on the node records N or a lower bound of N. Elasticsearch must
hold every one of these seqs. It keeps one document per record id, so a
replay is not a duplicate there unless the id changed. A missing seq is the
agent's loss if a log file on the node still holds it. Seqs that a power loss
cut out of a file, or that are no longer in the run's files, are counted
separately (see check()). A document without labels.run is a line that did
not parse. The generator never writes such a line, so it counts as garbled.
"""
import argparse
import json
import os
import random
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

CTX = 'kind-logagent'
WORKERS = ['logagent-worker', 'logagent-worker2', 'logagent-worker3', 'logagent-worker4',
           'logagent-worker5']
CONTROL = 'logagent-control-plane'
ALL_NODES = [CONTROL] + WORKERS
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..', '..'))
INDEX = 'logs-k8s-chaos'
ES_PORT = 19200
DEPLOYS = {'steady': 10, 'fast': 5, 'crashy': 5}

OUT = None
LOCK = threading.Lock()
STOP = threading.Event()


def now():
    return time.time()


def sh(cmd, input=None, timeout=180):
    try:
        return subprocess.run(cmd, input=input, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        return subprocess.CompletedProcess(cmd, 124, e.stdout or '', 'timeout')


def kc(*args, **kw):
    return sh(['kubectl', '--context', CTX, *args], **kw)


def pm(*args, **kw):
    return sh(['podman', *args], **kw)


def node_sh(node, script, **kw):
    return pm('exec', node, 'sh', '-c', script, **kw)


def event(kind, **kw):
    rec = {'t': round(now(), 3), 'kind': kind, **kw}
    line = json.dumps(rec, sort_keys=True)
    with LOCK:
        with open(os.path.join(OUT, 'events.jsonl'), 'a') as f:
            f.write(line + '\n')
        print(time.strftime('%H:%M:%S'), line, flush=True)


def sleep(s):
    STOP.wait(s)


# ------------------------------------------------------------ cluster state --

def agent_pod(node):
    r = kc('-n', 'logagent-dev', 'get', 'pods', '-l', 'app=logagent', '--field-selector',
           f'spec.nodeName={node}', '-o', 'jsonpath={.items[0].metadata.name} {.items[0].status.podIP}')
    parts = r.stdout.split()
    return (parts[0], parts[1] if len(parts) > 1 else '') if parts else ('', '')


def node_ready(node):
    r = kc('get', 'node', node, '-o',
           'jsonpath={.status.conditions[?(@.type=="Ready")].status}', timeout=20)
    return r.stdout.strip() == 'True'


def wait_nodes(nodes, limit=300):
    end = now() + limit
    while now() < end:
        if all(node_ready(n) for n in nodes):
            return True
        time.sleep(3)
    return False


def wait_rollout(ns, what, limit=300):
    return kc('-n', ns, 'rollout', 'status', what, f'--timeout={limit}s', timeout=limit + 10).returncode == 0


def node_container_up(node):
    r = pm('inspect', node, '--format', '{{.State.Running}}')
    return r.stdout.strip() == 'true'


def start_node(node):
    for _ in range(5):
        pm('start', node, timeout=120)
        if node_container_up(node):
            return True
        time.sleep(3)
    return False


# The agent is the logagent process without --control-plane in its command line.
PIDS_AGENT = ('for p in $(pgrep -x logagent); do tr "\\0" " " < /proc/$p/cmdline | '
              'grep -q -- --control-plane || echo $p; done')
PIDS_CP = ('for p in $(pgrep -x logagent); do tr "\\0" " " < /proc/$p/cmdline | '
           'grep -q -- --control-plane && echo $p; done')


# ------------------------------------------------------------------ actions --

def a_agent_kill(node):
    r = node_sh(node, f'for p in $({PIDS_AGENT}); do kill -KILL $p && echo $p; done')
    return {'pids': r.stdout.split()}


def a_agent_delete(node):
    pod, _ = agent_pod(node)
    kc('-n', 'logagent-dev', 'delete', 'pod', pod, '--wait=false')
    time.sleep(5)
    wait_rollout('logagent-dev', 'ds/logagent', 240)
    return {'pod': pod}


def a_agent_freeze(node):
    secs = random.randint(10, 40)
    r = node_sh(node, f'for p in $({PIDS_AGENT}); do kill -STOP $p && echo $p; done')
    pids = r.stdout.split()
    sleep(secs)
    node_sh(node, ' '.join(f'kill -CONT {p} 2>/dev/null;' for p in pids) + ' true')
    return {'pids': pids, 'secs': secs}


AWAY = 'chaos.logagent.dev/agent-away'


def a_agent_away(node):
    """Removes the agent from the node for longer than three rotations of a
    fast pod (one rotation about every 80 s). No agent holds the pod's files
    open meanwhile. The kubelet compresses the rotated file the agent was
    reading, and a whole file is written, rotated and compressed while no
    agent runs."""
    return agent_away(node, random.randint(240, 300))


def a_agent_away_long(node):
    """Removes the agent from the node for longer than the kubelet keeps a
    rotated file of a fast pod (five files, and the fifth rotation deletes
    the oldest). The compressed copy of the file the agent was reading is
    deleted before the agent returns. Of the lines written while the agent
    was away, only the files rotated since then are left, and no saved
    position points into them."""
    return agent_away(node, random.randint(450, 510))


def agent_away(node, secs):
    kc('label', 'node', node, f'{AWAY}=true', '--overwrite')
    deadline = now() + 120
    while now() < deadline and node_sh(node, PIDS_AGENT).stdout.split():
        time.sleep(1)
    gone = not node_sh(node, PIDS_AGENT).stdout.split()
    sleep(secs)
    kc('label', 'node', node, f'{AWAY}-')
    ok = wait_rollout('logagent-dev', 'ds/logagent', 240)
    return {'secs': secs, 'gone': gone, 'back': ok}


def agents_back():
    """Puts the agent back on every node. An a_agent_away that was cut short
    leaves a node without its agent."""
    for n in WORKERS:
        kc('label', 'node', n, f'{AWAY}-')
    wait_rollout('logagent-dev', 'ds/logagent', 240)


def a_agents_rollout(_node):
    kc('-n', 'logagent-dev', 'rollout', 'restart', 'ds/logagent')
    ok = wait_rollout('logagent-dev', 'ds/logagent', 400)
    return {'rolled': ok}


def a_agent_partition(node):
    pod, ip = agent_pod(node)
    if not ip:
        return {'skipped': 'no pod ip'}
    secs = random.randint(20, 60)
    rules = [f'FORWARD -s {ip} -j DROP', f'FORWARD -d {ip} -j DROP']
    node_sh(node, '; '.join(f'iptables -I {r}' for r in rules))
    sleep(secs)
    node_sh(node, '; '.join(f'iptables -D {r}' for r in rules))
    return {'pod': pod, 'ip': ip, 'secs': secs}


def a_node_reboot(node):
    t0 = now()
    pm('stop', '-t', '30', node, timeout=90)
    sleep(random.randint(5, 25))
    start_node(node)
    ready = wait_nodes([node])
    return {'down_s': round(now() - t0, 1), 'ready': ready}


def a_node_kill(node):
    t0 = now()
    pm('kill', node, timeout=60)
    sleep(random.randint(5, 25))
    start_node(node)
    ready = wait_nodes([node])
    return {'down_s': round(now() - t0, 1), 'ready': ready}


# Freezes the agent and containerd, so that nothing reads or writes the logs.
# Then cuts a random tail off every drill log on the node. The tail stands for
# the data that was in the page cache and never reached the disk: up to 30 s
# of the file's writes, the kernel's dirty_expire_centisecs. Prints, for each
# file, its size, the size kept, and the seq range of each run in the cut.
POWER_LOSS = r'''
for p in $(%s) $(pgrep -x containerd); do kill -STOP $p; done
now=$(date +%%s)
for f in /var/log/pods/chaos_*/*/*.log; do
  [ -f "$f" ] || continue
  size=$(stat -c %%s "$f")
  [ "$size" -gt 0 ] || continue
  born=$(stat -c %%W "$f"); [ "$born" -gt 0 ] || born=$(stat -c %%Z "$f")
  age=$(( now - born )); [ "$age" -gt 0 ] || age=1
  secs=$(( $(od -An -N4 -tu4 /dev/urandom) %% 31 ))
  cut=$(( size / age * secs ))
  [ "$cut" -gt "$size" ] && cut=$size
  keep=$(( size - cut ))
  runs=$(tail -c "$cut" "$f" | grep -o '"run":"[^"]*","seq":[0-9]*' | sed 's/"run":"//; s/","seq":/ /' |
         awk '{ if (!($1 in lo)) lo[$1] = $2; hi[$1] = $2 } END { for (r in lo) printf "%%s:%%s:%%s,", r, lo[r], hi[r] }')
  truncate -s "$keep" "$f"
  echo "$f $size $keep $runs"
done
''' % PIDS_AGENT


def a_node_power_loss(node):
    t0 = now()
    r = node_sh(node, POWER_LOSS, timeout=60)
    cuts = []
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        runs = []
        if len(parts) > 3:
            for item in parts[3].strip(',').split(','):
                if item:
                    run, lo, hi = item.rsplit(':', 2)
                    runs.append([run, int(lo), int(hi)])
        cuts.append({'file': parts[0], 'size': int(parts[1]), 'keep': int(parts[2]), 'runs': runs})
    pm('kill', node, timeout=60)
    sleep(random.randint(5, 25))
    start_node(node)
    ready = wait_nodes([node])
    return {'down_s': round(now() - t0, 1), 'ready': ready, 'cuts': cuts, 'err': r.stderr[-300:]}


def a_kubelet_restart(node):
    node_sh(node, 'systemctl restart kubelet')
    return {'ready': wait_nodes([node], 120)}


def a_containerd_restart(node):
    node_sh(node, 'systemctl restart containerd')
    return {'ready': wait_nodes([node], 120)}


def a_apiserver_outage(_node):
    secs = random.randint(30, 60)
    pm('stop', '-t', '30', CONTROL, timeout=90)
    sleep(secs)
    start_node(CONTROL)
    ok = wait_nodes(ALL_NODES, 400)
    return {'secs': secs, 'ready': ok}


def a_cluster_restart(_node):
    t0 = now()
    threads = [threading.Thread(target=pm, args=('stop', '-t', '30', n), kwargs={'timeout': 120})
               for n in ALL_NODES]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    sleep(random.randint(10, 30))
    start_node(CONTROL)
    for n in WORKERS:
        start_node(n)
    ok = wait_nodes(ALL_NODES, 600)
    return {'down_s': round(now() - t0, 1), 'ready': ok}


SINKS = {'es': ('es-dev', 'deploy/elasticsearch'), 'loki': ('loki-dev', 'deploy/loki'),
         'otel': ('otel-dev', 'deploy/otelcol')}


def a_sink_outage(_node, which=None):
    which = which or random.choice(list(SINKS))
    ns, what = SINKS[which]
    secs = random.randint(30, 120)
    kc('-n', ns, 'scale', what, '--replicas=0')
    sleep(secs)
    kc('-n', ns, 'scale', what, '--replicas=1')
    ok = wait_rollout(ns, what, 400)
    return {'sink': which, 'secs': secs, 'back': ok}


def a_cp_outage(_node):
    secs = random.randint(30, 90)
    kc('-n', 'logagent-dev', 'scale', 'deploy/logagent-control-plane', '--replicas=0')
    sleep(secs)
    kc('-n', 'logagent-dev', 'scale', 'deploy/logagent-control-plane', '--replicas=2')
    ok = wait_rollout('logagent-dev', 'deploy/logagent-control-plane', 300)
    return {'secs': secs, 'back': ok}


def a_cp_kill(_node):
    r = kc('-n', 'logagent-dev', 'get', 'pods', '-l', 'app=logagent-control-plane', '-o',
           'jsonpath={range .items[*]}{.spec.nodeName}{"\\n"}{end}')
    nodes = [n for n in r.stdout.split() if n]
    if not nodes:
        return {'skipped': 'no replica'}
    node = random.choice(nodes)
    r = node_sh(node, f'for p in $({PIDS_CP}); do kill -KILL $p && echo $p; done')
    return {'node': node, 'pids': r.stdout.split()}


def drill_pods(node=None):
    args = ['-n', 'chaos', 'get', 'pods', '-l', 'drill=chaos', '-o',
            'jsonpath={range .items[*]}{.metadata.name} {.spec.nodeName}{"\\n"}{end}']
    if node:
        args += ['--field-selector', f'spec.nodeName={node}']
    r = kc(*args)
    return [l.split()[0] for l in r.stdout.splitlines() if l.split()]


def a_pod_delete(node):
    pods = drill_pods(node)
    if not pods:
        return {'skipped': 'no pods'}
    pod = random.choice(pods)
    force = random.random() < 0.4
    extra = ['--grace-period=0', '--force'] if force else []
    kc('-n', 'chaos', 'delete', 'pod', pod, '--wait=false', *extra)
    return {'pod': pod, 'force': force}


def a_deploy_roll(_node):
    d = random.choice(list(DEPLOYS))
    kc('-n', 'chaos', 'rollout', 'restart', f'deploy/{d}')
    return {'deploy': d, 'done': wait_rollout('chaos', f'deploy/{d}', 300)}


def a_drain(node):
    secs = random.randint(20, 60)
    r = kc('drain', node, '--pod-selector=drill=chaos', '--ignore-daemonsets',
           '--delete-emptydir-data', '--grace-period=10', '--timeout=120s', timeout=180)
    sleep(secs)
    kc('uncordon', node)
    return {'secs': secs, 'drained': r.returncode == 0}


# (action, weight). The actions in WHOLE affect the whole cluster. They get
# no node, and only one of them runs at a time. The others get a free worker
# node.
ACTIONS = [
    (a_agent_kill, 10), (a_agent_delete, 5), (a_agent_freeze, 5), (a_agents_rollout, 1),
    (a_agent_partition, 4), (a_node_reboot, 3), (a_node_kill, 3), (a_node_power_loss, 3),
    (a_kubelet_restart, 3), (a_containerd_restart, 2), (a_apiserver_outage, 1),
    (a_sink_outage, 4), (a_cp_outage, 2), (a_cp_kill, 3), (a_pod_delete, 8), (a_deploy_roll, 2),
    (a_drain, 2), (a_agent_away, 1), (a_agent_away_long, 1),
]
WHOLE = {a_agents_rollout, a_apiserver_outage, a_cluster_restart, a_sink_outage, a_cp_outage,
         a_cp_kill, a_deploy_roll}


def jobs_loop(every):
    n = 0
    while not STOP.is_set():
        n += 1
        name = f'chaos-job-{int(now())}-{n}'
        job = {
            'apiVersion': 'batch/v1', 'kind': 'Job',
            'metadata': {'name': name, 'namespace': 'chaos'},
            'spec': {
                'completions': 6, 'parallelism': 3, 'backoffLimit': 6,
                'ttlSecondsAfterFinished': 0,
                'template': {
                    'metadata': {'labels': {'app': 'job', 'drill': 'chaos'}},
                    'spec': {
                        'restartPolicy': 'Never', 'terminationGracePeriodSeconds': 10,
                        'containers': [{
                            'name': 'gen', 'image': 'docker.io/library/debian:trixie-slim',
                            'imagePullPolicy': 'IfNotPresent', 'command': ['perl', '/gen/gen.pl'],
                            'env': [{'name': 'RATE', 'value': '1500'},
                                    {'name': 'TOTAL', 'value': '3000'},
                                    {'name': 'CONTAINER', 'value': 'gen'},
                                    {'name': 'POD_NAME',
                                     'valueFrom': {'fieldRef': {'fieldPath': 'metadata.name'}}}],
                            'resources': {'requests': {'cpu': '10m', 'memory': '16Mi'}},
                            'volumeMounts': [{'name': 'gen', 'mountPath': '/gen'},
                                             {'name': 'ledger', 'mountPath': '/ledger'}],
                        }],
                        'volumes': [{'name': 'gen', 'configMap': {'name': 'chaos-gen'}},
                                    {'name': 'ledger', 'hostPath': {
                                        'path': '/var/lib/chaos-ledger',
                                        'type': 'DirectoryOrCreate'}}],
                    },
                },
            },
        }
        kc('apply', '-f', '-', input=json.dumps(job))
        sleep(every)


def run(minutes, seed, only=None, cluster_restart=True):
    random.seed(seed)
    actions = [(a, w) for a, w in ACTIONS if not only or a.__name__ in only]
    event('run', minutes=minutes, seed=seed, actions=[a.__name__ for a, _ in actions],
          cluster_restart=cluster_restart)
    busy = set()
    threads = []
    jt = threading.Thread(target=jobs_loop, args=(25,), daemon=True)
    jt.start()
    end = now() + minutes * 60
    restart_at = now() + minutes * 60 * random.uniform(0.35, 0.65)
    restarted = not cluster_restart

    def go(fn, node):
        t0 = now()
        event('start', action=fn.__name__, node=node)
        try:
            res = fn(node)
        except Exception as e:  # keep the drill going and record the error
            res = {'exception': repr(e)}
        # Rename result fields that clash with the event's own fields, so that
        # they do not overwrite them.
        res = {(f'{k}_' if k in ('action', 'node', 'took', 'kind', 't') else k): v
               for k, v in res.items()}
        try:
            event('end', action=fn.__name__, node=node, took=round(now() - t0, 1), **res)
        finally:
            with LOCK:
                busy.discard(node)
                busy.discard('*' if fn in WHOLE or node is None else None)

    while now() < end:
        threads = [t for t in threads if t.is_alive()]
        if not restarted and now() >= restart_at:
            # Wait for all other actions to finish, so that the cluster restart
            # runs alone.
            for t in threads:
                t.join()
            go(a_cluster_restart, None)
            restarted = True
            continue
        if len(threads) >= 3:
            time.sleep(1)
            continue
        fn = random.choices([a for a, _ in actions], weights=[w for _, w in actions])[0]
        if fn in WHOLE:
            with LOCK:
                if '*' in busy:
                    time.sleep(1)
                    continue
                busy.add('*')
            node = None
        else:
            with LOCK:
                free = [n for n in WORKERS if n not in busy]
                if not free:
                    time.sleep(1)
                    continue
                node = random.choice(free)
                busy.add(node)
        t = threading.Thread(target=go, args=(fn, node))
        t.start()
        threads.append(t)
        time.sleep(random.randint(10, 40))
    for t in threads:
        t.join()
    STOP.set()
    jt.join(timeout=60)
    event('run_done')


# -------------------------------------------------------------------- setup --

def es_request(method, path, body=None, timeout=120):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f'http://127.0.0.1:{ES_PORT}{path}', data=data, method=method,
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


class EsForward:
    def __enter__(self):
        self.p = subprocess.Popen(['kubectl', '--context', CTX, '-n', 'es-dev', 'port-forward',
                                   'svc/elasticsearch', f'{ES_PORT}:9200'],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                es_request('GET', '/', timeout=5)
                return self
            except Exception:
                time.sleep(1)
        raise RuntimeError('no port-forward to Elasticsearch')

    def __exit__(self, *a):
        self.p.terminate()
        self.p.wait()


TEMPLATE = {
    'index_patterns': [INDEX + '*'], 'data_stream': {}, 'priority': 500,
    'template': {
        'settings': {'number_of_replicas': 0, 'refresh_interval': '5s'},
        'mappings': {'properties': {
            '@timestamp': {'type': 'date'},
            'labels': {'properties': {
                'run': {'type': 'keyword'}, 'seq': {'type': 'long'}, 'len': {'type': 'long'},
                'pad': {'type': 'keyword', 'index': False, 'doc_values': False},
            }},
        }},
    },
}


def setup():
    for n in WORKERS:
        node_sh(n, 'rm -f /var/lib/chaos-ledger/STOP')
    with EsForward():
        es_request('PUT', '/_index_template/chaos', TEMPLATE)
    kc('apply', '-f', os.path.join(HERE, 'workload.yaml'))
    cm = kc('-n', 'chaos', 'create', 'configmap', 'chaos-gen',
            f'--from-file=gen.pl={os.path.join(HERE, "gen.pl")}', '--dry-run=client', '-o', 'yaml')
    kc('apply', '-f', '-', input=cm.stdout)
    for d in DEPLOYS:
        wait_rollout('chaos', f'deploy/{d}', 300)
    # The check counts documents in Elasticsearch. Stop here if the fleet's
    # configuration does not send this namespace there, because the drill
    # would then be useless.
    with EsForward():
        deadline = now() + 180
        while True:
            try:
                es_request('POST', f'/{INDEX}/_refresh')
                if es_request('GET', f'/{INDEX}/_count')['count'] > 0:
                    break
            except Exception:
                pass
            if now() > deadline:
                sys.exit(f'nothing of the chaos namespace reached the Elasticsearch index {INDEX} '
                         'in three minutes: the agents\' ConfigMap has to define the sink `es` '
                         'that workload.yaml routes to, an elasticsearch sink with index '
                         '"logs-k8s-%{namespace}" (kubectl get logconfig -n chaos says whether '
                         'the route was accepted)')
            time.sleep(5)
    event('setup')


def finish():
    """Stops the writing and waits until Elasticsearch has received no new
    document for a minute. Each container writes its last seq to its ledger
    and keeps running, so that its log files stay on the node for the
    check."""
    STOP.set()
    wait_nodes(ALL_NODES, 600)
    agents_back()
    for n in WORKERS:
        node_sh(n, 'mkdir -p /var/lib/chaos-ledger && touch /var/lib/chaos-ledger/STOP')
    event('stopped')
    last, same, failed = -1, 0, 0
    with EsForward():
        while same < 4:
            time.sleep(15)
            try:
                es_request('POST', f'/{INDEX}/_refresh')
                c = es_request('GET', f'/{INDEX}/_count')['count']
            except Exception as e:
                event('count_failed', err=repr(e))
                failed += 1
                if failed >= 20:
                    sys.exit(f'Elasticsearch has not answered for {INDEX} in five minutes: {e!r}')
                continue
            failed = 0
            same = same + 1 if c == last else 0
            last = c
    event('drained', docs=last)


# -------------------------------------------------------------------- check --

def ledgers():
    runs = {}
    for n in WORKERS:
        r = node_sh(n, 'find /var/lib/chaos-ledger -type f ! -name "*.tmp" ! -name STOP '
                       '-exec cat {} + 2>/dev/null')
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) == 4:
                runs[parts[0]] = {'state': parts[1], 'last': int(parts[2]), 'at': int(parts[3]),
                                  'node': n}
    return runs


# Reports what the drill's log files on a node still hold. For each file and
# run it prints the lowest and highest seq and the number of lines. If the
# count is hi - lo + 1, the file holds every line of the run from lo to hi.
ON_DISK = r"""
cd /var/log/pods 2>/dev/null || exit 0
for f in chaos_*/*/*.log chaos_*/*/*.log.*; do
  [ -f "$f" ] || continue
  case "$f" in *.tmp) continue ;; *.gz) zcat "$f" ;; *) cat "$f" ;; esac |
    grep -o '"run":"[^"]*","seq":[0-9]*' | sed 's/"run":"//; s/","seq":/ /' |
    awk -v f="$f" '{ if (!($1 in c)) lo[$1] = $2; c[$1]++; hi[$1] = $2 }
                   END { for (r in c) print f, r, lo[r], hi[r], c[r] }'
done
"""


def on_disk():
    ranges = {}
    for n in WORKERS:
        r = node_sh(n, ON_DISK, timeout=600)
        for line in r.stdout.splitlines():
            p = line.split()
            if len(p) == 5:
                f, run, lo, hi, c = p[0], p[1], int(p[2]), int(p[3]), int(p[4])
                ranges.setdefault(run, []).append({'file': f, 'node': n, 'lo': lo, 'hi': hi,
                                                   'count': c, 'whole': c == hi - lo + 1})
    return ranges


def composite(sources, query, size=5000, sub=None):
    after, out = None, []
    while True:
        comp = {'size': size, 'sources': sources}
        if after:
            comp['after'] = after
        agg = {'composite': comp}
        if sub:
            agg['aggs'] = sub
        r = es_request('POST', f'/{INDEX}/_search',
                       {'size': 0, 'query': query, 'aggs': {'c': agg}}, timeout=300)
        b = r['aggregations']['c']
        out.extend(b['buckets'])
        after = b.get('after_key')
        if not b['buckets'] or not after:
            return out


def seqs_of(run, lo, hi):
    r = es_request('POST', f'/{INDEX}/_search', {
        'size': 10000, '_source': False, 'docvalue_fields': ['labels.seq'],
        'query': {'bool': {'filter': [{'term': {'labels.run': run}},
                                      {'range': {'labels.seq': {'gte': lo, 'lt': hi}}}]}}})
    return [h['fields']['labels.seq'][0] for h in r['hits']['hits']]


def cut_out(events):
    """Returns, per run, the seq ranges that a power loss cut out of a
    file."""
    cut = {}
    for e in events:
        if e.get('kind') == 'end' and e.get('action') == 'a_node_power_loss':
            for c in e.get('cuts', []):
                for run, lo, hi in c['runs']:
                    cut.setdefault(run, []).append((lo, hi))
    return cut


def node_deaths(events):
    """Returns, per node, the time windows in which the node was going down,
    was down, or was coming back up."""
    starts, out = {}, {}
    for e in events:
        if e.get('action') not in ('a_node_reboot', 'a_node_kill', 'a_node_power_loss',
                                   'a_cluster_restart'):
            continue
        key = (e['action'], e.get('node'))
        if e['kind'] == 'start':
            starts[key] = e['t']
        elif e['kind'] == 'end' and key in starts:
            began = starts.pop(key)
            for n in ([e['node']] if e.get('node') else WORKERS):
                out.setdefault(n, []).append((began, e['t']))
    return out


def prom(query):
    q = urllib.parse.urlencode({'query': query})
    r = kc('get', '--raw', f'/api/v1/namespaces/monitoring/services/prometheus:9090/proxy/api/v1/query?{q}')
    try:
        return json.loads(r.stdout)['data']['result']
    except Exception:
        return []


def spans(xs):
    """Formats [1,2,3,7,9,10] as '1-3,7,9-10'. Shows at most 12 spans."""
    out, start, prev = [], None, None
    for x in xs:
        if start is None:
            start = prev = x
        elif x == prev + 1:
            prev = x
        else:
            out.append(f'{start}-{prev}' if prev != start else f'{start}')
            start = prev = x
    if start is not None:
        out.append(f'{start}-{prev}' if prev != start else f'{start}')
    return ','.join(out[:12]) + (f',... ({len(out)} spans)' if len(out) > 12 else '')


def check():
    """Checks that every seq a run wrote is in Elasticsearch. Each missing
    seq gets one of these classes:
      on_disk_lost   still in a whole log file on the node. This is the
                     agent's loss.
      cut            a power loss cut it out of the file before it was read.
      died_with_node not in a whole file on disk, and the run's ledger
                     stopped while its node went down. The line was in the
                     container's pipe and never reached the file.
      not_on_disk    not in a whole file on disk for another reason, for
                     example because the kubelet deleted the file. The agent
                     may or may not have had a chance to read it. See the
                     events.
    A document without labels.run counts as garbled, except the agent's
    termination records, which are counted as termination_records."""
    events = [json.loads(l) for l in open(os.path.join(OUT, 'events.jsonl'))]
    led = ledgers()
    disk = on_disk()
    cut = cut_out(events)
    report = {'runs': len(led), 'on_disk_lost': {}, 'cut': {}, 'died_with_node': {},
              'not_on_disk': {}, 'duplicates': 0, 'garbled': 0, 'garbled_examples': []}
    deaths = node_deaths(events)
    with EsForward():
        es_request('POST', f'/{INDEX}/_refresh')
        per_run = composite([{'run': {'terms': {'field': 'labels.run'}}}],
                            {'exists': {'field': 'labels.run'}},
                            sub={'hi': {'max': {'field': 'labels.seq'}}})
        es_hi = {b['key']['run']: int(b['hi']['value'] or 0) for b in per_run}
        buckets = composite([{'run': {'terms': {'field': 'labels.run'}}},
                             {'b': {'histogram': {'field': 'labels.seq', 'interval': 1000}}}],
                            {'exists': {'field': 'labels.run'}}, size=10000)
        have = {}
        for b in buckets:
            have.setdefault(b['key']['run'], {})[int(b['key']['b'])] = b['doc_count']
        for run in set(led) | set(es_hi) | set(disk):
            last = max(led.get(run, {}).get('last', 0), es_hi.get(run, 0),
                       max((d['hi'] for d in disk.get(run, [])), default=0))
            if last == 0:
                continue
            got = have.get(run, {})
            missing, dups = [], 0
            for b in range(0, last + 1, 1000):
                lo, hi = max(b, 1), min(b + 999, last)
                if lo > hi or got.get(b, 0) == hi - lo + 1:
                    continue
                seen = seqs_of(run, lo, hi + 1)
                have_s = set(seen)
                dups += len(seen) - len(have_s)
                missing.extend(x for x in range(lo, hi + 1) if x not in have_s)
            report['duplicates'] += dups
            if not missing:
                continue
            whole = [d for d in disk.get(run, []) if d['whole']]
            cuts = cut.get(run, [])
            kinds = {'on_disk_lost': [], 'cut': [], 'died_with_node': [], 'not_on_disk': []}
            ld = led.get(run)
            died = bool(ld) and any(s - 5 <= ld['at'] <= e + 5
                                    for s, e in deaths.get(ld['node'], []))
            for x in missing:
                if any(d['lo'] <= x <= d['hi'] for d in whole):
                    kinds['on_disk_lost'].append(x)
                elif any(lo <= x <= hi for lo, hi in cuts):
                    kinds['cut'].append(x)
                elif died:
                    kinds['died_with_node'].append(x)
                else:
                    kinds['not_on_disk'].append(x)
            for k, xs in kinds.items():
                if xs:
                    report[k][run] = {'count': len(xs), 'seqs': spans(xs), 'last': last,
                                      'es_max': es_hi.get(run, 0), 'ledger': led.get(run),
                                      'files': disk.get(run, [])}
        # A file cut by a power loss ends in the middle of a line. Its last
        # record is the start of that line, shipped as it is. Such records
        # are counted as garbled_cut, not as garbled.
        cut_files = {c['file'] for e in events if e.get('action') == 'a_node_power_loss'
                     for c in e.get('cuts', [])}
        # The agent's record of how a container instance ended has no seq,
        # and is not a line from the generator.
        ended = {'match': {'labels.event': 'container_terminated'}}
        report['termination_records'] = es_request('POST', f'/{INDEX}/_count', {
            'query': {'bool': {'must_not': {'exists': {'field': 'labels.run'}},
                               'filter': ended}}})['count']
        g = es_request('POST', f'/{INDEX}/_search', {
            'size': 1000, '_source': ['message', 'log.file.path', 'kubernetes.pod.name'],
            'query': {'bool': {'must_not': [{'exists': {'field': 'labels.run'}}, ended]}}})
        hits = [h['_source'] for h in g['hits']['hits']]
        report['garbled_cut'] = sum(1 for h in hits if h.get('log.file.path') in cut_files)
        report['garbled'] = g['hits']['total']['value'] - report['garbled_cut']
        report['garbled_examples'] = [
            {k: (v[:300] if isinstance(v, str) else v) for k, v in h.items()}
            for h in hits if h.get('log.file.path') not in cut_files][:20]
        report['docs'] = es_request('GET', f'/{INDEX}/_count')['count']
    t0 = min(e['t'] for e in events)
    window = f'{int(now() - t0) + 60}s'
    report['agent_counters'] = {}
    for name in ('dns_block_ms', 'records_dropped', 'sink_dropped', 'deleted_bytes_abandoned', 'file_shrinks',
                 'file_truncations', 'records_truncated', 'read_errors', 'file_open_errors',
                 'watch_errors', 'checkpoint_write_failures', 'sink_errors', 'cp_client_failures'):
        # A rebooted node gives its agent a new address and so a new series.
        # increase() does not count the first sample of a series, so the
        # report also gives the sum of each series' highest value.
        r = prom(f'sum(increase(logagent_{name}_total{{namespace="logagent-dev"}}[{window}]))')
        m = prom(f'sum(max_over_time(logagent_{name}_total{{namespace="logagent-dev"}}[{window}]))')
        if r or m:
            report['agent_counters'][name] = [round(float(r[0]['value'][1])) if r else None,
                                              round(float(m[0]['value'][1])) if m else None]
    pods = kc('-n', 'logagent-dev', 'get', 'pods', '-o',
              'jsonpath={range .items[*]}{.metadata.name} {.spec.nodeName} '
              '{.status.containerStatuses[0].restartCount} '
              '{.status.containerStatuses[0].lastState.terminated.reason}{"\\n"}{end}')
    report['agent_pods'] = pods.stdout.splitlines()
    report['written'] = sum(v['last'] for v in led.values())
    for k in ('on_disk_lost', 'cut', 'died_with_node', 'not_on_disk'):
        report[k + '_total'] = sum(v['count'] for v in report[k].values())
    with open(os.path.join(OUT, 'report.json'), 'w') as f:
        json.dump(report, f, indent=1, sort_keys=True)
    summary = {k: report[k] for k in ('runs', 'written', 'docs', 'on_disk_lost_total', 'cut_total',
                                      'died_with_node_total', 'not_on_disk_total', 'duplicates',
                                      'garbled', 'garbled_cut', 'termination_records',
                                      'agent_counters')}
    for k in ('on_disk_lost', 'not_on_disk'):
        summary[k + '_runs'] = len(report[k])
    event('check', **summary)
    return report


def teardown():
    kc('delete', 'namespace', 'chaos', '--wait=true', timeout=300)
    for n in WORKERS:
        node_sh(n, 'rm -rf /var/lib/chaos-ledger')
    with EsForward():
        try:
            es_request('DELETE', f'/_data_stream/{INDEX}')
        except Exception:
            pass
        try:
            es_request('DELETE', '/_index_template/chaos')
        except Exception:
            pass
    event('teardown')


def main():
    global OUT
    ap = argparse.ArgumentParser()
    ap.add_argument('step', choices=['setup', 'run', 'finish', 'check', 'teardown', 'all'])
    ap.add_argument('--minutes', type=float, default=30)
    ap.add_argument('--seed', type=int, default=int(time.time()))
    ap.add_argument('--out')
    ap.add_argument('--only', help='comma-separated action names (a_node_kill,...)')
    ap.add_argument('--no-cluster-restart', action='store_true')
    a = ap.parse_args()
    OUT = a.out or os.path.join(ROOT, 'tools', 'perf', 'data', 'chaos', time.strftime('%Y%m%d-%H%M%S'))
    os.makedirs(OUT, exist_ok=True)
    if a.step in ('setup', 'all'):
        setup()
    if a.step in ('run', 'all'):
        run(a.minutes, a.seed, a.only.split(',') if a.only else None, not a.no_cluster_restart)
    if a.step in ('finish', 'all'):
        finish()
    if a.step in ('check', 'all'):
        r = check()
        sys.exit(1 if r['on_disk_lost'] or r['garbled'] else 0)
    if a.step == 'teardown':
        teardown()


if __name__ == '__main__':
    main()
