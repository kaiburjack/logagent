#!/usr/bin/env python3
"""Generates the test of each alert's text, for each cause the alert can name.

An alert's summary and description are templates. They read the alert's
labels, and some run their own Prometheus query to find the cause.
tools/perf/rules-text.yaml is the promtool test of these texts. Each case
creates series for one cause, and checks the full text each alert must then
have. tools/perf/rules-test.sh runs it with the other rule tests.

This script writes that file. The cases are below. The expected texts are what
promtool reports the rules produced for them. To change an alert's wording,
change the rules, run this script, and read the diff of rules-text.yaml:

    python3 tools/perf/rules-text.py            # writes tools/perf/rules-text.yaml
    CONTAINER_ENGINE=docker python3 tools/perf/rules-text.py

A case lists the alerts that must be firing at its time, each with the labels
that tell its instances apart. If an alert is not firing, or also fires for
other labels, the script stops and prints what it found instead.
"""
import json
import os
import re
import subprocess
import sys
import textwrap

OUT = 'tools/perf/rules-text.yaml'
WORK = 'tools/perf/data/rules-text'
RULES = 'charts/logagent/files/prometheus-rules.yaml'
ENGINE = os.environ.get('CONTAINER_ENGINE', 'podman')
IMAGE = os.environ.get('PROMETHEUS_IMAGE', 'docker.io/prom/prometheus:latest')
MIB = 1024 * 1024


def ms(share, n=40):
    """Returns the values of a milliseconds counter that grows by this share of
    every minute."""
    return '0+%dx%d' % (round(share * 60000), n)


def wait(pod, sink, **shares):
    """Returns a sink's wait-time counters, one per cause.

    Every series exists from the first sample. batch and request are always
    included.
    """
    out = {}
    for cause in ('batch', 'request') + tuple(k for k in shares if k not in ('batch', 'request')):
        out['logagent_sink_wait_ms_total{pod="%s", sink="%s", cause="%s"}' % (pod, sink, cause)] = \
            ms(shares.get(cause, 0))
    return out


def merged(*parts):
    out = {}
    for p in parts:
        out.update(p)
    return out


BEHIND = '%d+%dx40' % (80 * MIB, MIB)

# (case name, its series, eval time, {alert: [labels of each instance]})
CASES = []


def case(name, series, at, alerts):
    CASES.append((name, series, at, alerts))


for cause in ('resolve', 'connect', 'tls', 'timeout', 'connection', 'auth', 'throttled', 'server',
              'token', 'answer', 'local', 'rejected'):
    case('a sink cannot deliver, cause %s' % cause,
         wait('a', 'loki', **{cause: 1.0}), '12m',
         {'LogagentSinkFailing': [{'pod': 'a', 'sink': 'loki'}]})
case('a sink fails with several causes, none of them half the time',
     wait('a', 'loki', connect=0.45, timeout=0.40, batch=0.15), '12m',
     {'LogagentSinkFailing': [{'pod': 'a', 'sink': 'loki'}]})
case('the destination accepts records slower than the node writes them',
     merged(wait('a', 'loki', request=0.9, batch=0.1),
            {'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0.75),
             'logagent_sink_delay_seconds{pod="a", sink="loki"}': '400+0x40',
             'logagent_unread_bytes{pod="a"}': BEHIND}), '30m',
     {'LogagentSinkSlow': [{'pod': 'a', 'sink': 'loki'}],
      'LogagentLogsLate': [{'pod': 'a', 'sink': 'loki'}],
      'LogagentBacklog': [{'pod': 'a'}]})
case('records are late because the destination throttles the agent',
     merged(wait('a', 'loki', throttled=0.7, request=0.2, batch=0.02),
            {'logagent_sink_delay_seconds{pod="a", sink="loki"}': '400+0x40'}), '30m',
     {'LogagentLogsLate': [{'pod': 'a', 'sink': 'loki'}],
      'LogagentSinkFailing': [{'pod': 'a', 'sink': 'loki'}]})
case('records are late, and the agent exports no sink wait times',
     {'logagent_sink_delay_seconds{pod="a", sink="loki"}': '400+0x40'}, '30m',
     {'LogagentLogsLate': [{'pod': 'a', 'sink': 'loki'}]})
case('a backlog because two sinks are full',
     {'logagent_unread_bytes{pod="a"}': BEHIND,
      'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0.75),
      'logagent_sink_full_ms_total{pod="a", sink="es"}': ms(0.6)}, '30m',
     {'LogagentBacklog': [{'pod': 'a'}]})
case('a backlog because of the CPU limit',
     {'logagent_unread_bytes{pod="a"}': BEHIND,
      'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0),
      'logagent_cgroup_cpu_periods_total{pod="a"}': '0+600x40',
      'logagent_cgroup_cpu_throttled_periods_total{pod="a"}': '0+300x40',
      'logagent_cpu_ms_total{pod="a"}': ms(0.5)}, '30m',
     {'LogagentBacklog': [{'pod': 'a'}]})
case('a backlog because the agent uses a whole CPU core',
     {'logagent_unread_bytes{pod="a"}': BEHIND,
      'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0),
      'logagent_cgroup_cpu_periods_total{pod="a"}': '0+0x40',
      'logagent_cgroup_cpu_throttled_periods_total{pod="a"}': '0+0x40',
      'logagent_cpu_ms_total{pod="a"}': ms(0.97)}, '30m',
     {'LogagentBacklog': [{'pod': 'a'}]})
case('a backlog that no longer grows',
     {'logagent_unread_bytes{pod="a"}': '%d+0x40' % (200 * MIB),
      'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0.75)}, '30m',
     {'LogagentBacklog': [{'pod': 'a'}]})
case('a backlog with no known cause',
     {'logagent_unread_bytes{pod="a"}': BEHIND,
      'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0),
      'logagent_cpu_ms_total{pod="a"}': ms(0.05)}, '30m',
     {'LogagentBacklog': [{'pod': 'a'}]})


# The causes a process reports for the failed requests of a stale watch.
# `silent` means that no request fails.
API = ('silent', 'resolve', 'connect', 'tls', 'timeout', 'connection', 'token', 'unauthorized',
       'forbidden', 'not_found', 'throttled', 'server', 'answer')


def quiet(stale, errors, cause, pod='a'):
    """Returns series for a watch that is stale for the whole case.

    Its requests fail with `cause`.
    """
    out = {'%s{pod="%s"}' % (stale, pod): '0+60x40',
           '%s{pod="%s", cause="server"}' % (errors, pod): '0+0x40'}
    if cause != 'silent':
        out['%s{pod="%s", cause="%s"}' % (errors, pod, cause)] = '0+3x40'
    return out


for cause in API:
    case('the pod watch is stale, cause %s' % cause,
         quiet('logagent_k8s_stale_seconds', 'logagent_k8s_errors_total', cause), '12m',
         {'LogagentEnrichmentStale': [{'pod': 'a'}]})
for cause in ('forbidden', 'not_found', 'silent'):
    case('the LogConfig watch is stale, cause %s' % cause,
         merged(quiet('logagent_cp_logconfig_stale_seconds', 'logagent_cp_logconfig_errors_total', cause),
                {'logagent_cp_logconfig_available{pod="a"}': '1+0x40'}), '12m',
         {'LogagentLogConfigStale': [{'pod': 'a'}]})
for cause in ('forbidden', 'silent'):
    case('the namespace watch is stale, cause %s' % cause,
         merged(quiet('logagent_k8s_namespace_stale_seconds', 'logagent_k8s_namespace_errors_total', cause),
                {'logagent_k8s_namespace_lists_total{pod="a"}': '1+0x40'}), '15m',
         {'LogagentNamespacesNotRead': [{'pod': 'a'}]})
for cause in ('silent', 'resolve', 'connect', 'tls', 'timeout', 'connection', 'unauthorized', 'forbidden',
              'conflict', 'server', 'answer'):
    case('the agent receives nothing from the control plane, cause %s' % cause,
         quiet('logagent_cp_client_stale_seconds', 'logagent_cp_client_failures_total', cause), '12m',
         {'LogagentControlPlaneStale': [{'pod': 'a'}]})
for cause in ('token', 'not_ready', 'other_node', 'slots'):
    case('the control plane refuses agents, cause %s' % cause,
         {'logagent_cp_connects_denied_total{pod="c", cause="%s"}' % cause: '0+3x40'}, '20m',
         {'LogagentControlPlaneRefusing': [{'pod': 'c', 'cause': cause}]})

for reason in ('rejected', 'too_large', 'labels_too_long', 'unencodable', 'unwritable', 'removed'):
    case('records dropped, reason %s' % reason,
         {'logagent_sink_dropped_total{pod="a", sink="loki", reason="%s"}' % reason: '0+2x40'}, '12m',
         {'LogagentRecordsDropped': [{'pod': 'a', 'sink': 'loki', 'cause': reason}]})
for cause in ('budget', 'read_failed', 'undecided', 'shutdown'):
    case('deleted logs abandoned before they were read, cause %s' % cause,
         {'logagent_deleted_bytes_abandoned_total{pod="a", cause="%s"}' % cause: '0+4096x40'}, '12m',
         {'LogagentBacklogAbandoned': [{'pod': 'a', 'cause': cause}]})
for cause in ('no_space', 'read_only', 'permission', 'missing', 'io', 'unread', 'memory', 'descriptors',
              'other'):
    case('positions cannot be written, cause %s' % cause,
         {'logagent_checkpoint_write_failures_total{pod="a", cause="%s"}' % cause: '0+1x40'}, '12m',
         {'LogagentPositionsNotWritten': [{'pod': 'a', 'cause': cause}]})
for cause in ('permission', 'descriptors', 'memory', 'io', 'other'):
    case('log files cannot be opened, cause %s' % cause,
         {'logagent_files_unreadable{pod="a", cause="%s"}' % cause: '2+0x40'}, '12m',
         {'LogagentLogFilesUnreadable': [{'pod': 'a', 'cause': cause}]})
for cause in ('permission', 'missing', 'io'):
    case('log directories cannot be listed, cause %s' % cause,
         {'logagent_dirs_unreadable{pod="a", cause="%s"}' % cause: '1+0x40'}, '12m',
         {'LogagentLogFilesUnreadable': [{'pod': 'a', 'cause': cause}]})
case('a directory cannot be listed and files cannot be opened, with the same cause',
     {'logagent_dirs_unreadable{pod="a", cause="permission"}': '1+0x40',
      'logagent_files_unreadable{pod="a", cause="permission"}': '2+0x40'}, '12m',
     {'LogagentLogFilesUnreadable': [{'pod': 'a', 'cause': 'permission'}]})
case('reads from open log files fail',
     {'logagent_files_unreadable{pod="a", cause="read"}': '1+0x40'}, '12m',
     {'LogagentLogFilesUnreadable': [{'pod': 'a', 'cause': 'read'}]})
for cause in ('limit', 'memory', 'permission', 'other'):
    case('file watches cannot be set, cause %s' % cause,
         {'logagent_watches_unset{pod="a", cause="%s"}' % cause: '3+0x40'}, '20m',
         {'LogagentWatchesFailing': [{'pod': 'a', 'cause': cause}]})

WAITING = {'logagent_files_deferred{pod="a"}': '3+0x40'}
case('files deferred while the control plane connection is stale',
     merged(WAITING, {'logagent_cp_client_stale_seconds{pod="a"}': '0+60x40'}), '30m',
     {'LogagentFilesWaiting': [{'pod': 'a'}]})
case('files deferred because the agent never received a control plane snapshot',
     merged(WAITING, {'logagent_cp_client_stale_seconds{pod="a"}': '0+0x40',
                      'logagent_cp_client_synced{pod="a"}': '0+0x40'}), '30m',
     {'LogagentFilesWaiting': [{'pod': 'a'}]})
case('files deferred while the pod watch is stale',
     merged(WAITING, {'logagent_k8s_stale_seconds{pod="a"}': '0+60x40'}), '30m',
     {'LogagentFilesWaiting': [{'pod': 'a'}]})
case('files deferred while the namespace watch is stale',
     merged(WAITING, {'logagent_k8s_stale_seconds{pod="a"}': '5+0x40',
                      'logagent_k8s_namespace_stale_seconds{pod="a"}': '0+60x40'}), '30m',
     {'LogagentFilesWaiting': [{'pod': 'a'}]})
case('files deferred while every watch is up to date',
     merged(WAITING, {'logagent_k8s_stale_seconds{pod="a"}': '5+0x40',
                      'logagent_cp_client_stale_seconds{pod="a"}': '5+0x40',
                      'logagent_cp_client_synced{pod="a"}': '1+0x40'}), '30m',
     {'LogagentFilesWaiting': [{'pod': 'a'}]})

case('the file limit is reached by rotated files kept open for a sink',
     {'logagent_files_over_limit{pod="a"}': '5+0x40',
      'logagent_files_held_after_rotation{pod="a"}': '37+0x40'}, '20m',
     {'LogagentFileLimitReached': [{'pod': 'a'}]})
case('the file limit is reached by the node\'s log files',
     {'logagent_files_over_limit{pod="a"}': '5+0x40',
      'logagent_files_held_after_rotation{pod="a"}': '0+0x40'}, '20m',
     {'LogagentFileLimitReached': [{'pod': 'a'}]})

STARTS = {'logagent_start_time_seconds{pod="a"}': '0+0x9 600+0x4 900+0x4 1200+0x4 1500+0x40'}
for why in ('OOMKilled', 'Error', 'Completed', 'ContainerCannotRun'):
    case('the agent keeps restarting, last termination reason %s' % why,
         merged(STARTS, {'kube_pod_container_status_last_terminated_reason{pod="a", container="logagent", '
                         'reason="%s"}' % why: '1+0x60',
                         'kube_pod_container_status_last_terminated_reason{pod="a", container="logagent", '
                         'reason="Evicted"}': '0+0x60'}), '30m',
         {'LogagentRestarting': [{'pod': 'a'}]})
case('the agent keeps restarting, with no termination reason available', STARTS, '30m',
     {'LogagentRestarting': [{'pod': 'a'}]})

case('the CPU limit stalls the agent',
     {'logagent_loop_stalled_ms_total{pod="a"}': '0+3000x40',
      'logagent_cgroup_cpu_throttled_ms_total{pod="a"}': '0+20000x40'}, '20m',
     {'LogagentStalled': [{'pod': 'a'}]})
case('the node stalls the agent',
     {'logagent_loop_stalled_ms_total{pod="a"}': '0+3000x40',
      'logagent_cgroup_cpu_throttled_ms_total{pod="a"}': '0+0x40'}, '20m',
     {'LogagentStalled': [{'pod': 'a'}]})

for cause in ('invalid', 'restart_needed', 'conflict', 'unreadable'):
    case('a config reload is refused, cause %s' % cause,
         {'logagent_config_last_reload_successful{pod="a"}': '0+0x40',
          'logagent_config_reload_refused{pod="a", cause="%s"}' % cause: '1+0x40',
          'logagent_config_reload_refused{pod="a", cause="other"}': '0+0x40'}, '12m',
         {'LogagentConfigNotApplied': [{'pod': 'a', 'cause': cause}]})
case('a config reload is refused, and the agent exports no cause',
     {'logagent_config_last_reload_successful{pod="a"}': '0+0x40'}, '12m',
     {'LogagentConfigNotApplied': [{'pod': 'a'}]})
for document in ('overrides', 'logconfig'):
    case('agents refused the pushed %s document' % document,
         {'logagent_pushed_document_refused{namespace="logs", pod="a", document="%s"}' % document: '1+0x40',
          'logagent_pushed_document_refused{namespace="logs", pod="b", document="%s"}' % document: '1+0x40',
          'logagent_pushed_document_refused{namespace="logs", pod="c", document="%s"}' % document: '0+0x40'},
         '30m',
         {'LogagentPushedRulesRefused': [{'namespace': 'logs', 'document': document}]})
case('the metrics registry is full',
     {'logagent_metrics_series_refused_total{pod="a"}': '0+0x5 34+0x35',
      'logagent_metrics_series_refused{pod="a"}': '0+0x5 34+0x35'}, '30m',
     {'LogagentMetricsIncomplete': [{'pod': 'a'}]})


def test(series, at, checks):
    """Returns one promtool test: the series, and the expected alerts at `at`."""
    out = ['  - interval: 1m\n    input_series:\n']
    for key in series:
        out.append("      - series: '%s'\n        values: '%s'\n" % (key, series[key]))
    out.append('    alert_rule_test:\n')
    for alert, instances in checks:
        out.append('      - eval_time: %s\n        alertname: %s\n' % (at, alert))
        if instances:
            out.append('        exp_alerts:\n')
        for labels, notes in instances:
            out.append('          - exp_labels: {%s}\n            exp_annotations:\n'
                       % ', '.join('%s: %s' % (k, json.dumps(labels[k])) for k in sorted(labels)))
            for k in sorted(notes, reverse=True):
                out.append('              %s: >-\n' % k)
                for line in textwrap.wrap(notes[k], 88, break_long_words=False, break_on_hyphens=False):
                    out.append('                %s\n' % line)
    return ''.join(out)


PAIR = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def pairs(text):
    return {k: json.loads('"%s"' % v) for k, v in PAIR.findall(text)}


def found(output):
    """Parses promtool's output into {(file, alert): [(labels, annotations)]}."""
    got, name, alert, inside, labels = {}, None, None, False, None
    for line in output.split('\n'):
        t = line.strip()
        if t.startswith('case file:'):
            name = os.path.basename(t.split(':', 1)[1].strip())
        elif t.startswith('alertname:'):
            alert, inside = t.split(',')[0].split(':')[1].strip(), False
        elif t.startswith('got:['):
            inside = True
            got[(name, alert)] = []
        elif inside and t.startswith('Labels:{'):
            labels = pairs(t)
        elif inside and t.startswith('Annotations:{'):
            got[(name, alert)].append((labels, pairs(t)))
        elif t.startswith(']'):
            inside = False
    return got


def main():
    os.makedirs(WORK, exist_ok=True)
    for f in os.listdir(WORK):
        os.remove(os.path.join(WORK, f))
    head = 'rule_files:\n  - ../../../../%s\nevaluation_interval: 1m\n\ntests:\n' % RULES
    for i, (_, series, at, alerts) in enumerate(CASES):
        with open('%s/%03d.yaml' % (WORK, i), 'w') as f:
            f.write(head + test(series, at, [(a, []) for a in sorted(alerts)]))
    run = subprocess.run(
        [ENGINE, 'run', '--rm', '--entrypoint', 'sh', '-v', '%s:/repo:ro' % os.getcwd(), IMAGE, '-c',
         'for f in /repo/%s/*.yaml; do echo "case file: $f"; promtool test rules "$f" 2>&1; done' % WORK],
        capture_output=True, text=True)
    got = found(run.stdout + run.stderr)
    if not got:
        sys.exit('promtool said nothing that could be read:\n%s' % (run.stdout + run.stderr))
    out = ['# Generated by tools/perf/rules-text.py. Tests the text of each alert, for each\n'
           '# cause it can name. Each case creates the series for one cause, and expects\n'
           '# the text the rules produce from them.\n'
           'rule_files:\n  - ../../%s\nevaluation_interval: 1m\n\ntests:\n' % RULES]
    for i, (name, series, at, alerts) in enumerate(CASES):
        checks = []
        for alert in sorted(alerts):
            have = got.get(('%03d.yaml' % i, alert), [])
            instances = []
            for want in alerts[alert]:
                match = [(l, n) for l, n in have if all(l.get(k) == v for k, v in want.items())]
                if len(match) != 1:
                    sys.exit('%s: %s for %s is firing %d times at %s; firing are %s'
                             % (name, alert, want, len(match), at, [l for l, _ in have]))
                labels = {k: v for k, v in match[0][0].items() if k != 'alertname'}
                instances.append((labels, match[0][1]))
            if len(have) != len(instances):
                sys.exit('%s: %s fires for more than the case names: %s' % (name, alert, [l for l, _ in have]))
            checks.append((alert, instances))
        out.append('  # %s\n%s\n' % (name, test(series, at, checks)))
    with open(OUT, 'w') as f:
        f.write(''.join(out).rstrip('\n') + '\n')
    print('%s: %d cases' % (OUT, len(CASES)))


if __name__ == '__main__':
    main()
