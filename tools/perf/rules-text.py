#!/usr/bin/env python3
"""What each alert says, for each cause it can name.

An alert's summary and description are templates: they read the alert's
labels, and some ask Prometheus a question of their own to say what holds
things up. tools/perf/rules-text.yaml is promtool's test of them -- series
made up for one cause at a time, and the whole text each alert must then
carry -- and tools/perf/rules-test.sh runs it with the other rule tests.

This writes that file. The cases are below; the texts are what promtool says
the rules made of them, so a change to an alert's wording is made in the
rules, written here, and read in the diff of rules-text.yaml:

    python3 tools/perf/rules-text.py            # writes tools/perf/rules-text.yaml
    CONTAINER_ENGINE=docker python3 tools/perf/rules-text.py

A case names the alerts that must be firing at its time, each with the
labels that tell its instances apart; an alert that is not firing, or fires
for anything else, stops this with what it found instead.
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
    """A counter of milliseconds that takes this share of every minute."""
    return '0+%dx%d' % (round(share * 60000), n)


def wait(pod, sink, **shares):
    """A sink's time, by what it waited for: every cause is there from the start."""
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

# (what the case is, its series, when, {alert: [labels of each instance]})
CASES = []


def case(name, series, at, alerts):
    CASES.append((name, series, at, alerts))


for cause in ('resolve', 'connect', 'tls', 'timeout', 'connection', 'auth', 'throttled', 'server',
              'token', 'answer', 'local', 'rejected'):
    case('a sink that cannot deliver: %s' % cause,
         wait('a', 'loki', **{cause: 1.0}), '12m',
         {'LogagentSinkFailing': [{'pod': 'a', 'sink': 'loki', 'cause': cause}]})
case('a sink that fails now one way and now another',
     wait('a', 'loki', connect=0.45, timeout=0.40, batch=0.15), '12m',
     {'LogagentSinkFailing': [{'pod': 'a', 'sink': 'loki', 'cause': 'several'}]})
case('a destination slower than the node writes',
     merged(wait('a', 'loki', request=0.9, batch=0.1),
            {'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0.75),
             'logagent_sink_delay_seconds{pod="a", sink="loki"}': '400+0x40',
             'logagent_unread_bytes{pod="a"}': BEHIND}), '30m',
     {'LogagentSinkSlow': [{'pod': 'a', 'sink': 'loki'}],
      'LogagentLogsLate': [{'pod': 'a', 'sink': 'loki'}],
      'LogagentBacklogGrowing': [{'pod': 'a'}]})
case('records late behind a destination that asks for less',
     merged(wait('a', 'loki', throttled=0.7, request=0.2, batch=0.02),
            {'logagent_sink_delay_seconds{pod="a", sink="loki"}': '400+0x40'}), '30m',
     {'LogagentLogsLate': [{'pod': 'a', 'sink': 'loki'}],
      'LogagentSinkFailing': [{'pod': 'a', 'sink': 'loki', 'cause': 'throttled'}]})
case('records late on an agent that does not say what its sinks wait for',
     {'logagent_sink_delay_seconds{pod="a", sink="loki"}': '400+0x40'}, '30m',
     {'LogagentLogsLate': [{'pod': 'a', 'sink': 'loki'}]})
case('a backlog behind two sinks that are full',
     {'logagent_unread_bytes{pod="a"}': BEHIND,
      'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0.75),
      'logagent_sink_full_ms_total{pod="a", sink="es"}': ms(0.6)}, '30m',
     {'LogagentBacklogGrowing': [{'pod': 'a'}]})
case('a backlog behind the CPU limit',
     {'logagent_unread_bytes{pod="a"}': BEHIND,
      'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0),
      'logagent_cgroup_cpu_periods_total{pod="a"}': '0+600x40',
      'logagent_cgroup_cpu_throttled_periods_total{pod="a"}': '0+300x40',
      'logagent_cpu_ms_total{pod="a"}': ms(0.5)}, '30m',
     {'LogagentBacklogGrowing': [{'pod': 'a'}]})
case('a backlog behind an agent that uses its whole core',
     {'logagent_unread_bytes{pod="a"}': BEHIND,
      'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0),
      'logagent_cgroup_cpu_periods_total{pod="a"}': '0+0x40',
      'logagent_cgroup_cpu_throttled_periods_total{pod="a"}': '0+0x40',
      'logagent_cpu_ms_total{pod="a"}': ms(0.97)}, '30m',
     {'LogagentBacklogGrowing': [{'pod': 'a'}]})
case('a backlog nothing here accounts for',
     {'logagent_unread_bytes{pod="a"}': BEHIND,
      'logagent_sink_full_ms_total{pod="a", sink="loki"}': ms(0),
      'logagent_cpu_ms_total{pod="a"}': ms(0.05)}, '30m',
     {'LogagentBacklogGrowing': [{'pod': 'a'}]})


def test(series, at, checks):
    """One promtool test: the series, and what each alert must be at `at`."""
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
    """What promtool got, for each file and alert: [(labels, annotations)]."""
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
    out = ['# Written by tools/perf/rules-text.py: what each alert says, for each cause it can\n'
           '# name. The series of a case are its cause; the text is what the rules made of them.\n'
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
