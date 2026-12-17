#!/usr/bin/env python3
"""Writes a promtool test of the operations dashboard's numbers to stdout.

    python3 tools/perf/dashboard-test.py [dashboard.json] > tools/perf/data/dashboard-test.yaml

tools/perf/rules-test.sh runs this script and then promtool. The queries are
read from charts/logagent/files/dashboards/logagent-operations.json, so the
test checks the queries the dashboard runs. The thresholds are read from there
too. A number is "not green" from its second threshold on.

Each case starts from three healthy processes: agents a and b, and control
plane c. Then one thing is made wrong, on a or on c. The case lists the alerts
that must be firing 90 minutes in, and the numbers that must have left green
by then. Every other alert must be silent and every other number green. The
table of firing alerts must list exactly the firing alerts. The series match
what an agent exports. A series that the agent creates when it counts its
first event does not exist before that, and starts at that count. Each alert
has its own case, so the test checks that every alert's condition shows in one
of the numbers.
"""
import json
import sys

DASHBOARD = sys.argv[1] if len(sys.argv) > 1 else 'charts/logagent/files/dashboards/logagent-operations.json'
RULES = '../../../charts/logagent/files/prometheus-rules.yaml'
AT = '90m'
PODS = {'a': 'node="n1", role="agent"', 'b': 'node="n2", role="agent"',
        'c': 'node="n1", role="control_plane"'}
MIB = 1024 * 1024


def s(name, pod, more=''):
    """Returns a series of a process, with the labels a scrape adds to every series."""
    return '%s{pod="%s", %s%s}' % (name, pod, PODS[pod], ', ' + more if more else '')


FLAT0, RISING = '0+0x120', '0+60x120'
# A milliseconds counter that grows by 60000 each minute, so it counts all of
# the time.
ALL_OF_IT = '0+60000x120'
# A series the agent creates when it counts the first event, as it does for
# each file and level of logagent_records_dropped_total. The series is absent
# and then appears with a count. BORN_RISING appears 30 minutes in and keeps
# rising. BORN_ONCE appears five minutes before the numbers are read and never
# changes.
BORN_RISING, BORN_ONCE = '_x30 4+2x90', '_x85 7+0x35'
# The start time of a process that restarted an hour in.
AGAIN = '0+0x59 3600+0x60'
# The uptime of a process that started at the first sample (UP), and of one
# that restarted an hour in (UP_AGAIN).
UP, UP_AGAIN = '0+60x120', '0+60x58 0+60x61'


def then(value):
    return '0+0x59 %d+0x60' % value


def well():
    w = {}
    for p in PODS:
        w[s('logagent_start_time_seconds', p)] = FLAT0
        w[s('logagent_uptime_seconds', p)] = UP
        w[s('logagent_config_last_reload_successful', p)] = '1+0x120'
        w[s('logagent_config_reload_refused', p, 'cause="invalid"')] = FLAT0
        for document in ('overrides', 'logconfig'):
            w[s('logagent_pushed_document_refused', p, 'document="%s"' % document)] = FLAT0
        w[s('logagent_loop_stalled_ms_total', p)] = FLAT0
        w[s('logagent_metrics_series_refused_total', p)] = FLAT0
        w[s('logagent_metrics_series_refused', p)] = FLAT0
        w[s('logagent_sandbox_info', p, 'layer="landlock", state="in_force"')] = '1+0x120'
        w[s('logagent_sandbox_info', p, 'layer="seccomp", state="off"')] = '1+0x120'
    for p in ('a', 'b'):
        w[s('logagent_sink_sent_total', p, 'sink="loki"')] = '0+600x120'
        w[s('logagent_sink_dropped_total', p, 'sink="loki", reason="rejected"')] = FLAT0
        # Records dropped at shutdown are read again by the next start, and
        # records dropped by a routing rule were dropped as configured.
        # Neither is a loss.
        w[s('logagent_sink_dropped_total', p, 'sink="loki", reason="shutdown"')] = RISING
        w[s('logagent_records_dropped_total', p, 'reason="routing_rule", level="debug"')] = RISING
        w[s('logagent_deleted_bytes_abandoned_total', p, 'cause="budget"')] = FLAT0
        w[s('logagent_bytes_gone_undelivered_total', p)] = FLAT0
        w[s('logagent_sink_delay_seconds', p, 'sink="loki"')] = '2+0x120'
        w[s('logagent_unread_bytes', p)] = '4096+0x120'
        # A sink that keeps up. It fills a batch most of the time, has a
        # request in flight the rest of the time, and its queue is never full.
        w[s('logagent_sink_wait_ms_total', p, 'sink="loki", cause="batch"')] = '0+45000x120'
        w[s('logagent_sink_wait_ms_total', p, 'sink="loki", cause="request"')] = '0+15000x120'
        w[s('logagent_sink_wait_ms_total', p, 'sink="loki", cause="server"')] = FLAT0
        w[s('logagent_sink_wait_ms_total', p, 'sink="loki", cause="auth"')] = FLAT0
        w[s('logagent_sink_full_ms_total', p, 'sink="loki"')] = FLAT0
        w[s('logagent_cp_client_stale_seconds', p)] = '5+0x120'
        w[s('logagent_file_open_errors_total', p, 'cause="permission"')] = FLAT0
        w[s('logagent_dir_read_errors_total', p, 'cause="permission"')] = FLAT0
        w[s('logagent_read_errors_total', p)] = FLAT0
        w[s('logagent_watch_errors_total', p, 'cause="limit"')] = FLAT0
        w[s('logagent_file_limit_hits_total', p)] = FLAT0
        w[s('logagent_files_deferred', p)] = FLAT0
        w[s('logagent_checkpoint_write_failures_total', p, 'cause="no_space"')] = FLAT0
        w[s('logagent_reread_bytes_total', p, 'why="no_positions"')] = FLAT0
        # A file that was replaced under the same name. Its lines are sent
        # again, which is not a problem.
        w[s('logagent_reread_bytes_total', p, 'why="another_file"')] = '500+0x120'
        w[s('logagent_logconfig_resources_left_out', p)] = FLAT0
        w[s('logagent_overlay_errors_total', p)] = FLAT0
        w[s('logagent_logconfig_errors_total', p)] = FLAT0
        w[s('logagent_resident_memory_bytes', p)] = '4000000+0x120'
    w[s('logagent_k8s_stale_seconds', 'c')] = '10+0x120'
    w[s('logagent_cp_logconfig_stale_seconds', 'c')] = '10+0x120'
    w[s('logagent_cp_logconfig_available', 'c')] = '1+0x120'
    w[s('logagent_k8s_pods_refused_total', 'c')] = FLAT0
    w[s('logagent_k8s_pods_refused', 'c')] = FLAT0
    w[s('logagent_cp_connects_denied_total', 'c', 'cause="token"')] = FLAT0
    w[s('logagent_cp_connects_denied_total', 'c', 'cause="unknown_pod"')] = FLAT0
    w[s('logagent_cp_logconfigs_rejected', 'c')] = FLAT0
    # A control plane caches every pod of the cluster, so it uses more memory
    # than an agent. The memory number shows agents only.
    w[s('logagent_resident_memory_bytes', 'c')] = '50000000+0x120'
    return w


# (name, series changed from well(), alerts firing, numbers not green)
CASES = [
    ('all is well', {}, [], []),
    ('a sink discards records',
     {s('logagent_sink_dropped_total', 'a', 'sink="loki", reason="rejected"'): RISING},
     ['RecordsDropped'], ['Lost']),
    ('no memory for records',
     {s('logagent_records_dropped_total', 'a', 'reason="out_of_memory", level="info"'): BORN_RISING},
     ['RecordsLostToMemory'], ['Lost']),
    # Seven records lost at once, and no more. The only trace is a series
    # that starts at seven, which increase() does not see.
    ('no memory for a burst of records',
     {s('logagent_records_dropped_total', 'a', 'reason="out_of_memory", level="error"'): BORN_ONCE},
     ['RecordsLostToMemory'], ['Lost']),
    ('deleted files let go unread',
     {s('logagent_deleted_bytes_abandoned_total', 'a', 'cause="budget"'): RISING},
     ['BacklogAbandoned'], ['Lost unread']),
    ('a start finds files gone',
     {s('logagent_start_time_seconds', 'a'): AGAIN,
      s('logagent_uptime_seconds', 'a'): UP_AGAIN,
      s('logagent_bytes_gone_undelivered_total', 'a'): then(4096)},
     ['LogsGoneUndelivered'], ['Lost unread']),
    # What the agent found at startup stays in its counters while it runs.
    # The alert fires only in the first hour. The dashboard shows it while
    # the start is in the time range.
    ('files a start found gone, long ago',
     {s('logagent_bytes_gone_undelivered_total', 'a'): '4096+0x120'},
     [], []),
    ('a start without its positions, long ago',
     {s('logagent_reread_bytes_total', 'a', 'why="no_positions"'): '1000000+0x120'},
     [], []),
    ('records wait a minute and a half',
     {s('logagent_sink_delay_seconds', 'a', 'sink="loki"'): '100+0x120'},
     [], ['Oldest waiting']),
    ('records wait past five minutes',
     {s('logagent_sink_delay_seconds', 'a', 'sink="loki"'): '400+0x120'},
     ['LogsLate'], ['Oldest waiting']),
    ('a backlog that holds',
     {s('logagent_unread_bytes', 'a'): '%d+0x120' % (20 * MIB)},
     [], ['Unread backlog']),
    ('a backlog that grows',
     {s('logagent_unread_bytes', 'a'): '%d+%dx120' % (70 * MIB, MIB)},
     ['Backlog'], ['Unread backlog']),
    ('a backlog that has stopped growing',
     {s('logagent_unread_bytes', 'a'): '%d+0x120' % (200 * MIB)},
     ['Backlog'], ['Unread backlog']),
    ('a destination that is down',
     {s('logagent_sink_wait_ms_total', 'a', 'sink="loki", cause="server"'): ALL_OF_IT,
      s('logagent_sink_wait_ms_total', 'a', 'sink="loki", cause="batch"'): FLAT0,
      s('logagent_sink_wait_ms_total', 'a', 'sink="loki", cause="request"'): FLAT0,
      s('logagent_sink_full_ms_total', 'a', 'sink="loki"'): ALL_OF_IT},
     ['SinkFailing'], ['Sinks held up']),
    # A request fails now and then and is retried. Retries take 1% of the
    # time.
    ('a destination that fails a request now and then',
     {s('logagent_sink_wait_ms_total', 'a', 'sink="loki", cause="server"'): '0+600x120'},
     [], []),
    ('a destination slower than the node writes',
     {s('logagent_sink_wait_ms_total', 'a', 'sink="loki", cause="batch"'): '0+3000x120',
      s('logagent_sink_wait_ms_total', 'a', 'sink="loki", cause="request"'): '0+57000x120',
      s('logagent_sink_full_ms_total', 'a', 'sink="loki"'): '0+48000x120'},
     ['SinkSlow'], ['Sinks held up']),
    ('a process that keeps starting',
     {s('logagent_start_time_seconds', 'a'): '0+0x59 3600+0x4 3900+0x4 4200+0x4 4500+0x4 4800+0x40'},
     ['Restarting'], ['Processes/unwell']),
    # Stopped for 15 minutes, and back five minutes before the numbers are
    # read. No sample in the ten-minute window is from before the stop.
    ('a process back from a stop longer than the window',
     {s('logagent_loop_stalled_ms_total', 'a'): '0+0x70 stale _x14 900000+0x34'},
     ['Stalled'], ['Processes/unwell']),
    ('a process that is not running',
     {s('logagent_loop_stalled_ms_total', 'a'): '0+3000x120'},
     ['Stalled'], ['Processes/unwell']),
    ('a metrics registry with no room',
     {s('logagent_metrics_series_refused_total', 'a'): '34+0x120',
      s('logagent_metrics_series_refused', 'a'): '34+0x120'},
     ['MetricsIncomplete'], ['Processes/unwell']),
    ('a sandbox layer that is not there',
     {s('logagent_sandbox_info', 'a', 'layer="seccomp", state="off"'): None,
      s('logagent_sandbox_info', 'a', 'layer="seccomp", state="unavailable"'): '1+0x120'},
     ['SandboxUnavailable'], ['Processes/unwell']),
    ('a pod watch gone quiet',
     {s('logagent_k8s_stale_seconds', 'c'): '400+0x120'},
     ['EnrichmentStale'], ['Metadata trouble']),
    ('the LogConfig watch gone quiet',
     {s('logagent_cp_logconfig_stale_seconds', 'c'): '400+0x120'},
     ['LogConfigStale'], ['Metadata trouble']),
    # In a cluster without the CRD, the control plane checks about every five
    # minutes. Each check gets a valid response from the apiserver, so nothing
    # is wrong.
    ('no LogConfig CRD in the cluster',
     {s('logagent_cp_logconfig_available', 'c'): FLAT0,
      s('logagent_cp_logconfig_stale_seconds', 'c'): '0+60x6 0+60x6 0+60x6 0+60x6 0+60x6 0+60x6 0+60x6 0+60x6 '
                                                     '0+60x6 0+60x6 0+60x6 0+60x6 0+60x6 0+60x6 0+60x6 0+60x6 '
                                                     '0+60x6 0+60x6'},
     [], []),
    ('an agent that hears nothing from the control plane',
     {s('logagent_cp_client_stale_seconds', 'a'): '400+0x120'},
     ['ControlPlaneStale'], ['Metadata trouble']),
    ('a namespace watch gone quiet',
     {s('logagent_k8s_namespace_stale_seconds', 'c'): '400+0x120',
      s('logagent_k8s_namespace_lists_total', 'c'): '1+0x120'},
     ['NamespacesNotRead'], ['Metadata trouble']),
    ('namespaces that may not be listed',
     {s('logagent_k8s_namespace_errors_total', 'a', 'cause="forbidden"'): RISING,
      s('logagent_k8s_namespace_lists_total', 'a'): FLAT0},
     ['NamespacesNotRead'], ['Metadata trouble']),
    ('a pod cache with no room',
     {s('logagent_k8s_pods_refused_total', 'c'): '3+0x120',
      s('logagent_k8s_pods_refused', 'c'): '3+0x120'},
     ['PodCacheFull'], ['Metadata trouble']),
    ('a control plane that refuses agents',
     {s('logagent_cp_connects_denied_total', 'c', 'cause="token"'): RISING},
     ['ControlPlaneRefusing'], ['Metadata trouble']),
    # An agent that connects before the control plane has seen its pod is
    # refused once and connects again. Every agent that starts does this, and
    # a rollout of all agents is not a problem.
    ('agents refused once as they start',
     {s('logagent_cp_connects_denied_total', 'c', 'cause="unknown_pod"'): '0+0x87 2+0x32'},
     [], []),
    # Agents that retry every twelve minutes (a reconnect_max of ten plus
    # jitter) and are refused every time.
    ('a control plane that refuses agents that seldom ask',
     {s('logagent_cp_connects_denied_total', 'c', 'cause="token"'):
      '0+0x5 4+0x11 8+0x11 12+0x11 16+0x11 20+0x11 24+0x11 28+0x11 32+0x30'},
     ['ControlPlaneRefusing'], ['Metadata trouble']),
    # Agents that were refused for two minutes, 15 minutes ago. The refusals
    # fall where the rule's two 15-minute windows meet, so each window sees
    # one.
    ('agents refused as they started a quarter of an hour ago',
     {s('logagent_cp_connects_denied_total', 'c', 'cause="unknown_pod"'): '0+0x74 2+0x1 5+0x43'},
     [], []),
    # Problems a scan found an hour ago. The failed attempts were counted
    # then and not since.
    ('a pods directory that cannot be listed',
     {s('logagent_dir_read_errors_total', 'a', 'cause="permission"'): '0+0x29 1+0x90',
      s('logagent_dirs_unreadable', 'a', 'cause="permission"'): '0+0x29 1+0x90'},
     ['LogFilesUnreadable'], ['File trouble']),
    ('log files that cannot be opened',
     {s('logagent_file_open_errors_total', 'a', 'cause="permission"'): '0+0x29 2+0x90',
      s('logagent_files_unreadable', 'a', 'cause="permission"'): '0+0x29 2+0x90'},
     ['LogFilesUnreadable'], ['File trouble']),
    ('log files that cannot be read',
     {s('logagent_read_errors_total', 'a'): '0+0x29 1+0x90',
      s('logagent_files_unreadable', 'a', 'cause="read"'): '0+0x29 1+0x90'},
     ['LogFilesUnreadable'], ['File trouble']),
    ('watches that cannot be set',
     {s('logagent_watch_errors_total', 'a', 'cause="limit"'): '0+0x29 3+0x90',
      s('logagent_watches_unset', 'a', 'cause="limit"'): '0+0x29 3+0x90'},
     ['WatchesFailing'], ['File trouble']),
    ('as many files open as may be',
     {s('logagent_file_limit_hits_total', 'a'): '0+0x29 4+0x90',
      s('logagent_files_over_limit', 'a'): '0+0x29 4+0x90'},
     ['FileLimitReached'], ['File trouble']),
    # A file that could not be opened at one scan but could at the next, and
    # files over the limit for a few minutes. Neither alert fires, and the
    # number stays green.
    ('a file that could not be opened for three minutes',
     {s('logagent_file_open_errors_total', 'a', 'cause="descriptors"'): '0+0x86 9+0x33',
      s('logagent_files_unreadable', 'a', 'cause="descriptors"'): '0+0x86 1+0x33'},
     [], []),
    ('files past the limit for six minutes',
     {s('logagent_file_limit_hits_total', 'a'): '0+0x83 30+0x36',
      s('logagent_files_over_limit', 'a'): '0+0x83 5+0x36',
      s('logagent_watch_errors_total', 'a', 'cause="memory"'): '0+0x83 30+0x36',
      s('logagent_watches_unset', 'a', 'cause="memory"'): '0+0x83 5+0x36'},
     [], []),
    # Files are deferred for a moment whenever a pod starts. The alert is
    # still pending, and the table of firing alerts has no row for it.
    ('files held unread for five minutes',
     {s('logagent_files_deferred', 'a'): '0+0x84 3+0x35'},
     [], []),
    ('files held unread',
     {s('logagent_files_deferred', 'a'): '3+0x120'},
     ['FilesWaiting'], ['File trouble']),
    ('a positions file that cannot be written',
     {s('logagent_checkpoint_write_failures_total', 'a', 'cause="no_space"'): RISING},
     ['PositionsNotWritten'], ['File trouble']),
    # Counted when the agent started, before the first scrape. The series
    # appears with its count five minutes before the numbers are read.
    ('a remembered document that could not be read at the start',
     {s('logagent_checkpoint_write_failures_total', 'c', 'cause="permission"'): '_x85 1+0x35'},
     ['PositionsNotWritten'], ['File trouble']),
    ('a start without its positions',
     {s('logagent_start_time_seconds', 'a'): AGAIN,
      s('logagent_uptime_seconds', 'a'): UP_AGAIN,
      s('logagent_reread_bytes_total', 'a', 'why="no_positions"'): then(1000000)},
     ['PositionsNotRead'], ['File trouble']),
    ('a reload that was refused',
     {s('logagent_config_last_reload_successful', 'a'): '0+0x120',
      s('logagent_config_reload_refused', 'a', 'cause="invalid"'): '1+0x120'},
     ['ConfigNotApplied'], ['Config not applied']),
    ('a LogConfig held to be invalid',
     {s('logagent_cp_logconfigs_rejected', 'c'): '2+0x120'},
     ['LogConfigRejected'], ['Config not applied']),
    # Refused once, 90 minutes before the numbers are read, and not fixed
    # since.
    ('a pushed override refused',
     {s('logagent_overlay_errors_total', 'a'): '1+0x120',
      s('logagent_pushed_document_refused', 'a', 'document="overrides"'): '1+0x120'},
     ['PushedRulesRefused'], ['Config not applied']),
    ('a pushed LogConfig document refused',
     {s('logagent_logconfig_errors_total', 'a'): '1+0x120',
      s('logagent_pushed_document_refused', 'a', 'document="logconfig"'): '1+0x120'},
     ['PushedRulesRefused'], ['Config not applied']),
    ('a LogConfig left out',
     {s('logagent_logconfig_resources_left_out', 'a'): '1+0x120'},
     ['LogConfigLeftOut'], ['Config not applied']),
    ('an agent near its memory budget',
     {s('logagent_resident_memory_bytes', 'a'): '30000000+0x120'},
     [], ['Memory, top agent']),
]
# The table of firing alerts has one row per alert, pod and sink. The value
# is the time the alert started, in milliseconds. LogagentSinkFailing names
# its cause in its text, not in a label of the row.
TABLE_CASE = 'a destination that is down'
TABLE_ROWS = ['{alertname="LogagentSinkFailing", pod="a", sink="loki"}']
# The alert starts five minutes in, when the cause covers half of the
# ten-minute window.
TABLE_SINCE = 300000
# The graph line for lost records, in the case that loses records once, at
# minute 85. The line is above zero a minute later, for the two minutes the
# rate covers, and back at zero after that.
LINE_CASE = 'no memory for a burst of records'
LINE = ('Delivered, by sink, and lost', 'lost')
LINE_AT = (('86m', 1), ('90m', 0))


def grafana(expr):
    for var, value in (('$__rate_interval_ms', '120000'), ('$__rate_interval', '2m'),
                       ('$__range_s', '3600'), ('$__range', '1h'),
                       ('$node', '.*')):
        expr = expr.replace(var, value)
    return expr


def numbers(dashboard):
    """Returns every stat number that has a non-green threshold.

    Each entry is (name, query, value at which the number stops being green).
    """
    out = []
    for panel in dashboard['panels']:
        if panel['type'] != 'stat':
            continue
        for t in panel['targets']:
            steps = panel['fieldConfig']['defaults']['thresholds']['steps']
            for o in panel['fieldConfig']['overrides']:
                if o['matcher'] == {'id': 'byName', 'options': t.get('legendFormat')}:
                    steps = next(p['value']['steps'] for p in o['properties'] if p['id'] == 'thresholds')
            if len(steps) < 2:
                continue
            name = panel['title'] + ('/' + t['legendFormat'] if len(panel['targets']) > 1 else '')
            out.append((name, grafana(t['expr']), steps[1]['value']))
    return out


def block(text, indent):
    return ''.join(' ' * indent + line + '\n' for line in text.split('\n'))


def main():
    dashboard = json.load(open(DASHBOARD))
    tiles = numbers(dashboard)
    table = grafana(next(p for p in dashboard['panels'] if p['type'] == 'table')['targets'][0]['expr'])
    names = [n for n, _, _ in tiles]
    line = grafana(next(t['expr'] for p in dashboard['panels'] if p['title'] == LINE[0]
                        for t in p['targets'] if t.get('legendFormat') == LINE[1]))
    rules = open('charts/logagent/files/prometheus-rules.yaml').read()
    out = ['# Written by tools/perf/dashboard-test.py from %s.\n' % DASHBOARD,
           'rule_files:\n  - %s\nevaluation_interval: 1m\n\ntests:\n' % RULES]
    covered = set()
    for name, wrong, alerts, amber in CASES:
        for a in alerts:
            if '- alert: Logagent%s\n' % a not in rules:
                sys.exit('%s: no alert Logagent%s in the rules' % (name, a))
        for n in amber:
            if n not in names:
                sys.exit('%s: no number "%s" on the dashboard; it has %s' % (name, n, names))
        covered.update(alerts)
        amber = set(amber) | ({'Alerts firing'} if alerts else set())
        series = well()
        for key, values in wrong.items():
            if values is None:
                del series[key]
            else:
                series[key] = values
        out.append('  # %s\n  - interval: 1m\n    input_series:\n' % name)
        for key in sorted(series):
            out.append("      - series: '%s'\n        values: '%s'\n" % (key, series[key]))
        out.append('    promql_expr_test:\n')
        out.append('      - expr: group by (alertname) (ALERTS{alertstate="firing"})\n'
                   '        eval_time: %s\n' % AT)
        if alerts:
            out.append('        exp_samples:\n')
            for a in sorted(alerts):
                out.append("          - labels: '{alertname=\"Logagent%s\"}'\n            value: 1\n" % a)
        for n, expr, at in tiles:
            out.append('      # %s\n      - expr: |\n%s' % (n, block('(\n%s\n) >= bool %r' % (expr, at), 10)))
            out.append("        eval_time: %s\n        exp_samples:\n          - labels: '{}'\n"
                       "            value: %d\n" % (AT, 1 if n in amber else 0))
        # The table lists exactly the alerts that are firing.
        out.append('      - expr: |\n%s        eval_time: %s\n'
                   % (block('group by (alertname) (\n%s\n)' % table, 10), AT))
        if alerts:
            out.append('        exp_samples:\n')
            for a in sorted(alerts):
                out.append("          - labels: '{alertname=\"Logagent%s\"}'\n            value: 1\n" % a)
        if name == LINE_CASE:
            for at, off_the_floor in LINE_AT:
                out.append('      # the line "%s" of "%s"\n      - expr: |\n%s'
                           % (LINE[1], LINE[0], block('(\n%s\n) > bool 0' % line, 10)))
                out.append("        eval_time: %s\n        exp_samples:\n          - labels: '{}'\n"
                           "            value: %d\n" % (at, off_the_floor))
        if name == TABLE_CASE:
            out.append('      - expr: |\n%s        eval_time: %s\n        exp_samples:\n' % (block(table, 10), AT))
            for row in TABLE_ROWS:
                out.append("          - labels: '%s'\n            value: %d\n" % (row, TABLE_SINCE))
        out.append('\n')
    every = set(line.split('Logagent', 1)[1] for line in rules.split('\n') if '- alert: Logagent' in line)
    if every - covered:
        sys.exit('alerts with no case here: %s' % ', '.join(sorted(every - covered)))
    sys.stdout.write(''.join(out))


if __name__ == '__main__':
    main()
