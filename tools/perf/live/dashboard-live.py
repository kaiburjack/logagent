#!/usr/bin/env python3
"""Runs every query of the dashboards against a running Prometheus, as
Grafana would.

    kubectl --context kind-logagent -n monitoring port-forward svc/prometheus 9090:9090 &
    python3 tools/perf/live/dashboard-live.py [--prometheus http://127.0.0.1:9090] [dashboard.json ...]

scripts/metrics-doc.py checks the queries against the source: the metric
names, the labels, and that counters are read as rates. This script checks
them against a running fleet. A query that Prometheus rejects is an error. A
query that returns no series is listed, so that it can be compared with what
the fleet is doing. A panel of failures is empty on a fleet that has none,
and in Grafana it looks the same as a panel that is empty for another reason.

For each query, prints the number of series it returns now and one of them.
The variables are set to every node, app, container and level. The rate
interval is four scrapes of --scrape seconds (default 5, as in the
development cluster).
"""
import glob
import json
import os
import sys
import urllib.parse
import urllib.request

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..')


def option(name, default):
    if name in sys.argv:
        at = sys.argv.index(name)
        value = sys.argv[at + 1]
        del sys.argv[at:at + 2]
        return value
    return default


PROMETHEUS = option('--prometheus', 'http://127.0.0.1:9090')
SCRAPE = int(option('--scrape', '5'))
RANGE = option('--range', '1h')
SECONDS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}[RANGE[-1]] * int(RANGE[:-1])


def as_grafana(expr):
    for word, value in (('$__rate_interval_ms', str(4000 * SCRAPE)),
                        ('$__rate_interval', '%ds' % (4 * SCRAPE)), ('$__range_s', str(SECONDS)),
                        ('$__range', RANGE), ('$__interval', '%ds' % (4 * SCRAPE)),
                        ('$node', '.*'), ('$app', '.*'), ('$container', '.*'),
                        ('$level', '.*')):
        expr = expr.replace(word, value)
    return expr


def ask(expr):
    url = '%s/api/v1/query?%s' % (PROMETHEUS, urllib.parse.urlencode({'query': expr}))
    try:
        with urllib.request.urlopen(url, timeout=30) as answer:
            body = json.load(answer)
    except urllib.error.HTTPError as e:
        body = json.load(e)
    if body.get('status') != 'success':
        return None, body.get('error', 'no answer')
    result = body['data']['result']
    if body['data']['resultType'] == 'scalar':
        return [({}, result[1])], None
    return [(r['metric'], r['value'][1]) for r in result], None


def panels_of(node):
    for p in node.get('panels', []):
        if p.get('type') != 'row':
            yield p
        yield from panels_of(p)


def main():
    paths = sys.argv[1:] or sorted(glob.glob(os.path.join(
        ROOT, 'charts/logagent/files/dashboards/*.json')))
    refused = 0
    for path in paths:
        dashboard = json.load(open(path))
        print('== %s' % os.path.basename(path))
        for panel in panels_of(dashboard):
            for target in panel.get('targets', []):
                expr = as_grafana(target['expr'])
                series, error = ask(expr)
                where = '%s / %s' % (panel['title'], target.get('refId', '?'))
                if error:
                    refused += 1
                    print('REFUSED  %s: %s\n         %s' % (where, error, expr))
                elif not series:
                    print('nothing  %s' % where)
                else:
                    labels, value = series[0]
                    labels = ','.join('%s=%s' % kv for kv in sorted(labels.items())
                                      if kv[0] != '__name__')
                    print('%7d  %s: %s {%s}' % (len(series), where, value, labels[:90]))
    if refused:
        sys.exit('%d queries refused' % refused)


if __name__ == '__main__':
    main()
