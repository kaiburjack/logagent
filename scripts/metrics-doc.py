#!/usr/bin/env python3
"""Writes docs/metrics.md from the metrics that the source defines, and checks
that the dashboards, alert rules and docs agree with them.

    scripts/metrics-doc.py            write docs/metrics.md
    scripts/metrics-doc.py --check    fail if the file is out of date, or if
                                      any check below fails
    scripts/metrics-doc.py --json     print the families, for another tool
    scripts/metrics-doc.py --queries  print every dashboard query as a
                                      recording rule, for promtool to parse
                                      (tools/perf/rules-test.sh)

The script reads every family from src/*.c, where it is registered: its name,
its type, its label keys and its help text. The help text is what a scrape
shows. So the reference contains only what the agent defines. A
registration that the script cannot read is an error. It is never silently
left out.

Besides checking that the file is current, --check checks that:

  - a counter's name ends in _total, and no other name does.
  - each name is registered with one type, one help text and one set of
    labels.
  - every family is used by a panel of a dashboard under
    charts/logagent/files/dashboards.
  - every logagent_* name in the dashboards' queries, the alert rules and
    the documentation is a family. A name followed by * must be the start
    of one.
  - in a dashboard query:
      - each label matcher on a family uses a label that the family has.
      - each value matched on one of the family's own labels is a string
        literal in the source.
      - a counter is read through rate(), increase() or similar, and a gauge
        is not.
      - each label the query groups or joins by is a label of a series it
        reads.
      - each label in the legend is a label that the query keeps.
  - every query filters by the dashboard's Node variable, except for the
    control plane's own families, because the control plane does not run
    per node.
  - a sum of logagent_sink_dropped_total over its reasons leaves out
    `shutdown`. Records dropped at shutdown are read again at the next
    start, so they are not lost.
  - panels with the same title in two dashboards use the same queries.
  - a counter that the agent counts at startup, before the first scrape, is
    read as a plain value and never through rate().
  - a loss counted in a series that is created with its first count
    (logagent_records_dropped_total{reason="out_of_memory"}) is summed
    together with the series' starting value, in dashboards and in alert
    rules.
  - a total over the dashboard's time range is queried once, at the end of
    the range, and is not drawn as a line.
  - a panel filters either all of its lines by Level, App or Container, or
    none of them.
  - each word that a panel's description puts in *emphasis* is the name of
    a panel, a row, a variable or a line of a dashboard.
  - a panel that draws several lines shows its legend.
  - the number of families fits the registry (METRICS_MAX_FAMILIES in
    src/metrics.c).

The Lint workflow runs this script, and so does tools/perf/lint.sh on a
workstation.
"""
import glob
import json
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
DOC = 'docs/metrics.md'
DASHBOARDS = 'charts/logagent/files/dashboards/*.json'
RULES = 'charts/logagent/files/prometheus-rules.yaml'

# The section of docs/metrics.md that lists a family, chosen by the file that
# registers it. A file that registers a family but is missing here is an
# error, so that every section is chosen on purpose. A family named
# logagent_cp_* goes in the control plane section, whatever file registers
# it. The exception is logagent_cp_client_*, which is the agent's side of its
# subscription to the control plane.
SECTIONS = [
    ('Reading log files', ['watcher.c', 'tailer.c', 'checkpoint.c']),
    ('Records', ['pipeline.c']),
    ('Delivery', ['sink.c', 'sink_lanes.c', 'sink_loki.c', 'sink_es.c', 'sink_gcp.c',
                  'sink_otlp.c']),
    ('Connections', ['conn.c']),
    ('Pod metadata', ['k8s.c', 'podcache.c', 'cpclient.c']),
    ('Control plane', ['cpserver.c', 'cpstore.c', 'lcstore.c']),
    ('The process', ['main.c', 'server.c']),
]

# Labels that a series has but its family does not declare. `role` is on
# every series (metrics_global_label). The scrape adds the others to each
# target (deploy/dev/prometheus.yaml, the chart's ServiceMonitor). `container`
# and `app` are not in this set, because they belong to workload families.
TARGET_LABELS = {'role', 'job', 'instance', 'namespace', 'pod', 'node', 'service', 'endpoint',
                 'cluster'}

# PromQL functions that turn a counter into a rate or a difference.
OVER_TIME_OF_A_COUNTER = {'rate', 'irate', 'increase', 'resets', 'changes'}

# Counters that a dashboard may read as plain values. The agent counts these
# once, at startup, and the value itself is the result.
FOUND_AT_START = {
    'logagent_rotated_files_read_total', 'logagent_rotated_bytes_read_total',
    'logagent_files_reread_total', 'logagent_reread_bytes_total',
    'logagent_files_gone_undelivered_total', 'logagent_bytes_gone_undelivered_total',
    'logagent_file_shrinks_total',
}
# Counters whose series can start above zero, with the functions that must
# not read them without the starting value.
#
# A loss (reason="out_of_memory") is counted in series per file and level.
# Such a series is created when its first record is counted, so it starts at
# that count. increase()
# and rate() see only what comes after. A query that sums the loss must add
# the starting value of each series that is new in the window. That value is
# the series' minimum in the window, for a series that did not exist one
# window earlier (BORN_TERM).
#
# A checkpoint write failure can be counted as the agent starts, before the
# first scrape, in a series that keeps counting while the agent runs. Its
# rate is drawn as it is. A query that asks how many failures there were
# (increase()) must add the starting value.
BORN_WITH_A_COUNT = {
    'logagent_records_dropped_total{reason="out_of_memory"': ('rate', 'increase'),
    'logagent_checkpoint_write_failures_total': ('increase',),
}
BORN_TERM = re.compile(r'min_over_time\(\s*(logagent_\w+)(?:\{[^}]*\})?\s*\[[^\]]+\]\s*\)'
                       r'\s*unless\s+\1(?:\{[^}]*\})?\s*offset\s+\S+')
# Words that a panel's description may put in *emphasis* although they name
# nothing on a dashboard.
PLAIN_EMPHASIS = {'how many', 'leak', 'churn'}
RANGE_TOTAL = re.compile(r'\[\$__range\]')
DRAWN_OVER_TIME = {'timeseries', 'barchart', 'heatmap', 'state-timeline', 'status-history'}
# Counters that one panel may read as plain values, keyed by (panel title,
# family), with a note on why. Most of these panels only check whether the
# counter exists or is still zero.
AS_IT_STANDS = {
    ('Metadata trouble', 'logagent_k8s_namespace_lists_total'): 'no list has succeeded yet',
    ('Processes', 'logagent_loop_stalled_ms_total'): 'against the count from before a stop',
    ('Elasticsearch backpressure', 'logagent_es_bulks_total'): 'the sinks that are Elasticsearch',
    ('OTLP records refused', 'logagent_otlp_exports_total'): 'the sinks that are OTLP',
    ('Time to open a connection', 'logagent_connect_ms_total'): 'a mean since the process started',
    ('Time to open a connection', 'logagent_connections_total'): 'a mean since the process started',
}



def section_of(family):
    name = family['name']
    if name.startswith('logagent_cp_') and not name.startswith('logagent_cp_client_'):
        return 'Control plane'
    for title, files in SECTIONS:
        if family['file'] in files:
            return title
    raise Unreadable('no section in scripts/metrics-doc.py for %s' % family['file'])


# Grafana variables, which Grafana replaces before it sends a query to
# Prometheus.
GRAFANA_WORDS = re.compile(r'\$(?:\{[a-zA-Z_:]+\}|[a-zA-Z_]+)')
AGGREGATIONS = ('sum', 'min', 'max', 'avg', 'count', 'group', 'stddev', 'stdvar', 'quantile',
                'count_values')

TOKEN = re.compile(r'''
      (?P<comment>/\*.*?\*/|//[^\n]*)
    | (?P<string>"(?:[^"\\\n]|\\.)*")
    | (?P<char>'(?:[^'\\\n]|\\.)*')
    | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
    | (?P<number>\d[\w.]*)
    | (?P<space>\s+)
    | (?P<punct>->|.)
''', re.S | re.X)

UNESCAPE = {'n': '\n', 't': '\t', '"': '"', '\\': '\\', "'": "'", '0': '\0'}


class Unreadable(Exception):
    pass


def unescape(literal):
    return re.sub(r'\\(.)', lambda m: UNESCAPE.get(m.group(1), m.group(1)), literal[1:-1])


def tokens_of(text):
    """Returns (kind, value, line) for each C token. Adjacent string literals
    are joined into one."""
    out = []
    line = 1
    for m in TOKEN.finditer(text):
        kind = m.lastgroup
        value = m.group()
        if kind == 'string':
            value = unescape(value)
            if out and out[-1][0] == 'string':
                out[-1] = ('string', out[-1][1] + value, out[-1][2])
            else:
                out.append((kind, value, line))
        elif kind not in ('comment', 'space'):
            out.append((kind, value, line))
        line += m.group().count('\n')
    return out


def call_args(toks, open_at):
    """Returns the arguments of the call whose '(' is toks[open_at], as lists
    of tokens, and the index after its ')'."""
    depth = 0
    args = [[]]
    i = open_at
    while i < len(toks):
        v = toks[i][1] if toks[i][0] == 'punct' else None
        if v in ('(', '{', '['):
            depth += 1
            if depth > 1:
                args[-1].append(toks[i])
        elif v in (')', '}', ']'):
            depth -= 1
            if depth == 0:
                return args, i + 1
            args[-1].append(toks[i])
        elif v == ',' and depth == 1:
            args.append([])
        else:
            args[-1].append(toks[i])
        i += 1
    raise Unreadable('a call that does not end')


def strings_in(arg):
    return [t[1] for t in arg if t[0] == 'string']


def workload_labels():
    text = open(os.path.join(ROOT, 'src/source.c')).read()
    m = re.search(r'SOURCE_LABEL_KEYS\[SOURCE_LABEL_COUNT\]\s*=\s*\{([^}]*)\}', text)
    if not m:
        raise Unreadable('src/source.c: SOURCE_LABEL_KEYS is not where it was')
    return re.findall(r'"([a-z_]+)"', m.group(1))


def label_array(text, name, workload):
    """Returns the label keys that the array `name` holds in this file before
    the workload keys, and True to mark that the workload keys follow. The
    array is either SOURCE_LABEL_KEYS under another name (no keys before
    them), or string literals at numbered indices followed by the workload
    keys. Raises Unreadable otherwise."""
    if re.search(r'\b%s\s*=\s*SOURCE_LABEL_KEYS\s*;' % re.escape(name), text):
        return [], True
    placed = re.findall(r'\b%s\[(\d+)\]\s*=\s*"([a-z_]+)"\s*;' % re.escape(name), text)
    if placed and re.search(r'\b%s\[[^\]]*\]\s*=\s*SOURCE_LABEL_KEYS\[' % re.escape(name), text):
        return [key for _, key in sorted(placed, key=lambda p: int(p[0]))], True
    raise Unreadable('the label keys of the array %s' % name)


def wrappers_of(toks):
    """Returns the functions in this file that register a family by passing
    their first three parameters to metrics_define, as {function name: label
    key or None}."""
    found = {}
    for i in range(len(toks) - 5):
        if not (toks[i][1] == 'static' and toks[i + 1][1] == 'metric' and toks[i + 2][1] == '*'
                and toks[i + 3][0] == 'ident' and toks[i + 4][1] == '('):
            continue
        params, after = call_args(toks, i + 4)
        if after >= len(toks) or toks[after][1] != '{':
            continue
        names = [[t[1] for t in p if t[0] == 'ident'][-1:] for p in params]
        body_end = after
        depth = 0
        while body_end < len(toks):
            if toks[body_end][1] == '{':
                depth += 1
            elif toks[body_end][1] == '}':
                depth -= 1
                if depth == 0:
                    break
            body_end += 1
        for j in range(after, body_end):
            if toks[j][1] == 'metrics_define' and toks[j + 1][1] == '(':
                inner, _ = call_args(toks, j + 1)
                first = [[t[1] for t in a] for a in inner[:3]]
                if len(inner) == 4 and first == names[:3]:
                    label = strings_in(inner[3])
                    found[toks[i + 3][1]] = label[0] if label else None
    return found


def families_of(path, workload):
    text = open(path).read()
    toks = tokens_of(text)
    wrappers = wrappers_of(toks)
    where = os.path.basename(path)
    out = []
    taken = set()

    def read(args, labels, with_workload, line):
        name = strings_in(args[0])
        kinds = [t[1] for t in args[1] if t[1] in ('METRIC_COUNTER', 'METRIC_GAUGE')]
        help_text = strings_in(args[2])
        if len(name) != 1 or len(kinds) != 1 or len(help_text) != 1:
            raise Unreadable('%s:%d: the name, type or help of a registration' % (where, line))
        out.append({'name': name[0], 'kind': 'counter' if kinds[0] == 'METRIC_COUNTER' else 'gauge',
                    'help': help_text[0], 'labels': labels, 'workload': with_workload,
                    'file': where, 'line': line})

    i = 0
    while i < len(toks) - 2:
        kind, value, line = toks[i]
        registers = kind == 'ident' and toks[i + 1][1] == '(' and (
            value in ('metrics_define', 'metrics_definev') or value in wrappers)
        if not registers:
            i += 1
            continue
        args, _ = call_args(toks, i + 1)
        literal = len(args) >= 3 and len(args[0]) == 1 and args[0][0][0] == 'string'
        if not literal or not args[0][0][1].startswith('logagent_'):
            i += 1 # a declaration, the wrapper's own body, or a name in a table
            continue
        taken.add(id(toks[i + 2]))
        if value in wrappers:
            read(args, [wrappers[value]] if wrappers[value] else [], False, line)
        elif value == 'metrics_define':
            if len(args) != 4:
                raise Unreadable('%s:%d: metrics_define takes four arguments' % (where, line))
            label = strings_in(args[3])
            if not label and [t[1] for t in args[3]] != ['nullptr']:
                raise Unreadable('%s:%d: the label key of %s' % (where, line, args[0][0][1]))
            read(args, label, False, line)
        else:
            if len(args) != 5:
                raise Unreadable('%s:%d: metrics_definev takes five arguments' % (where, line))
            keys = strings_in(args[3])
            with_workload = False
            if not keys:
                names = [t[1] for t in args[3] if t[0] == 'ident']
                if len(names) != 1:
                    raise Unreadable('%s:%d: the label keys of %s' % (where, line, args[0][0][1]))
                try:
                    keys, with_workload = label_array(text, names[0], workload)
                except Unreadable as e:
                    raise Unreadable('%s:%d: %s' % (where, line, e))
            read(args, keys, with_workload, line)
        i += 1

    # A logagent_* name that no call above used must be an entry of a table.
    # It is followed by its help text, has no labels, and its name gives its
    # type.
    for i, (kind, value, line) in enumerate(toks):
        if kind != 'string' or not re.fullmatch(r'logagent_[a-z0-9_]+', value):
            continue
        if id(toks[i]) in taken:
            continue
        if not (toks[i + 1][1] == ',' and toks[i + 2][0] == 'string'):
            raise Unreadable('%s:%d: %s is named and not registered in a way this reads'
                             % (where, line, value))
        out.append({'name': value, 'kind': 'counter' if value.endswith('_total') else 'gauge',
                    'help': toks[i + 2][1], 'labels': [], 'workload': False, 'file': where,
                    'line': line})
    return out


def families():
    """Returns every family by name, the workload label keys, and the
    problems found while reading the families."""
    workload = workload_labels()
    by_name = {}
    problems = []
    for path in sorted(glob.glob(os.path.join(ROOT, 'src/*.c'))):
        for f in families_of(path, workload):
            was = by_name.get(f['name'])
            if was is None:
                by_name[f['name']] = f
                continue
            for what in ('kind', 'help', 'labels', 'workload'):
                if was[what] != f[what]:
                    problems.append('%s is registered with another %s in %s:%d than in %s:%d'
                                    % (f['name'], what, f['file'], f['line'], was['file'],
                                       was['line']))
    for f in by_name.values():
        if (f['kind'] == 'counter') != f['name'].endswith('_total'):
            problems.append('%s (%s:%d) is a %s: a counter ends in _total and nothing else does'
                            % (f['name'], f['file'], f['line'], f['kind']))
    return by_name, workload, problems


def cell(text):
    return text.replace('|', '\\|').replace('\n', ' ')


def document(by_name, workload):
    placed = {}
    for f in by_name.values():
        placed.setdefault(section_of(f), []).append(f)
    out = [
        '# Metrics',
        '',
        '<!-- Written by scripts/metrics-doc.py from the registrations in src/. Edit the help',
        '     text where the family is registered and run the script. -->',
        '',
        'Every metric the agent and the control plane export on `/metrics`, with the text a',
        'scrape shows for it: %d families. [config.md](config.md) says how to read them,' % len(by_name),
        'beside the settings they belong to, and the dashboards under',
        '`charts/logagent/files/dashboards` have a panel for every one.',
        '',
        'Every series carries `role`, `agent` or `control_plane`. A family marked *workload*',
        'also carries %s when' % ', '.join('`%s`' % k for k in workload),
        '`enrich.workload_metrics` is on, and one series for the node when it is off. A',
        'counter restarts at zero with the process.',
        '',
    ]
    for title, _ in SECTIONS:
        rows = sorted(placed.get(title, []), key=lambda f: f['name'])
        if not rows:
            continue
        out += ['## %s' % title, '', '| metric | type | labels | |', '|---|---|---|---|']
        for f in rows:
            labels = ['`%s`' % key for key in f['labels']]
            if f['workload']:
                labels.append('*workload*')
            out.append('| `%s` | %s | %s | %s |' % (f['name'], f['kind'], ', '.join(labels),
                                                    cell(f['help'])))
        out.append('')
    return '\n'.join(out)


def selectors(expr):
    """Returns (name, matchers as (key, operator, value), enclosing
    function, whether a range follows, position in expr) for each logagent_*
    selector of a PromQL expression."""
    out = []
    for m in re.finditer(r'\blogagent_[a-z0-9_]+', expr):
        name = m.group()
        rest = expr[m.end():]
        matchers = []
        if rest.startswith('{'):
            close = rest.find('}')
            matchers = re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*"([^"]*)"',
                                  rest[:close])
            rest = rest[close + 1:]
        ranged = rest.lstrip().startswith('[')
        before = expr[:m.start()].rstrip()
        func = re.search(r'([a-z_]+)\s*\($', before)
        out.append((name, matchers, func.group(1) if func else None, ranged, m.start()))
    return out


def loss_unseen(text):
    """Returns the counters of BORN_WITH_A_COUNT that the text reads with a
    listed function but without adding the starting value of new series
    (BORN_TERM)."""
    out = []
    for selector, asked in BORN_WITH_A_COUNT.items():
        name = selector.split('{')[0]
        if re.search(r'\b(?:%s)\(\s*%s' % ('|'.join(asked), re.escape(selector)), text) and (
                not any(m.group(1) == name for m in BORN_TERM.finditer(text))):
            out.append(selector + ('...}' if '{' in selector else ''))
    return out


def dashboard_panels():
    """Returns (file, panel) for every panel of every dashboard, including
    rows."""
    out = []

    def walk(panels, path):
        for p in panels:
            out.append((path, p))
            walk(p.get('panels', []), path)

    for path in sorted(glob.glob(os.path.join(ROOT, DASHBOARDS))):
        walk(json.load(open(path)).get('panels', []), os.path.relpath(path, ROOT))
    return out


def check_panels():
    """Checks each panel as a whole: how its queries are written, and what
    its description names. Returns the problems found."""
    problems = []
    named = set()
    for path in sorted(glob.glob(os.path.join(ROOT, DASHBOARDS))):
        for v in json.load(open(path)).get('templating', {}).get('list', []):
            named |= {v.get('label') or '', v.get('name') or ''}
    for path, p in dashboard_panels():
        named.add(p.get('title', ''))
        for t in p.get('targets', []):
            legend = t.get('legendFormat') or ''
            named |= {legend} | {part.strip() for part in re.split(r'·|/', legend)}
    named = {n.lower() for n in named if n} | PLAIN_EMPHASIS

    for path, p in dashboard_panels():
        where = '%s, "%s"' % (path, p.get('title', ''))
        asks = [t for t in p.get('targets', []) if 'logagent_' in t.get('expr', '')]
        for t in asks:
            if not RANGE_TOTAL.search(t['expr']):
                continue
            if p.get('type') in DRAWN_OVER_TIME:
                problems.append('%s: a total over the time range, drawn at every step of it'
                                % where)
            elif not t.get('instant'):
                problems.append('%s: a total over the time range that is not asked as an '
                                'instant' % where)
        # A query without a datasource uses its panel's datasource. Repeating
        # it in every query makes the detailed dashboard a fifteenth larger,
        # and the chart's ConfigMap of that dashboard must fit in an
        # annotation.
        if any('datasource' in t and t['datasource'] == p.get('datasource')
               for t in p.get('targets', [])):
            problems.append('%s: a query names its panel\'s datasource again' % where)
        several = len(p.get('targets', [])) > 1 or any(
            '{{' in (t.get('legendFormat') or '') for t in p.get('targets', []))
        if p.get('type') == 'timeseries' and several and not (
                p.get('options', {}).get('legend', {}).get('showLegend', True)):
            problems.append('%s: draws several lines and hides which is which' % where)
        for word, variable in (('Level', '$level'), ('App', '$app'), ('Container', '$container')):
            uses = {variable in t['expr'] for t in asks}
            if len(uses) > 1:
                problems.append('%s: filters some of its lines by %s and not the others'
                                % (where, word))
        for m in re.finditer(r'(?<![*\w])\*([^*\n]+)\*(?![*\w])', p.get('description') or ''):
            if m.group(1).strip().lower() not in named:
                problems.append('%s: its text names *%s*, which is no panel, row, variable '
                                'or line' % (where, m.group(1).strip()))
    return problems


def source_words():
    """Returns every string literal in the source. A label value must be one
    of them."""
    words = set()
    for path in glob.glob(os.path.join(ROOT, 'src/*.[ch]')):
        for kind, value, _ in tokens_of(open(path).read()):
            if kind == 'string':
                words.add(value)
    return words


def grouped_by(expr):
    """Returns the labels that a query's aggregations and joins keep, or None
    when the query has no aggregation and so keeps every label of the series
    it reads."""
    kept = set()
    for m in re.finditer(r'\b(?:by|group_left|group_right)\s*\(([^)]*)\)', expr):
        kept |= {k.strip() for k in m.group(1).split(',') if k.strip()}
    for m in re.finditer(r'\b(?:count_values|label_replace|label_join)\s*\((.*)', expr, re.S):
        kept |= set(re.findall(r'"([a-zA-Z_][a-zA-Z0-9_]*)"', m.group(1)))
    aggregated = re.search(r'\b(?:%s)\s*(?:by\s*\([^)]*\)\s*)?\(' % '|'.join(AGGREGATIONS), expr)
    return kept if aggregated else None


def dashboard_queries():
    """Returns (file, panel title, expr, legend) for every query of every
    dashboard, including the queries of variables."""
    out = []

    def walk(node, title, path):
        if isinstance(node, dict):
            title = node.get('title', title) if 'targets' in node or 'panels' in node else title
            for key, value in node.items():
                if key in ('expr', 'query') and isinstance(value, str):
                    out.append((path, title, value, node.get('legendFormat', '')))
                else:
                    walk(value, title, path)
        elif isinstance(node, list):
            for value in node:
                walk(value, title, path)

    for path in sorted(glob.glob(os.path.join(ROOT, DASHBOARDS))):
        walk(json.load(open(path)), '', os.path.relpath(path, ROOT))
    return out


def check_names(by_name, path):
    """Checks that every logagent_* word in a file is a family, or the start
    of one when a * follows it. Returns the problems found."""
    problems = []
    text = open(os.path.join(ROOT, path)).read()
    for m in re.finditer(r'(?<![A-Za-z0-9_/.-])logagent_[a-z0-9_]+', text):
        name = m.group()
        line = text.count('\n', 0, m.start()) + 1
        after = text[m.end():m.end() + 2]
        if after[:1] == '*' or after == '\\*' or name.endswith('_'):
            if not any(n.startswith(name) for n in by_name):
                problems.append('%s:%d: no metric starts with %s' % (path, line, name))
        elif name not in by_name:
            problems.append('%s:%d: %s is not a metric the source defines' % (path, line, name))
    return problems


def check_dashboards(by_name, workload):
    problems = []
    asked = set()
    words = source_words()
    for path, title, expr, legend in dashboard_queries():
        where = '%s, "%s"' % (path, title)
        variable = expr.lstrip().startswith(('label_values', 'query_result'))
        read = set(TARGET_LABELS)
        born = [m.span() for m in BORN_TERM.finditer(expr)]
        for unseen in loss_unseen(expr):
            problems.append('%s: sums %s without what a series new in the window began at'
                            % (where, unseen))
        for name, matchers, func, ranged, at in selectors(expr):
            f = by_name.get(name)
            if f is None:
                problems.append('%s: %s is not a metric the source defines' % (where, name))
                continue
            asked.add(name)
            has = set(f['labels']) | TARGET_LABELS | (set(workload) if f['workload'] else set())
            read |= has
            for key, operator, value in matchers:
                if key not in has:
                    problems.append('%s: %s has no label %s' % (where, name, key))
                elif key in f['labels'] and not GRAFANA_WORDS.search(value):
                    values = value.split('|') if operator in ('=~', '!~') else [value]
                    for v in values:
                        if re.fullmatch(r'[A-Za-z0-9_ :.-]+', v) and v not in words:
                            problems.append('%s: %s{%s="%s"}: the source spells no such value'
                                            % (where, name, key, v))
            if f['kind'] == 'gauge' and ranged and func in ('rate', 'irate', 'increase'):
                problems.append('%s: %s() of %s, which is a gauge' % (where, func, name))
            keys = {key for key, _, _ in matchers}
            if not variable and 'node' not in keys and section_of(f) != 'Control plane':
                problems.append('%s: %s is read without the Node filter' % (where, name))
            if name == 'logagent_sink_dropped_total' and 'reason' not in keys and (
                    'reason' not in (grouped_by(expr) or {'reason'})):
                problems.append('%s: %s summed over its reasons, `shutdown` among them'
                                % (where, name))
            if name in FOUND_AT_START and ranged and func in ('rate', 'irate', 'increase'):
                problems.append('%s: %s() of %s, which is counted as the agent starts, before '
                                'the first scrape: nothing is drawn' % (where, func, name))
            if f['kind'] == 'counter' and not variable and not (
                    ranged and func in OVER_TIME_OF_A_COUNTER) and (
                    name not in FOUND_AT_START and (title, name) not in AS_IT_STANDS) and (
                    not any(a <= at < b for a, b in born)):
                problems.append('%s: %s is a counter and is read as it stands' % (where, name))
        if variable or not selectors(expr):
            continue # a variable's values, or only another exporter's series
        kept = grouped_by(expr)
        for m in re.finditer(r'\b(?:by|on|ignoring|without)\s*\(([^)]*)\)', expr):
            for key in (k.strip() for k in m.group(1).split(',')):
                made = re.search(r'"%s"' % re.escape(key), expr)
                if key and key not in read and not made:
                    problems.append('%s: groups by %s, a label of nothing it reads'
                                    % (where, key))
        for key in re.findall(r'\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}', legend):
            if key not in read and not re.search(r'"%s"' % re.escape(key), expr):
                problems.append('%s: the legend names %s, a label of nothing the query reads'
                                % (where, key))
            elif kept is not None and key not in kept:
                problems.append('%s: the legend names %s, which the query does not keep'
                                % (where, key))
    asks = {}
    for path, title, expr, _ in dashboard_queries():
        if title and not expr.lstrip().startswith(('label_values', 'query_result')):
            asks.setdefault(title, {}).setdefault(path, []).append(' '.join(expr.split()))
    for title, by_path in sorted(asks.items()):
        if len({tuple(exprs) for exprs in by_path.values()}) > 1:
            problems.append('"%s" asks one thing in %s' % (title, ' and another in '.join(
                sorted(by_path))))
    return asked, problems


def main():
    try:
        by_name, workload, problems = families()
        text = document(by_name, workload) + '\n'
    except Unreadable as e:
        sys.exit('metrics-doc: %s' % e)

    if '--json' in sys.argv:
        json.dump(sorted(by_name.values(), key=lambda f: f['name']), sys.stdout, indent=1)
        return
    if '--queries' in sys.argv:
        # Write the queries as Grafana sends them. Variables are replaced by
        # a pattern that matches everything, and intervals by values of the
        # right kind.
        filled = (('$__rate_interval_ms', '60000'), ('$__rate_interval', '1m'),
                  ('$__range_s', '3600'), ('$__range', '1h'),
                  ('$__interval', '1m'))
        print('groups:\n  - name: dashboards\n    rules:')
        n = 0
        for path, title, expr, _ in dashboard_queries():
            if expr.lstrip().startswith(('label_values', 'query_result')):
                continue
            for word, value in filled:
                expr = expr.replace(word, value)
            expr = GRAFANA_WORDS.sub('.*', expr)
            n += 1
            print('      # %s, "%s"' % (os.path.basename(path), title.replace('\n', ' ')))
            print('      - record: dashboard:query_%d\n        expr: %s' % (n, json.dumps(expr)))
        return
    if '--check' not in sys.argv:
        for p in problems:
            print('metrics-doc: %s' % p, file=sys.stderr)
        open(os.path.join(ROOT, DOC), 'w').write(text)
        print('metrics-doc: %s, %d families' % (DOC, len(by_name)))
        return

    try:
        current = open(os.path.join(ROOT, DOC)).read()
    except OSError:
        current = ''
    if current != text:
        problems.append('%s is not what the source says: run scripts/metrics-doc.py' % DOC)

    asked, more = check_dashboards(by_name, workload)
    problems += more + check_panels()
    rules = open(os.path.join(ROOT, RULES)).read()
    for rule in re.split(r'\n(?=\s*- (?:alert|record):)', rules):
        for unseen in loss_unseen(rule):
            problems.append('%s: %s sums %s without what a series new in the window began at'
                            % (RULES, (re.search(r'- (?:alert|record): *(\S+)', rule) or [0, '?'])[1],
                               unseen))
    for name in sorted(set(by_name) - asked):
        problems.append('%s is on no dashboard' % name)
    for path in [RULES] + sorted(os.path.relpath(p, ROOT) for p in
                                 glob.glob(os.path.join(ROOT, 'docs/*.md')) +
                                 glob.glob(os.path.join(ROOT, '*.md')) +
                                 glob.glob(os.path.join(ROOT, 'charts/logagent/*.md'))):
        if path != DOC and path != 'CHANGELOG.md':
            problems += check_names(by_name, path)

    room = re.search(r'METRICS_MAX_FAMILIES\s*=\s*(\d+)',
                     open(os.path.join(ROOT, 'src/metrics.c')).read())
    if not room:
        problems.append('src/metrics.c: METRICS_MAX_FAMILIES is not where it was')
    elif len(by_name) > int(room.group(1)):
        problems.append('%d families and room for %s (METRICS_MAX_FAMILIES)'
                        % (len(by_name), room.group(1)))

    for p in problems:
        print('metrics-doc: %s' % p)
    if problems:
        sys.exit(1)
    print('metrics-doc: %d families, each in %s and on a dashboard' % (len(by_name), DOC))


if __name__ == '__main__':
    main()
