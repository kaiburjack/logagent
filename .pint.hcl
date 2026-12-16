// pint (scripts/pint.sh) over the alert rules of the chart,
// charts/logagent/files/prometheus-rules.yaml. Its checks that need no
// server are on as they come: that an expression parses, that an alert
// compares something, that a template uses only labels its query keeps,
// that no rule repeats another. What this file adds is what every alert
// here carries.
rule {
  match {
    kind = "alerting"
  }
  annotation "summary" {
    severity = "bug"
    required = true
  }
  annotation "description" {
    severity = "bug"
    required = true
  }
  label "severity" {
    severity = "bug"
    value    = "(warning|critical)"
    required = true
  }
}

// From here on: only for a run against a Prometheus that scrapes a fleet
// (scripts/pint.sh --live URL), which is where pint knows a counter from a
// gauge and whether a series exists.

// These read a counter as it stands, and mean to: what it has counted since
// the process began is the condition, for the first hour of a process or
// for a series that began above zero. An increase over a window cannot see
// either; the comments at each rule say which.
rule {
  match {
    name = "(LogagentPositionsNotWritten|LogagentLogsGoneUndelivered|LogagentPositionsNotRead|LogagentStalled)"
  }
  disable = ["promql/counter"]
}

// Series that a healthy fleet does not have: a kind of failure is a label
// value that first appears with the failure, and the namespace reads exist
// where the agents read namespaces themselves. That each name and label is
// one the source registers is scripts/metrics-doc.py's check.
check "promql/series" {
  ignoreMetrics = [
    "logagent_k8s_namespace_.*",
    "logagent_records_dropped_total",
  ]
  ignoreLabelsValue = {
    "logagent_sandbox_info" = ["state"]
  }
}
