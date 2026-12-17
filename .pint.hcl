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

rule {
  match {
    name = "(LogagentPositionsNotWritten|LogagentLogsGoneUndelivered|LogagentPositionsNotRead|LogagentStalled)"
  }
  disable = ["promql/counter"]
}

check "promql/series" {
  ignoreMetrics = [
    "logagent_k8s_namespace_.*",
    "logagent_records_dropped_total",
  ]
  ignoreLabelsValue = {
    "logagent_sandbox_info" = ["state"]
  }
}
