# Metrics

<!-- Written by scripts/metrics-doc.py from the registrations in src/. Edit the help
     text where the family is registered and run the script. -->

Every metric the agent and the control plane export on `/metrics`, with the text a
scrape shows for it: 195 families. [config.md](config.md) says how to read them,
beside the settings they belong to, and the dashboards under
`charts/logagent/files/dashboards` have a panel for every one.

Every series carries `role`, `agent` or `control_plane`. A family marked *workload*
also carries `namespace`, `pod`, `container`, `app` when
`enrich.workload_metrics` is on, and one series for the node when it is off. A
counter restarts at zero with the process.

## Reading log files

| metric | type | labels | |
|---|---|---|---|
| `logagent_bytes_gone_undelivered_total` | counter |  | Bytes those files held past their position when it was last written: lost, but for what was delivered between that write and the stop. What they were written after it is not known, and not in here. |
| `logagent_bytes_read_total` | counter | *workload* | Bytes read from container log files. |
| `logagent_checkpoint_positions` | gauge |  | Positions held: one for each file being read, and for each file read before that is remembered so that it is not read again. |
| `logagent_checkpoint_stale_seconds` | gauge |  | Seconds since a write of the positions first left something unwritten, with no complete one since: for how long what is on disk has been behind, which a restart now would read again. Zero while the last write was complete. |
| `logagent_checkpoint_write_failures_total` | counter | `cause` | Times the positions file, or a document kept beside it -- the pushed overrides and app config, the pod metadata -- could not be written, or at startup read, by cause. no_space: the volume or its quota is full. read_only: it is mounted read-only. permission: the directory or a file in it may not be written by this user. missing: the directory is gone. io: the disk answered with an error. memory, descriptors: the process had none left. unread: the file could not be read in full at this start, and is not written over. other: the log names the file and the error. |
| `logagent_checkpoint_write_ms_total` | counter |  | Milliseconds spent writing positions to disk, the sync included and the writes that failed too: time in which the agent does nothing else. |
| `logagent_checkpoint_writes_total` | counter |  | Times the positions that had changed were written to disk, and all of them were. |
| `logagent_deleted_bytes_abandoned_total` | counter | `cause` | Bytes of deleted log files let go unread, by cause. budget: the deleted files held open for a sink that takes nothing came to more than input.max_deleted_bytes. read_failed: reads of the file failed, and it was deleted with what was past them. undecided: it was deleted while it waited for what decides whether it is read, its pod's metadata or the control plane's rules. shutdown: the agent stopped with a deleted file not sent in full, and no rotated copy has the rest. |
| `logagent_deleted_bytes_held` | gauge |  | Bytes of log files the kubelet has deleted that are still held open, because not everything in them has been delivered. |
| `logagent_dir_read_errors_total` | counter | `cause` | Directories of pod logs that could not be listed, by cause, once for each scan that found one so. No file under it is found while that lasts, and with input.pods_dir itself that is every log on the node. permission: the directory's mode or owner, or a security profile, keeps the agent out. missing: input.pods_dir is not there -- the path is wrong, or the host's directory is not mounted. descriptors: the process or the node has no file descriptor left. memory: the kernel had none for it. io: the disk or its file system answered with an error. no_space, read_only and other are the rest of what a file operation can fail with; the log names the directory and the error. |
| `logagent_dirs_unreadable` | gauge | `cause` | Directories of pod logs the last scan could not list, by cause: no file under one is found while that lasts, and with input.pods_dir itself that is every log on the node. The causes are those of logagent_dir_read_errors_total. |
| `logagent_file_limit_hits_total` | counter |  | Files skipped because the open-file limit was reached. |
| `logagent_file_open_errors_total` | counter | `cause` | Log files that could not be opened, by cause. permission: the file's mode or owner, or a security profile, keeps the agent out. descriptors: the process or the node has no file descriptor left. memory: the kernel had none for it. io: the disk or its file system answered with an error. missing: a directory on the way is gone. no_space, read_only and other are the rest of what a file operation can fail with; the log names the file and the error. A compressed copy counts each attempt to decompress it beside the positions that failed, at most one a minute. |
| `logagent_file_shrinks_total` | counter |  | Files that came back from a restart shorter than the position recorded from them, so the bytes now missing had already been delivered. |
| `logagent_file_truncations_total` | counter | *workload* | Times a tracked file shrank and reading restarted. |
| `logagent_files_collect_off` | gauge |  | Files not read because a pushed collect rule turns them off. |
| `logagent_files_deferred` | gauge |  | Files held unread until something can decide about them: the pod metadata a filter needs, or after a restart the control plane's rules. |
| `logagent_files_discovered_total` | counter |  | Log files picked up since start. |
| `logagent_files_filtered` | gauge |  | Files not opened because input.include/exclude ruled them out. |
| `logagent_files_gone_undelivered_total` | counter |  | Log files a start found gone -- deleted while no agent ran, or under one that was killed before it had delivered them, and in no rotated or compressed copy -- that held more than had been delivered of them when the positions were last written. |
| `logagent_files_held_after_rotation` | gauge |  | Rotated or deleted log files still held open because not everything in them has been delivered; each keeps its bytes on disk and counts against input.max_open_files. |
| `logagent_files_open` | gauge |  | Log files currently tracked. |
| `logagent_files_over_limit` | gauge |  | Log files the last scan left unopened because input.max_open_files were open: not read until others close. |
| `logagent_files_reread_total` | counter | `why` | Files read from their first byte on a node that had positions, by why theirs was not used: another_file, it was taken from another file than the one found, or nothing says it was not; no_positions, the positions file could not be read at this start. |
| `logagent_files_retired_by_filter_total` | counter |  | Files that stopped being tailed because a filter began to exclude them. |
| `logagent_files_retired_collect_total` | counter |  | Files stopped because a pushed collect rule turned them off. |
| `logagent_files_retired_total` | counter |  | Log files finished with and closed. |
| `logagent_files_retired_unrouted_total` | counter |  | Files stopped after a rule change left nothing they produce routable. |
| `logagent_files_unreadable` | gauge | `cause` | Log files that are there and are not being read, by cause: those the last scan could not open, or as compressed copies decompress, under the causes of logagent_file_open_errors_total, and under read those that are open and whose last read failed. |
| `logagent_files_unrouted` | gauge |  | Files not read because the rules discard every record they could produce. |
| `logagent_inotify_events_total` | counter |  | inotify events processed. |
| `logagent_inotify_overflows_total` | counter |  | Times the kernel's queue of inotify events was full and it dropped what did not fit. Every file is then looked at again, so nothing is missed, only read later; a count that keeps rising is a queue (fs.inotify.max_queued_events) too short for what the node writes. |
| `logagent_inotify_watches` | gauge |  | inotify watches held: one for each directory of pod logs and one for each file being read. The kernel's limit, fs.inotify.max_user_watches, is on all of a user's processes together. |
| `logagent_lines_malformed_total` | counter | *workload* | Lines that did not parse as the CRI log format. |
| `logagent_lines_read_total` | counter | *workload* | Log lines read from container log files. |
| `logagent_multiline_cut_total` | counter | *workload* | Joined groups closed by a size, line or time limit rather than by the next entry starting. |
| `logagent_multiline_joined_total` | counter | *workload* | Records assembled from more than one line. |
| `logagent_read_errors_total` | counter | *workload* | Reads of a log file that failed. |
| `logagent_records_truncated_total` | counter | *workload* | Records cut short by the size limit. |
| `logagent_reread_bytes_total` | counter | `why` | Bytes those files held when they were found: what of it had been delivered before is delivered again. |
| `logagent_rotated_bytes_read_total` | counter | `from` | Bytes those files held past their position when they were found. |
| `logagent_rotated_files_read_total` | counter | `from` | Rotated log files found with bytes not delivered and no reader -- rotated while the agent was down, or while it could not have them open -- and read: plain, under the rotated name; compressed, from the kubelet's compressed copy. |
| `logagent_scans_total` | counter |  | Full tree rescans. |
| `logagent_termination_records_total` | counter |  | Records made at the end of a container instance's log of how the instance ended (input.termination_records). |
| `logagent_termination_records_unknown_total` | counter |  | Logs of ended container instances that got no such record: the pod's status did not say how the instance ended, in time or at all. |
| `logagent_unread_bytes` | gauge |  | Bytes written to the files being read that have not been read yet: how far behind the agent is. |
| `logagent_watch_errors_total` | counter | `cause` | inotify watches that could not be established, by cause. limit: the user's fs.inotify.max_user_watches is used up, by every process of that user on the node together. memory: the kernel had none for it. permission: the directory or file may not be read. other: the log names the path and the error. |
| `logagent_watches_unset` | gauge | `cause` | Directories and files the last scan could set no inotify watch on, by cause: they are read once every input.scan_interval and not as they are written. The causes are those of logagent_watch_errors_total. |

## Records

| metric | type | labels | |
|---|---|---|---|
| `logagent_backpressure_total` | counter | `reason`, *workload* | Times reading stopped to let the pipeline catch up. |
| `logagent_edit_programs_built_total` | counter |  | Times the edit rules were made into the program a file's records are run through: once for every file together while no rule asks about a pod, otherwise once for each file, and again when the rules change or what is known of its pod does. Rising with nothing changing is programs made over and over, which is what the rules then cost. |
| `logagent_edit_rules` | gauge |  | Edit rules in force, from the configuration file and the LogConfig document. |
| `logagent_fields_edited_total` | counter | *workload* | Fields of records removed, renamed or set by the edit rules. |
| `logagent_fields_lifted_total` | counter | *workload* | Key/value pairs lifted out of log lines by either parser. |
| `logagent_json_parsed_total` | counter | *workload* | Log lines that parsed as a JSON object and were lifted. |
| `logagent_logconfig_matched_total` | counter |  | Records routed by a rule compiled from a LogConfig resource. |
| `logagent_logconfig_unresolved_total` | counter |  | Multiline or text resolutions that fell back because pod metadata was unavailable. |
| `logagent_overlay_matched_total` | counter |  | Records routed by a rule pushed from the control plane rather than by the configured table. |
| `logagent_records_dropped_total` | counter | `reason`, `level`, *workload* | Records discarded before delivery. |
| `logagent_records_emitted_total` | counter | `level`, *workload* | Records handed to the sinks. |
| `logagent_records_restamped_total` | counter |  | Records whose own time was more than a day before the container runtime's stamp or more than five minutes after it, and which carry the stamp instead. |
| `logagent_redactions_total` | counter | *workload* | Sensitive values masked out of records before delivery. |
| `logagent_route_programs_built_total` | counter |  | Times the routing table was made into the program a file's records are routed by: once for every file together while no rule names a pod, otherwise once for each file, and again when the table changes -- a reload, pushed overrides, a LogConfig -- or what is known of the file's pod does. Rising with nothing changing is programs made over and over, which is what routing then costs. |
| `logagent_self_logs_skipped_total` | counter |  | Times the agent declined to collect its own container log. |
| `logagent_text_parsed_total` | counter | *workload* | Log lines a text parser recognised (logfmt, spring, nginx and the rest) and lifted. |

## Delivery

| metric | type | labels | |
|---|---|---|---|
| `logagent_es_bulks_total` | counter | `sink` | Bulk requests Elasticsearch answered. |
| `logagent_es_documents_cut_total` | counter | `sink` | Documents sent with part of their message left out, to fit the 1 MiB the sink allows a document. |
| `logagent_es_items_rejected_total` | counter | `sink` | Documents Elasticsearch refused for load and were sent again. |
| `logagent_es_retries_total` | counter | `sink` | Bulk attempts that will be tried again. |
| `logagent_es_sent_bytes_total` | counter | `sink` | Bulk body bytes sent to Elasticsearch. |
| `logagent_gcp_entries_cut_total` | counter | `sink` | Entries sent with part of their message or a field left out, to fit the 256 KB the API allows an entry. |
| `logagent_gcp_retries_total` | counter | `sink` | Write attempts that will be tried again. |
| `logagent_gcp_sent_bytes_total` | counter | `sink` | Request bytes accepted by Cloud Logging. |
| `logagent_gcp_writes_total` | counter | `sink` | entries:write requests Cloud Logging accepted. |
| `logagent_loki_configured_push_bytes` | gauge | `sink` | max_push_bytes as configured; the ceiling below it is what Loki has been seen to accept. |
| `logagent_loki_max_push_bytes` | gauge | `sink` | The ceiling on an encoded push: max_push_bytes, lowered when Loki refuses a push as larger than it accepts. |
| `logagent_loki_pushes_total` | counter | `sink` | Push requests Loki accepted. |
| `logagent_loki_retries_total` | counter | `sink` | Push attempts that will be tried again. |
| `logagent_loki_sent_bytes_total` | counter | `sink` | Compressed bytes accepted by Loki. |
| `logagent_otlp_exports_total` | counter | `sink` | Export requests the receiver accepted. |
| `logagent_otlp_records_cut_total` | counter | `sink` | Records sent with part of their body left out, to fit the 3 MiB the sink allows a request. |
| `logagent_otlp_records_rejected_total` | counter | `sink` | Records the receiver accepted a request for and then refused. |
| `logagent_otlp_retries_total` | counter | `sink` | Export attempts that will be tried again. |
| `logagent_otlp_sent_bytes_total` | counter | `sink` | Request bytes the receiver accepted. |
| `logagent_sink_batches_in_flight` | gauge | `sink` | The most batches a sink with batches_in_flight above one had sent and not had answered at once, in the last second. |
| `logagent_sink_delay_seconds` | gauge | `sink` | How long the oldest record a sink holds, queued or being sent, has waited since it was read; zero when it holds none. |
| `logagent_sink_dropped_total` | counter | `sink`, `reason` | Records discarded without delivery. |
| `logagent_sink_errors_total` | counter | `sink`, `kind` | Send attempts that failed, by kind. No answer: resolve, connect, tls, timeout, connection, by how far the attempt came. An answer: auth (401, 403, 407), throttled (429), server (5xx), rejected (any other, and records refused within a success), or their gRPC codes. Neither: answer, one that could not be used, and local, a request that could not be built or started or a write to a local file that failed. |
| `logagent_sink_fields_cut_total` | counter | `sink` | Labels, attributes and fields of records cut short or left out to fit the destination's limits, counted when the request that carried them was answered. |
| `logagent_sink_full_ms_total` | counter | `sink` | Milliseconds a sink's queue was full and took no more records: reading of every file routed to the sink stood still for as long. Over an interval, the share of it this sink held the reading back: near all of it is a destination that takes records slower than the node writes them. |
| `logagent_sink_queue_bytes` | gauge | `sink` | Bytes of records waiting in a sink queue. |
| `logagent_sink_queue_records` | gauge | `sink` | Records waiting in a sink queue. |
| `logagent_sink_request_ms_total` | counter | `sink` | Milliseconds from where each request left the agent, encoded, to where its answer was read or it ended without one, summed: divided by logagent_sink_requests_total over the same interval, how long the destination takes to answer, a connect and a TLS handshake included when the request needed them. |
| `logagent_sink_requests_split_total` | counter | `sink` | Requests refused as too large, by the destination or by something on the way to it, whose records went again in smaller requests. |
| `logagent_sink_requests_total` | counter | `sink` | Requests a sink sent that have ended, with an answer of any kind or without one. |
| `logagent_sink_sent_total` | counter | `sink` | Records confirmed delivered by a sink. |
| `logagent_sink_sent_unverified_total` | counter | `sink` | Records counted as sent on an answer that was not read in full, or could not be read: the destination took the request, and which of them it refused, if any, is not known. |
| `logagent_sink_slow_requests_total` | counter | `sink`, `over` | Requests a sink sent that took longer than `over` -- `100ms`, `1s`, `10s` -- from their start to their end; one past a longer bound is counted under each shorter one too. Against logagent_sink_requests_total, the share of requests that were slow. |
| `logagent_sink_submitted_total` | counter | `sink`, `level` | Records accepted into a sink queue. |
| `logagent_sink_wait_ms_total` | counter | `sink`, `cause` | Milliseconds a sink held records it had not delivered, by what it was waiting for. batch: for a batch to fill or batch_timeout to pass, nothing of it sent yet. request: for the destination's answer to a request sent for the first time. token: for credentials the sink fetches itself. The kinds of logagent_sink_errors_total: for a batch that failed that way to be taken -- the wait before it is sent again and the request that sends it, until the destination takes it or it fails another way. Over an interval, where a sink's time went: a second of it under one cause is a second its oldest records were late for that reason. |

## Connections

| metric | type | labels | |
|---|---|---|---|
| `logagent_connect_ms_total` | counter | `peer`, `step` | Milliseconds the attempts that opened a connection took, summed, in two steps: `connect`, from the start to the TCP connection, the name's lookup included, and `tls`, the handshake. Divided by logagent_connections_total{result="opened"} over the same interval, what a new connection costs. |
| `logagent_connections_total` | counter | `peer`, `result` | Attempts to open a connection that have ended, by the peer's host and port and by how: `opened`, connected and, over TLS, the handshake done; `failed`, a name that did not resolve, a connect or a handshake that was refused or ran out of time, or one this process could not begin, for want of a socket or of its CA certificates. An attempt its owner gives up on the way is neither. A connection that is kept is one attempt for all of its requests, so `opened` rising with the requests is connections that do not last. |
| `logagent_dns_block_ms_total` | counter |  | Milliseconds the event loop spent inside getaddrinfo, where the resolver's thread could not make the lookup. |
| `logagent_dns_lookups_total` | counter | `result` | Host lookups, by whether the cache answered them. |

## Pod metadata

| metric | type | labels | |
|---|---|---|---|
| `logagent_cp_client_connected` | gauge |  | Whether a subscription is currently open. |
| `logagent_cp_client_connects_total` | counter |  | Subscriptions started. |
| `logagent_cp_client_documents_ignored_total` | counter |  | Pushed override and LogConfig documents older than the one in force, and so held back: a control-plane replica behind another. |
| `logagent_cp_client_events_total` | counter |  | Frames received from the control plane. |
| `logagent_cp_client_failures_total` | counter | `cause` | Subscriptions to the control plane that failed or ended early, by cause. No answer, by how far the attempt came: resolve, connect, tls, timeout, connection -- which is also a stream closed before its snapshot was whole. An answer: unauthorized (401) or forbidden (403), the shared secret; conflict (409), the control plane cannot tell this pod's node from its address yet; server (5xx), a control plane that is not ready or has no subscriber slot left; throttled (429), not_found (404) and rejected (any other status). Neither: answer, local. token is never counted here. |
| `logagent_cp_client_stale_seconds` | gauge |  | Seconds since anything was last heard from the control plane. |
| `logagent_cp_client_synced` | gauge |  | Whether a complete snapshot has ever been received. |
| `logagent_k8s_errors_total` | counter | `cause` | Failed apiserver requests for pods, by cause. No answer, by how far the attempt came: resolve, connect, tls, timeout, connection. An answer: unauthorized (401, the token), forbidden (403, what the service account's role may do), not_found (404, a resource the apiserver does not serve), conflict (409), throttled (429), server (5xx), rejected (any other status). Neither: token, the token file could not be read; answer, an answer that could not be used; local, a request that could not be built or started. |
| `logagent_k8s_events_total` | counter |  | Watch events received. |
| `logagent_k8s_lists_total` | counter |  | Pod LIST requests that succeeded. |
| `logagent_k8s_metadata_cut_total` | counter |  | Pod labels and annotations left out of the cache for want of room. |
| `logagent_k8s_pods` | gauge |  | Pods on this node in the cache. |
| `logagent_k8s_pods_let_go_total` | counter | `reason` | Pods the cache let go of to make room: an ended one for one that has not ended, or a deleted one whose files were still read. |
| `logagent_k8s_pods_refused` | gauge |  | Pods there are now that the cache has no room for: their lines go without their labels for as long as they are counted here. Each pod once, from when it is refused until it is deleted or held after all. |
| `logagent_k8s_pods_refused_total` | counter |  | Pods the cache had no room for: their lines go without their labels. |
| `logagent_k8s_stale_seconds` | gauge |  | Seconds since the apiserver last confirmed the cache. |
| `logagent_k8s_watches_total` | counter |  | Pod WATCH requests started. |

## Control plane

| metric | type | labels | |
|---|---|---|---|
| `logagent_cp_agent_config_errors_total` | counter |  | Failed agent ConfigMap reads. |
| `logagent_cp_agent_config_generation` | gauge |  | Increments each time the agents' configuration document changes. |
| `logagent_cp_agent_config_reads_total` | counter |  | Agent ConfigMap reads that succeeded. |
| `logagent_cp_connects_denied_total` | counter | `cause` | Subscriptions refused, by cause. token: a bearer token that is missing or not the one this control plane has. not_ready: this replica has not listed the pods, the namespaces or the pushed documents yet. unknown_pod: no pod holds the address the agent asks from, which every agent meets once as it starts. other_node: the pod holding that address is on another node than the one asked for. slots: control_plane.max_subscribers are all taken. |
| `logagent_cp_connects_total` | counter |  | Subscriptions accepted. |
| `logagent_cp_events_total` | counter |  | Pod changes seen, before fan-out. |
| `logagent_cp_logconfig_available` | gauge |  | Whether the LogConfig CRD is installed and readable. |
| `logagent_cp_logconfig_errors_total` | counter | `cause` | Failed apiserver requests for LogConfigs, by cause. No answer, by how far the attempt came: resolve, connect, tls, timeout, connection. An answer: unauthorized (401, the token), forbidden (403, what the service account's role may do), not_found (404, a resource the apiserver does not serve), conflict (409), throttled (429), server (5xx), rejected (any other status). Neither: token, the token file could not be read; answer, an answer that could not be used; local, a request that could not be built or started. |
| `logagent_cp_logconfig_events_total` | counter |  | LogConfig watch events received. |
| `logagent_cp_logconfig_generation` | gauge |  | Increments each time the compiled LogConfig document changes. |
| `logagent_cp_logconfig_lists_total` | counter |  | LogConfig LIST requests that succeeded. |
| `logagent_cp_logconfig_stale_seconds` | gauge |  | Seconds since the apiserver last confirmed the LogConfigs. |
| `logagent_cp_logconfig_status_errors_total` | counter |  | LogConfig status writes the apiserver refused. |
| `logagent_cp_logconfig_status_writes_total` | counter |  | LogConfig status writes that succeeded. |
| `logagent_cp_logconfig_watches_total` | counter |  | LogConfig WATCH requests started. |
| `logagent_cp_logconfigs` | gauge |  | LogConfig resources in the cluster. |
| `logagent_cp_logconfigs_rejected` | gauge |  | LogConfig resources not in force, with the reason in their status. |
| `logagent_cp_override_conflicts_total` | counter |  | Override writes refused because somebody else wrote first. |
| `logagent_cp_override_errors_total` | counter |  | Failed override reads and writes. |
| `logagent_cp_override_generation` | gauge |  | Increments each time the override document changes. |
| `logagent_cp_override_reads_total` | counter |  | Override ConfigMap reads that succeeded. |
| `logagent_cp_override_writes_total` | counter |  | Override ConfigMap writes that succeeded. |
| `logagent_cp_pods` | gauge |  | Pods in the cluster, in the cache. |
| `logagent_cp_sent_bytes_total` | counter |  | Bytes written to subscribers. |
| `logagent_cp_subscriber_drops_total` | counter |  | Subscribers dropped after being accepted. |
| `logagent_cp_subscribers` | gauge |  | Agents currently subscribed. |
| `logagent_cp_ui_foreign_hosts_total` | counter |  | Requests to the web interface for a host it does not answer to: a page elsewhere reaching it through a browser, or a name missing from control_plane.ui.hosts. |
| `logagent_cp_ui_rejects_total` | counter |  | Override documents the web interface refused. |
| `logagent_cp_ui_saves_total` | counter |  | Override documents saved through the web interface. |
| `logagent_cp_ui_views_total` | counter |  | Web interface page loads. |

## The process

| metric | type | labels | |
|---|---|---|---|
| `logagent_alloc_blocks_live` | gauge |  | Allocations made and not yet freed, as a count of blocks. |
| `logagent_alloc_calls_total` | counter | `kind` | Allocator calls made by the agent, by kind: allocate, free, resize. |
| `logagent_build_info` | gauge | `version` | Build information, always 1. |
| `logagent_cgroup_cpu_periods_total` | counter |  | Enforcement periods of the container's CPU limit that have passed, from cgroup v2's cpu.stat. Zero where no limit is set or the accounting is not visible. |
| `logagent_cgroup_cpu_throttled_ms_total` | counter |  | Milliseconds the container was stopped by its CPU limit. Nothing is read, sent or answered in that time, and no one stop is long enough to show in logagent_loop_stalled_ms_total. |
| `logagent_cgroup_cpu_throttled_periods_total` | counter |  | Of those periods, the ones in which the container had used its quota and was stopped until the next. |
| `logagent_cgroup_working_set_bytes` | gauge |  | What the kubelet charges this container: cgroup memory usage minus reclaimable file pages, the number kubectl top and the OOM killer see. Zero where cgroup v2 accounting is not visible. |
| `logagent_config_hash` | gauge | `document` | What is in force, as a number made of its bytes: `file`, the configuration file, and on an agent `overrides` and `logconfig`, the documents the control plane sends. Processes on the same text show the same number, so more than one value across the agents is agents on different texts -- a change on its way, or an agent that kept what it had. Zero where there is none: the built-in defaults, or no document yet. |
| `logagent_config_last_reload_successful` | gauge |  | Whether the latest reload of the configuration was applied: 0 from a reload that was refused until one is applied, while the process runs on an older configuration than its file; 1 otherwise, and from the start. |
| `logagent_config_reload_refused` | gauge | `cause` | Why the latest reload of the configuration was refused: 1 under its cause from the refusal until a reload is applied, 0 otherwise. invalid: the file does not load -- it does not parse, or sets what may not be set. restart_needed: it changes something only a start can set. conflict: it does not fit what is in force -- sinks still delivering what an earlier reload left them, pushed rules that would not apply under it. unreadable: the sandbox does not let the process read the file where it is now. |
| `logagent_config_reloads_total` | counter | `outcome` | Configuration reloads, by outcome. |
| `logagent_context_switches_total` | counter | `kind` | Times the process gave up the CPU, by kind: `voluntary`, to wait -- for events, nearly always -- and `involuntary`, taken from it by the scheduler while it had work to do, which is a node with no CPU to spare or a CPU limit being enforced. |
| `logagent_cpu_ms_total` | counter |  | Milliseconds of CPU this process has used, user and system together. Divided by the records that went through it, this is what a log line costs. |
| `logagent_heap_bytes` | gauge | `state` | The allocator's own accounting of the heap, by state. Published where the allocator keeps one: glibc's does, musl's -- the static image -- and one preloaded in glibc's place do not. |
| `logagent_instructions_total` | counter |  | Instructions this process has retired in user space, from the CPU's own performance counter: what the kernel does for it in system calls is not in the count, as it is in logagent_cpu_ms_total. Unlike CPU time this does not move when the clock speed does, which is what makes two measurements of the same work comparable -- it is the number the profiling drills compare. Absent where the machine exposes no performance counters, or the sandbox forbids reading them. |
| `logagent_k8s_namespace_errors_total` | counter | `cause` | Failed apiserver requests for namespaces, by cause. No answer, by how far the attempt came: resolve, connect, tls, timeout, connection. An answer: unauthorized (401, the token), forbidden (403, what the service account's role may do), not_found (404, a resource the apiserver does not serve), conflict (409), throttled (429), server (5xx), rejected (any other status). Neither: token, the token file could not be read; answer, an answer that could not be used; local, a request that could not be built or started. |
| `logagent_k8s_namespace_events_total` | counter |  | Namespace watch events received. |
| `logagent_k8s_namespace_lists_total` | counter |  | Namespace LIST requests that succeeded. |
| `logagent_k8s_namespace_stale_seconds` | gauge |  | Seconds since the apiserver last confirmed the namespaces. |
| `logagent_k8s_namespace_watches_total` | counter |  | Namespace WATCH requests started. |
| `logagent_log_messages_total` | counter | `level` | Messages the agent has logged about itself, by level -- error, warn, info, debug -- those its rate limiter dropped included (logagent_log_suppressed_total), and under warn the line the limiter writes of how many it dropped. A message below the configured level is not counted. |
| `logagent_log_suppressed_total` | counter |  | Agent log messages dropped by the internal rate limiter. |
| `logagent_logconfig_errors_total` | counter |  | LogConfig documents this agent could not apply. |
| `logagent_logconfig_resources_left_out` | gauge |  | LogConfig resources this agent leaves out of the document in force, each for naming a sink it does not have or for edit rules a record has no room for. |
| `logagent_logconfig_rules` | gauge | `section` | Rules from the compiled LogConfig document currently applied. |
| `logagent_loop_fds` | gauge |  | Descriptors the event loop watches: connections, listeners, and its inotify and signal descriptors. |
| `logagent_loop_slow_turns_total` | counter | `over` | Times the event loop ran for longer than `over` between two waits for events: its callbacks, timers and reading in one stretch, in which no connection is answered -- a destination's, a scrape's, the kubelet's probe. One past 1s is counted under 100ms as well. |
| `logagent_loop_stalled_ms_total` | counter |  | Milliseconds the process was not running when its event loop expected to be: each gap of over a second between two of the loop's looks at the clock that neither its work nor its wait accounts for -- a call that blocked, a process stopped or frozen, a node that gave it no CPU. Nothing is read, sent or answered in that time, a probe included. |
| `logagent_loop_timers` | gauge |  | Timers the event loop holds, armed or not. Steady while nothing changes: every owner that goes gives its timers back. |
| `logagent_loop_turns_total` | counter |  | Turns of the event loop: each is one wait for events and what was done about what came. Against the lines read, how many lines a turn carries; a turn for every line is an agent being woken line by line, which costs more than the reading does. |
| `logagent_metrics_series` | gauge |  | Series held in the metrics registry, which has a fixed room for them: see logagent_metrics_series_refused_total. |
| `logagent_metrics_series_refused` | gauge |  | Series asked for and not made, and missing now: what they would count is not counted. A workload's is missing until it is made -- the workload asks again when series of workloads, sinks or peers that are gone are retired, a quiet one at its next line -- or the workload has left the node; any other until the registry next has room to give. |
| `logagent_metrics_series_refused_total` | counter |  | Times a series was asked for and could not be made, the registry having no room for it or for its label values: what it would have counted is not counted. Workload metrics on a node of very many containers is how it fills. |
| `logagent_overlay_errors_total` | counter |  | Override documents this agent could not apply. |
| `logagent_overlay_rules` | gauge |  | Routing rules pushed from the control plane and currently applied. |
| `logagent_page_faults_total` | counter | `kind` | Page faults the process has taken, by kind: `minor`, answered from memory -- the heap growing, a page touched for the first time -- and `major`, read from disk, which for this process is its own code evicted under memory pressure. |
| `logagent_phase_ms_total` | counter | `phase` | Milliseconds the event loop spent in each part of itself. The parts are sequential -- one thread doing one thing at a time -- so these sum to the wall clock, and `idle` is the share of it spent waiting in epoll rather than working. Divided by the records that went through, each one is where the cost of a log line actually went. |
| `logagent_pushed_document_refused` | gauge | `document` | Whether the document this agent was last given -- sent by the control plane, or kept from its last run -- is one it could not apply: `overrides`, and `logconfig`. 1 from the refusal until a document is in force that it was given, and for all that time the agent runs the rules it had before. |
| `logagent_records_live` | gauge |  | Records that have not been released. |
| `logagent_records_live_bytes` | gauge |  | Bytes held by records that have not been released. |
| `logagent_resident_memory_bytes` | gauge |  | Resident set size in bytes. |
| `logagent_sandbox_info` | gauge | `layer`, `state`, `abi` | The state of each layer of the process sandbox, always 1. `in_force`; `off`, turned off under security in the configuration; or `unavailable`, asked for and not to be had from this kernel or under this container runtime, so that the process runs without it. `abi` is the Landlock ABI in force, which decides what Landlock restricts. |
| `logagent_server_connections_closed_total` | counter | `listener`, `reason` | Connections a listener ended before answering them, or turned away. |
| `logagent_start_time_seconds` | gauge |  | Unix start time of the process. |
| `logagent_uptime_seconds` | gauge |  | Seconds since start. |

