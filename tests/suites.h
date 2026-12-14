/* suites.h -- every unit suite, declared in one place so that both the runner
 * and each suite's definition see the same prototype. */
#ifndef LOGAGENT_TEST_SUITES_H
#define LOGAGENT_TEST_SUITES_H

void suite_util(void);
void suite_metrics(void);
void suite_cri(void);
void suite_source(void);
void suite_tailer(void);
void suite_watcher(void);
void suite_queue(void);
void suite_yaml(void);
void suite_json(void);
void suite_multiline(void);
void suite_parse(void);
void suite_route(void);
void suite_config(void);
void suite_es(void);
void suite_otlp(void);
void suite_httplog(void);
void suite_cpustat(void);
void suite_proto(void);
void suite_snappy(void);
void suite_lz4(void);
void suite_deflate(void);
void suite_inflate(void);
void suite_text(void);
void suite_podcache(void);
void suite_docguard(void);
void suite_cpclient(void);
void suite_overlay(void);
void suite_logconfig(void);
void suite_lcstore(void);
void suite_expr(void);
void suite_edit(void);
void suite_matching(void);
void suite_redact(void);
void suite_checkpoint(void);
void suite_sink(void);
void suite_lanes(void);
void suite_server(void);
void suite_cacerts(void);
void suite_conn(void);
void suite_loop(void);
void suite_tlscrypto(void);
void suite_sandbox(void);

#endif /* LOGAGENT_TEST_SUITES_H */
