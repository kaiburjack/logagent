/* cpui.h -- the control plane's web interface.
 *
 * Two things an operator cannot get any other way: seeing what the fleet is
 * actually doing, and changing where a workload's logs go without editing a
 * ConfigMap on every node and waiting for a reload.
 *
 * It is a third listener, not a third path on an existing one, for the reason
 * server.h already gives about the other two: the telemetry port is
 * unauthenticated, probed by the kubelet, and deliberately refuses to hold
 * more than a handful of small connections; the fan-out port holds a few
 * hundred connections open for hours and never reads a body. A page that
 * accepts PUTs of a document belongs to neither, and giving one of them an
 * exception flag is how that flag ends up set on the wrong connection.
 *
 * **Nothing here authenticates.** Reaching the port is authority to change
 * what the whole cluster collects. What stands in front of it is the
 * NetworkPolicy and, in practice, `kubectl port-forward` -- and in a cluster
 * whose CNI does not enforce NetworkPolicy, nothing at all. That is a
 * deliberate choice for this deployment and it is the first thing to revisit
 * before running it anywhere it can be reached from a pod that is not the
 * operator's own. Leaving control_plane.ui.listen empty turns the whole
 * listener off, which is the setting for a cluster where changes should only
 * ever come from a reviewed ConfigMap.
 *
 * Writes go to the ConfigMap and come back through the store's own read path,
 * so the page cannot show a change that was not persisted, and both replicas
 * converge on the same document without talking to each other.
 */
#ifndef LOGAGENT_CPUI_H
#define LOGAGENT_CPUI_H

#include "cpserver.h"
#include "cpstore.h"
#include "lcstore.h"
#include "k8s.h"
#include "loop.h"

typedef struct cpui cpui;

typedef struct {
    const char *listen; /* "0.0.0.0:9552" */
    /* The names it answers to besides localhost and an address (cpui.c,
     * host_is_ours): control_plane.ui.hosts. */
    const char *const *hosts;
    uint32_t           host_count;

    /* What the page reports on, and what it writes to. */
    k8s      *watch;
    cpserver *fanout;
    cpstore  *store;
    /* The DaemonSet's ConfigMap, read-only. May be nullptr, in which case the
     * page shows overrides without the rules they sit among -- usable, but it
     * asks the operator to hold the configured order in their head, which is
     * the thing priorities exist to stop. */
    cpstore  *agent_cfg;

    /* The LogConfig store, read-only: the page lists each resource with its
     * verdict and folds the compiled routes into the one evaluation order.
     * nullptr when the resources are not watched. Editing happens with kubectl
     * by design -- the resources belong to the teams, not to this page. */
    lcstore *logconfigs;

    /* Shown in the header, so that a person with two tabs open can tell which
     * replica each one is talking to. */
    const char *pod_name;
    uint64_t    start_ms;
} cpui_config;

cpui *cpui_new(evloop *loop, const cpui_config *cfg);
void  cpui_free(cpui *ui);

#endif /* LOGAGENT_CPUI_H */
