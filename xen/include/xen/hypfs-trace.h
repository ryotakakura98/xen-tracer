/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __XEN_HYPFS_TRACE_H__
#define __XEN_HYPFS_TRACE_H__

#include <xen/init.h>
#include <xen/list.h>
#include <xen/livepatch.h>
#include <xen/symbols.h>
#include <xen/types.h>

struct payload;
struct tracer;

/* State tracking the selected tracer and target function */
struct trace_context {
    const struct tracer *current_trace; /* Currently selected tracer */
    struct payload *payload; /* Payload used for uploading tracers */
    struct livepatch_func *func; /* Target function and tracer's callback address */
    bool tracing_on; /* Whether callbacks may record events */
    char filter_name[KSYM_NAME_LEN]; /* Name of the target function */
};

/* Operations registered by each tracer */
struct tracer {
    const char *name; /* Name of the tracer */
    int (*enter)(struct trace_context *tr); /* Called when entering /tracing/trace */
    void (*exit)(struct trace_context *tr); /* Called when exiting /tracing/trace */
    int (*init)(struct trace_context *tr); /* Called when this tracer is selected */
    int (*reset)(struct trace_context *tr); /* Called when this tracer is being deselected */
    int (*start)(struct trace_context *tr); /* Called before recording gets enabled */
    int (*stop)(struct trace_context *tr); /* Called before recording gets disabled */
    int (*clear_trace)(struct trace_context *tr); /* Clear recorded events at the user's request */
    unsigned int (*get_trace_size)(struct trace_context *tr); /* Required output buffer size */
    ssize_t (*print_trace)(struct trace_context *tr, char *buf, size_t size); /* Format recorded output */
    struct list_head list; /* Linked to 'tracer_list' */
};

/* Livepatch status shown under /filter_status */
struct livepatch_trace_status {
    unsigned long installed_ip;
    uint32_t state;
    int rc;
    bool pending;
};

int __init trace_register_tracer(struct tracer *tracer);

int trace_register_callback(livepatch_trace_func_t callback);
int trace_unregister_callback(livepatch_trace_func_t callback);
void trace_dispatch_callbacks(unsigned long ip, unsigned long parent_ip);
int prepare_tracer(const struct tracer *new, struct tracer **result);
void register_uploaded_tracer(struct tracer *tr);
void unregister_uploaded_tracer(struct tracer *tr);
void free_tracer(struct tracer *tr);

void livepatch_trace_get_status(const struct payload *payload,
                                struct livepatch_trace_status *status);

#endif /* __XEN_HYPFS_TRACE_H__ */
