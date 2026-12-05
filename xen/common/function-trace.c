/* SPDX-License-Identifier: GPL-2.0-only */
#include <xen/cpu.h>
#include <xen/init.h>
#include <xen/lib.h>
#include <xen/percpu.h>
#include <xen/preempt.h>
#include <xen/time.h>
#include <xen/hypfs-trace.h>
#include <xen/symbols.h>
#include <xen/sched.h>
#include <xen/irq.h>
#include <xen/smp.h>
#include <xen/softirq.h>
#include <xen/cpumask.h>
#include <xen/xmalloc.h>

#include <asm/system.h>

#define FUNCTION_TRACE_CTX_NORMAL  0
#define FUNCTION_TRACE_CTX_IRQ     (1U << 0)
#define FUNCTION_TRACE_CTX_IDLE    (1U << 1)
#define FUNCTION_TRACE_CTX_IRQS_OFF (1U << 2)
#define FUNCTION_TRACE_CTX_RESCHED  (1U << 3)
#define FUNCTION_TRACE_RECORD_TEXT_SIZE (2 * KSYM_NAME_LEN + 128)
#define FUNCTION_TRACE_BUFSIZE 256

static const char function_trace_header[] =
    "#\n"
    "#                    _---------=> irqs-off\n"
    "#                    |_--------=> need-resched\n"
    "#                    ||_-------=> in-irq\n"
    "#                    |||  _----=> preempt-depth\n"
    "#                    |||  |\n"
    "# DOMAIN/VCPU  PCPU  |||  |     TIMESTAMP         FUNCTION\n"
    "#          |     |   |||  |              |        |\n";

struct function_trace_record {
    uint64_t timestamp; /* Timestamp of when the event occurred */
    unsigned long ip; /* The address of the traced function */
    unsigned long parent_ip; /* The address where the traced function was called */
    unsigned int pcpu; /* pCPU */
    domid_t domid; /* Domain ID */
    unsigned int vcpuid; /* vCPU */
    unsigned int context_flags; /* Execution context */
    unsigned int preempt_depth; /* Preempt count */
};

struct function_trace_cpu_buffer {
    struct function_trace_record records[FUNCTION_TRACE_BUFSIZE];
    unsigned int head;
    uint64_t written;
};

struct buffer_iterator {
    const struct function_trace_cpu_buffer *buffer;
    unsigned int start;
    unsigned int count;
    unsigned int next;
};

static DEFINE_PER_CPU(struct function_trace_cpu_buffer, function_trace_buffer);
static DEFINE_PER_CPU(bool, function_trace_recursing);

struct function_trace_snapshot {
    char *buf;
    unsigned int size;
};

static DEFINE_PER_CPU(struct function_trace_snapshot, function_trace_snapshot);

static void cf_check function_trace_callback(unsigned long ip, unsigned long parent_ip)
{
    struct function_trace_cpu_buffer *buf;
    struct function_trace_record *rec;
    unsigned int ctx = FUNCTION_TRACE_CTX_NORMAL;
    unsigned long pending;

    if ( this_cpu(function_trace_recursing) )
        return;

    this_cpu(function_trace_recursing) = true;

    buf = &this_cpu(function_trace_buffer);
    rec = &buf->records[buf->head];

    rec->preempt_depth = preempt_count();

    if ( !local_irq_is_enabled() )
        ctx |= FUNCTION_TRACE_CTX_IRQS_OFF;

    pending = softirq_pending(smp_processor_id());
    if ( pending & ((1UL << SCHEDULE_SOFTIRQ) |
                    (1UL << SCHED_SLAVE_SOFTIRQ)) )
        ctx |= FUNCTION_TRACE_CTX_RESCHED;

    rec->timestamp = NOW();
    rec->ip = ip;
    rec->parent_ip = parent_ip;
    rec->pcpu = smp_processor_id();

    if ( in_irq() )
        ctx |= FUNCTION_TRACE_CTX_IRQ;

    if ( is_idle_vcpu(current) )
        ctx |= FUNCTION_TRACE_CTX_IDLE;

    rec->context_flags = ctx;
    rec->domid = current->domain->domain_id;
    rec->vcpuid = current->vcpu_id;

    buf->head = (buf->head + 1) % FUNCTION_TRACE_BUFSIZE;
    buf->written++;

    this_cpu(function_trace_recursing) = false;
}

static int cf_check function_tracer_clear(struct trace_context *tr)
{
    struct function_trace_cpu_buffer *buf;
    unsigned int cpu;

    /*
     * Clear offline CPUs' buffer too so that the old
     * records don't reappear.
     */
    for_each_present_cpu ( cpu )
    {
        buf = &per_cpu(function_trace_buffer, cpu);
        buf->head = 0;
        buf->written = 0;
    }

    return 0;
}

static int cf_check function_tracer_init(struct trace_context *tr)
{
    int rc;

    rc = function_tracer_clear(tr);
    if ( rc )
        return rc;

    return trace_register_callback(function_trace_callback);
}

static int cf_check function_tracer_reset(struct trace_context *tr)
{
    return trace_unregister_callback(function_trace_callback);
}

static void format_ip(char *buf, size_t size, unsigned long ip)
{
    const char *name;
    unsigned long sym_size, offset;
    char namebuf[KSYM_NAME_LEN + 1];

    name = symbols_lookup(ip, &sym_size, &offset, namebuf);
    if ( name )
        snprintf(buf, size, "%s", name);
    else
        snprintf(buf, size, "0x%lx", ip);
}

static unsigned int function_trace_buffer_size(void)
{
    unsigned int size = sizeof(function_trace_header) + 128;
    unsigned int cpu, count;
    struct function_trace_cpu_buffer *buf;

    for_each_present_cpu ( cpu )
    {
        buf = &per_cpu(function_trace_buffer, cpu);
        count = min(buf->written, (uint64_t)FUNCTION_TRACE_BUFSIZE);
        size += count * FUNCTION_TRACE_RECORD_TEXT_SIZE;
    }

    return size;
}

/*
 * Recording is stopped and callbacks have drained.
 * The cpu_maps lock keeps the cpu set stable.
 */
static ssize_t function_trace_format_buffers(char *buf, size_t size)
{
    struct buffer_iterator *iters;
    unsigned int cpu, nr_iters = 0;
    uint64_t entries = 0, written = 0;
    size_t pos = 0;

    iters = xzalloc_array(struct buffer_iterator, nr_cpu_ids);
    if ( !iters )
        return -ENOMEM;

    pos += (size_t)scnprintf(buf + pos, size - pos, "# tracer: function\n#\n");

    for_each_present_cpu ( cpu )
    {
        const struct function_trace_cpu_buffer *cbuf = &per_cpu(function_trace_buffer, cpu);
        struct buffer_iterator *iter = &iters[nr_iters++];

        iter->buffer = cbuf;
        iter->count = min(cbuf->written, (uint64_t)FUNCTION_TRACE_BUFSIZE);
        iter->start = cbuf->written >= FUNCTION_TRACE_BUFSIZE ? cbuf->head : 0;

        entries += iter->count;
        written += cbuf->written;
    }

    pos += (size_t)scnprintf(buf + pos, size - pos,
                     "# entries-in-buffer/entries-written: "
                     "%"PRIu64"/%"PRIu64"   #P:%u\n",
                     entries, written, num_present_cpus());
    pos += (size_t)scnprintf(buf + pos, size - pos, "%s", function_trace_header);

    while ( pos < size - 1 )
    {
        const struct function_trace_record *rec = NULL;
        unsigned int i, selected = 0;
        char func_str[KSYM_NAME_LEN];
        char parent_str[KSYM_NAME_LEN];
        char vcpu_str[32];
        uint64_t seconds;
        unsigned int useconds;

        for ( i = 0; i < nr_iters; i++ )
        {
            const struct buffer_iterator *iter = &iters[i];
            const struct function_trace_record *next_rec;
            unsigned int idx;

            if ( iter->next == iter->count )
                continue;

            idx = (iter->start + iter->next) % FUNCTION_TRACE_BUFSIZE;
            next_rec = &iter->buffer->records[idx];

            if ( !rec || next_rec->timestamp < rec->timestamp )
            {
                rec = next_rec;
                selected = i;
            }
        }

        if ( !rec )
            break;

        iters[selected].next++;

        format_ip(func_str, sizeof(func_str), rec->ip);
        format_ip(parent_str, sizeof(parent_str), rec->parent_ip);

        seconds = rec->timestamp / 1000000000ULL;
        useconds = (unsigned int)(rec->timestamp % 1000000000ULL) / 1000;

        if ( rec->context_flags & FUNCTION_TRACE_CTX_IDLE )
            snprintf(vcpu_str, sizeof(vcpu_str), "idle");
        else
            snprintf(vcpu_str, sizeof(vcpu_str), "d%u/v%u",
                     rec->domid, rec->vcpuid);

        pos += (size_t)scnprintf(buf + pos, size - pos,
                         "%14s [%03u] %c%c%c%3u %13"PRIu64".%06u: %s <-%s\n",
                         vcpu_str, rec->pcpu,
                         rec->context_flags & FUNCTION_TRACE_CTX_IRQS_OFF ? 'y' : 'n',
                         rec->context_flags & FUNCTION_TRACE_CTX_RESCHED ? 'y' : 'n',
                         rec->context_flags & FUNCTION_TRACE_CTX_IRQ ? 'y' : 'n',
                         rec->preempt_depth, seconds, useconds, func_str, parent_str);
    }

    xfree(iters);

    return (ssize_t)pos;
}

/*
 * Capture the snapshot that can be used for the sizing and rendering
 * for reading /tracing/trace.
 */
static int cf_check function_tracer_enter(struct trace_context *tr)
{
    struct function_trace_snapshot *snap = &this_cpu(function_trace_snapshot);
    unsigned int size;
    char *buf = NULL;
    ssize_t len;
    int rc;

    if ( !get_cpu_maps() )
        return -EBUSY;

    size = function_trace_buffer_size();

    buf = xzalloc_array(char, size);
    if ( !buf )
    {
        rc = -ENOMEM;
        goto out;
    }

    len = function_trace_format_buffers(buf, size);
    if ( len < 0 )
    {
        rc = (int)len;
        goto out;
    }
    buf[len] = '\0';

    snap->buf = buf;
    snap->size = (unsigned int)len + 1;
    buf = NULL;
    rc = 0;
 out:
    put_cpu_maps();
    xfree(buf);
    return rc;
}

static void cf_check function_tracer_exit(struct trace_context *tr)
{
    struct function_trace_snapshot *snap = &this_cpu(function_trace_snapshot);

    XFREE(snap->buf);
    snap->size = 0;
}

static unsigned int cf_check function_tracer_get_trace_size(struct trace_context *tr)
{
    const struct function_trace_snapshot *snap = &this_cpu(function_trace_snapshot);

    return snap->size;
}

static ssize_t cf_check function_tracer_print_trace(struct trace_context *tr,
                                                  char *buf, size_t size)
{
    const struct function_trace_snapshot *snap = &this_cpu(function_trace_snapshot);

    if ( size < snap->size )
        return -ENOBUFS;

    memcpy(buf, snap->buf, snap->size);
    return snap->size - 1;
}

static struct tracer function_tracer = {
    .name = "function",
    .init = function_tracer_init,
    .reset = function_tracer_reset,
    .clear_trace = function_tracer_clear,
    .enter = function_tracer_enter,
    .exit = function_tracer_exit,
    .get_trace_size = function_tracer_get_trace_size,
    .print_trace = function_tracer_print_trace,
};

static int __init cf_check function_trace_init(void)
{
    return trace_register_tracer(&function_tracer);
}
__initcall(function_trace_init);
