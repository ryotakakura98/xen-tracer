/*
 * Copyright (C) 2016 Citrix Systems R&D Ltd.
 */

#include <xen/errno.h>
#include <xen/init.h>
#include <xen/lib.h>
#include <xen/livepatch.h>
#include <xen/livepatch_elf.h>
#include <xen/mm.h>
#include <xen/pfn.h>
#include <xen/sched.h>
#include <xen/virtual_region.h>
#include <xen/vm_event.h>
#include <xen/vmap.h>

#include <asm/endbr.h>
#include <asm/fixmap.h>
#include <asm/nmi.h>
#include <asm/setup.h>

#ifdef CONFIG_PATCHABLE_FUNCTION_ENTRY
/*
 * Trampoline for livepatch tracer.
 *
 * If livepatch tracing is enabled, function entries reserve five bytes
 * of NOPs. arch_livepatch_apply_trace() replaces those NOPs with:
 *
 *     CALL      livepatch_trace_caller
 *
 * On entry to the trampoline:
 * 0(%rsp): traced function + 5
 * 8(%rsp): return address to the traced function's caller
 *
 * It will then save all the general purpose registers
 * and calls the dispatcher where registered callbacks
 * gets invoked.
 */
static void __attribute__((no_caller_saved_registers, force_align_arg_pointer,
                           patchable_function_entry(0, 0)))
livepatch_trace_caller(void)
{
    const unsigned long *frame = __builtin_frame_address(0);
    unsigned long ip = frame[1] - ARCH_PATCH_INSN_SIZE;
    unsigned long parent_ip = frame[2];

    livepatch_trace_dispatcher(ip, parent_ip);
}
#endif

static bool has_active_waitqueue(const struct vm_event_domain *ved)
{
    /* ved may be xzalloc()'d without INIT_LIST_HEAD() yet. */
    return (ved && !list_head_is_null(&ved->wq.list) &&
            !list_empty(&ved->wq.list));
}

/*
 * x86's implementation of waitqueue violates the livepatching safety principle
 * of having unwound every CPUs stack before modifying live content.
 *
 * Search through every domain and check that no vCPUs have an active
 * waitqueue.
 */
int arch_livepatch_safety_check(void)
{
    struct domain *d;

    for_each_domain ( d )
    {
#ifdef CONFIG_MEM_SHARING
        if ( has_active_waitqueue(d->vm_event_share) )
            goto fail;
#endif
#ifdef CONFIG_MEM_PAGING
        if ( has_active_waitqueue(d->vm_event_paging) )
            goto fail;
#endif
        if ( has_active_waitqueue(d->vm_event_monitor) )
            goto fail;
    }

    return 0;

 fail:
    printk(XENLOG_ERR LIVEPATCH "%pd found with active waitqueue\n", d);
    return -EBUSY;
}

int noinline arch_livepatch_quiesce(void)
{
    /*
     * Relax perms on .text/.rodata, so we can modify them.
     *
     * This relaxes perms globally, but all other CPUs are waiting on us.
     */
    relax_virtual_region_perms();
    flush_local(FLUSH_TLB_GLOBAL);

    return 0;
}

void noinline arch_livepatch_revive(void)
{
    /*
     * Reinstate perms on .text/.rodata.  This also cleans out the dirty
     * bits, which matters when CET Shstk is active.
     *
     * The other CPUs waiting for us could in principle have re-walked while
     * we were patching and cached the reduced perms in their TLB.  Therefore,
     * we need to do a global TLB flush.
     *
     * However, we can't use Xen's normal global TLB flush infrastructure, so
     * delay the TLB flush to arch_livepatch_post_action(), which is called on
     * all CPUs (including us) on the way out of patching.
     */
    tighten_virtual_region_perms();
}

int arch_livepatch_verify_func(const struct livepatch_func *func)
{
    /* If NOPing.. */
    if ( !func->new_addr )
    {
        /* Only do up to maximum amount we can put in the ->opaque. */
        if ( func->new_size > LIVEPATCH_OPAQUE_SIZE )
            return -EOPNOTSUPP;

        if ( func->old_size < func->new_size )
            return -EINVAL;
    }
    else
    {
        /*
         * Space needed now depends on whether the target function
         * start{s,ed} with an ENDBR64 instruction.
         */
        uint8_t needed = ARCH_PATCH_INSN_SIZE;

        if ( is_endbr64(func->old_addr) || is_endbr64_poison(func->old_addr) )
            needed += ENDBR64_LEN;

        if ( func->old_size < needed )
            return -EINVAL;
    }

    return 0;
}

/*
 * "noinline" to cause control flow change and thus invalidate I$ and
 * cause refetch after modification.
 */
void noinline arch_livepatch_apply(const struct livepatch_func *func,
                                   struct livepatch_fstate *state)
{
    uint8_t *old_ptr;
    uint8_t insn[sizeof(state->insn_buffer)];
    unsigned int len;

    state->patch_offset = 0;
    old_ptr = func->old_addr;

    /*
     * CET hotpatching support: We may have functions starting with an ENDBR64
     * instruction that MUST remain the first instruction of the function,
     * hence we need to move any hotpatch trampoline further into the function.
     * For that we need to keep track of the patching offset used for any
     * loaded hotpatch (to avoid racing against other fixups adding/removing
     * ENDBR64 or similar instructions).
     */
    if ( is_endbr64(old_ptr) || is_endbr64_poison(func->old_addr) )
        state->patch_offset += ENDBR64_LEN;

    /* This call must be done with ->patch_offset already set. */
    len = livepatch_insn_len(func, state);
    if ( !len )
        return;

    memcpy(state->insn_buffer, old_ptr + state->patch_offset, len);
    if ( func->new_addr )
    {
        int32_t val;

        BUILD_BUG_ON(ARCH_PATCH_INSN_SIZE != (1 + sizeof(val)));

        insn[0] = 0xe9; /* Relative jump. */
        val = func->new_addr - (func->old_addr + state->patch_offset +
                                ARCH_PATCH_INSN_SIZE);

        memcpy(&insn[1], &val, sizeof(val));
    }
    else
        add_nops(insn, len);

    memcpy(old_ptr + state->patch_offset, insn, len);
}

/*
 * "noinline" to cause control flow change and thus invalidate I$ and
 * cause refetch after modification.
 */
void noinline arch_livepatch_revert(const struct livepatch_func *func,
                                    struct livepatch_fstate *state)
{
    memcpy(func->old_addr + state->patch_offset, state->insn_buffer,
           livepatch_insn_len(func, state));
}

/*
 * "noinline" to cause control flow change and thus invalidate I$ and
 * cause refetch after modification.
 */
void noinline arch_livepatch_post_action(void)
{
    /* See arch_livepatch_revive() */
    flush_local(FLUSH_TLB_GLOBAL);
}

static nmi_callback_t *saved_nmi_callback;
/*
 * Note that because of this NOP code the do_nmi is not safely patchable.
 * Also if we do receive 'real' NMIs we have lost them.
 */
static int cf_check mask_nmi_callback(const struct cpu_user_regs *regs, int cpu)
{
    /* TODO: Handle missing NMI/MCE.*/
    return 1;
}

void arch_livepatch_mask(void)
{
    saved_nmi_callback = set_nmi_callback(mask_nmi_callback);
}

void arch_livepatch_unmask(void)
{
    set_nmi_callback(saved_nmi_callback);
}

int arch_livepatch_verify_elf(const struct livepatch_elf *elf)
{

    const Elf_Ehdr *hdr = elf->hdr;

    if ( hdr->e_machine != EM_X86_64 ||
         hdr->e_ident[EI_CLASS] != ELFCLASS64 ||
         hdr->e_ident[EI_DATA] != ELFDATA2LSB )
    {
        printk(XENLOG_ERR LIVEPATCH "%s: Unsupported ELF Machine type\n",
               elf->name);
        return -EOPNOTSUPP;
    }

    return 0;
}

bool arch_livepatch_symbol_ok(const struct livepatch_elf *elf,
                              const struct livepatch_elf_sym *sym)
{
    /* No special checks on x86. */
    return true;
}

bool arch_livepatch_symbol_deny(const struct livepatch_elf *elf,
                                const struct livepatch_elf_sym *sym)
{
    /* No special checks on x86. */
    return false;
}

int arch_livepatch_perform_rel(struct livepatch_elf *elf,
                               const struct livepatch_elf_sec *base,
                               const struct livepatch_elf_sec *rela)
{
    printk(XENLOG_ERR LIVEPATCH "%s: SHT_REL relocation unsupported\n",
           elf->name);
    return -EOPNOTSUPP;
}

int arch_livepatch_perform_rela(struct livepatch_elf *elf,
                                const struct livepatch_elf_sec *base,
                                const struct livepatch_elf_sec *rela)
{
    unsigned int i;

    for ( i = 0; i < (rela->sec->sh_size / rela->sec->sh_entsize); i++ )
    {
        const Elf_RelA *r = rela->addr + i * rela->sec->sh_entsize;
        unsigned int symndx = ELF64_R_SYM(r->r_info);
        uint8_t *dest = base->addr + r->r_offset;
        uint64_t val;

        if ( symndx == STN_UNDEF )
        {
            printk(XENLOG_ERR LIVEPATCH "%s: Encountered STN_UNDEF\n",
                   elf->name);
            return -EOPNOTSUPP;
        }
        else if ( symndx >= elf->nsym )
        {
            printk(XENLOG_ERR LIVEPATCH "%s: Relative relocation wants symbol@%u which is past end\n",
                   elf->name, symndx);
            return -EINVAL;
        }
        else if ( !elf->sym[symndx].sym )
        {
            printk(XENLOG_ERR LIVEPATCH "%s: No symbol@%u\n",
                   elf->name, symndx);
            return -EINVAL;
        }
        else if ( elf->sym[symndx].ignored )
        {
            printk(XENLOG_ERR LIVEPATCH
                   "%s: Relocation against ignored symbol %s cannot be resolved\n",
                   elf->name, elf->sym[symndx].name);
            return -EINVAL;
        }

        val = r->r_addend + elf->sym[symndx].sym->st_value;

        switch ( ELF64_R_TYPE(r->r_info) )
        {
        case R_X86_64_NONE:
            break;

        case R_X86_64_64:
            if ( r->r_offset >= base->sec->sh_size ||
                (r->r_offset + sizeof(uint64_t)) > base->sec->sh_size )
                goto bad_offset;

            *(uint64_t *)dest = val;
            break;

        case R_X86_64_PLT32:
            /*
             * Xen uses -fpic which normally uses PLT relocations
             * except that it sets visibility to hidden which means
             * that they are not used.  However, when gcc cannot
             * inline memcpy it emits memcpy with default visibility
             * which then creates a PLT relocation.  It can just be
             * treated the same as R_X86_64_PC32.
             */
        case R_X86_64_PC32:
            if ( r->r_offset >= base->sec->sh_size ||
                (r->r_offset + sizeof(uint32_t)) > base->sec->sh_size )
                goto bad_offset;

            val -= (uint64_t)dest;
            *(int32_t *)dest = val;
            if ( (int64_t)val != *(int32_t *)dest )
            {
                printk(XENLOG_ERR LIVEPATCH "%s: Overflow in relocation %u in %s for %s\n",
                       elf->name, i, rela->name, base->name);
                return -EOVERFLOW;
            }
            break;

        default:
            printk(XENLOG_ERR LIVEPATCH "%s: Unhandled relocation %lu\n",
                   elf->name, ELF64_R_TYPE(r->r_info));
            return -EOPNOTSUPP;
        }
    }

    return 0;

 bad_offset:
    printk(XENLOG_ERR LIVEPATCH "%s: Relative relocation offset is past %s section\n",
           elf->name, base->name);
    return -EINVAL;
}

/*
 * Once the resolving symbols, performing relocations, etc is complete
 * we secure the memory by putting in the proper page table attributes
 * for the desired type.
 */
int arch_livepatch_secure(const void *va, unsigned int pages, enum va_type type)
{
    unsigned long start = (unsigned long)va;
    unsigned int flag;

    ASSERT(va);
    ASSERT(pages);

    if ( type == LIVEPATCH_VA_RX )
        flag = PAGE_HYPERVISOR_RX;
    else if ( type == LIVEPATCH_VA_RW )
        flag = PAGE_HYPERVISOR_RW;
    else
        flag = PAGE_HYPERVISOR_RO;

    return modify_xen_mappings(start, start + pages * PAGE_SIZE, flag);
}

#ifdef CONFIG_PATCHABLE_FUNCTION_ENTRY
unsigned long __attribute__((patchable_function_entry(0, 0)))
arch_livepatch_trace_entry(unsigned long addr)
{
    if ( (is_endbr64((const void *)addr) || is_endbr64_poison((const void *)addr)) )
        addr += ENDBR64_LEN;

    return addr;
}

/* Make sure the patch site is in the expected state */
int arch_livepatch_verify_trace(const struct livepatch_func *trace,
                               const struct livepatch_fstate *state)
{
    const void *new_addr = livepatch_trace_caller;
    uint8_t expected[ARCH_PATCH_INSN_SIZE];
    void *site;
    long offset;
    long range = ARCH_LIVEPATCH_RANGE;
    int32_t val;

    if ( state->applied == LIVEPATCH_FUNC_NOT_APPLIED )
    {
/* Clang inserts one 5-byte NOP; GCC inserts 5 1-byte NOPs */
#ifdef __clang__
        static const uint8_t nops[] = {
            0x0f, 0x1f, 0x44, 0x00, 0x08,
        };
#else
        static const uint8_t nops[] = {
            0x90, 0x90, 0x90, 0x90, 0x90,
        };
#endif

        site = (void *)arch_livepatch_trace_entry((unsigned long)trace->old_addr);

        /* Make sure the trampoline is within the range */
        offset = new_addr - (site + ARCH_PATCH_INSN_SIZE);
        if ( offset < -range || offset >= range )
            return -EOVERFLOW;

        /* Expect the NOPs generated by the compiler */
        memcpy(expected, nops, sizeof(expected));
    }
    else
    {
        site = trace->old_addr + state->patch_offset;

        /* Expect the CALL installed when applying */
        val = new_addr - (site + ARCH_PATCH_INSN_SIZE);
        expected[0] = 0xe8; /* CALL rel32. */
        memcpy(&expected[1], &val, sizeof(val));
    }

    /* Reject the patching if the site is not as we expect */
    if ( memcmp(site, expected, sizeof(expected)) )
        return -EINVAL;

    return 0;
}

void arch_livepatch_apply_trace(const struct livepatch_func *trace,
                                struct livepatch_fstate *state)
{
    void *site = (void *)arch_livepatch_trace_entry((unsigned long)trace->old_addr);
    const void *new_addr = livepatch_trace_caller;
    uint8_t insn[ARCH_PATCH_INSN_SIZE];
    int32_t val = new_addr - (site + ARCH_PATCH_INSN_SIZE);

    state->patch_offset = site - trace->old_addr;

    insn[0] = 0xe8; /* CALL rel32. */
    memcpy(&insn[1], &val, sizeof(val));

    /* Save the instructions before patching */
    memcpy(state->insn_buffer, site, sizeof(insn));

    memcpy(site, insn, sizeof(insn));
}

void arch_livepatch_revert_trace(const struct livepatch_func *trace,
                                         struct livepatch_fstate *state)
{
    /* Restore the site with the saved instructions */
    memcpy(trace->old_addr + state->patch_offset,
           state->insn_buffer, ARCH_PATCH_INSN_SIZE);
}
#endif

void __init arch_livepatch_init(void)
{
    void *start, *end;

    start = (void *)__2M_rwdata_end;
    end = (void *)(XEN_VIRT_END - FIXADDR_X_SIZE - NR_CPUS * PAGE_SIZE);

    BUG_ON(end <= start);

    vm_init_type(VMAP_XEN, start, end);
}
/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * tab-width: 4
 * indent-tabs-mode: nil
 * End:
 */
