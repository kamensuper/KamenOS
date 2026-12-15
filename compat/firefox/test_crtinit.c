/* Only simulated transitions on inert bytes. Never maps an actual PE text
 * byte executable; real ranges are used for read-only validation. */
#ifndef KWIN_VM_HOST_TEST
#error This fixture requires an inert host VM
#endif
#include "kwin_crtinit.h"
#include "kwin_ff_five.h"
#include "test_crt_shared.h"
#define F1 (APP+PG+16)
#define F2 (APP+PG+80)
#define F3 (APP+PG+96)
#define RA (APP+PG+120)
#define LIST (APP+2*PG)
static struct kwin_crtinit state;
static u32 closed;
static u64 refuse;
static struct kwin_five_guard guards;
static bool approve(void *ctx,const kwin_vm *owner,u64 dest) {
    CHECK(ctx==&guards && owner==vm);
    if (dest==refuse) return false;
    return dest==F1 || dest==F2 || dest==F3 ||
           kwin_five_classify(&guards,dest)==KWIN_FIVE_CANDIDATE;
}
static bool close_streams(void *ctx,const kwin_vm *owner) {
    CHECK(ctx==&closed && owner==vm);
    ++closed;
    return true;
}
static u64 resolve(const char *dll,const char *sym,u16 ord) {
    return kwin_crtinit_import(&state,dll,sym,ord);
}
static bool dispatch(struct regs *r) { return kwin_crtinit_call(&state,&proc,r); }
static struct regs call_at(u64 sp,u32 op,u64 a,u64 b,bool expected) {
    struct regs r=frame(op,a,b,0,0);
    r.rsp=sp; put(sp,&(u64){RA},8);
    CHECK(dispatch(&r)==expected);
    return r;
}
static struct regs call(u32 op,u64 a,u64 b,bool expected) { return call_at(TOP-40,op,a,b,expected); }
#define CALL(n,a,b) call(KINIT_##n,a,b,true)
#define DENY(n,a,b) call(KINIT_##n,a,b,false)
static struct regs returned(struct regs r,u32 result) {
    CHECK(kwin_crtinit_pending(&state));
    CHECK(!(r.rsp&7) && (r.rsp&15)==8 && ptr_at(r.rsp)==KWIN_CRTINIT_RETURN);
    CHECK(!r.rcx && !r.rdx && !r.r8 && !r.r9);
    r.rip=KWIN_CRTINIT_RETURN+10; r.rsp+=8;
    r.r10=result; r.rax=KINIT_RETURN;
    return r;
}
static struct regs resume(struct regs r,u32 result) {
    r=returned(r,result); CHECK(dispatch(&r)); return r;
}
static void ended(struct regs r,u32 op,u32 result) {
    CHECK(!kwin_crtinit_pending(&state) && r.rax==result);
    CHECK(r.rip==kwin_invoke_address(op)+7 && r.rsp==TOP-40 && ptr_at(r.rsp)==RA);
}
static void setup(void) {
    begin(NULL,0);
    const u64 list[]={0,F1,0,F2,F3,0,F1,RA,APP,KWIN_CRTINIT_RETURN,KWIN_THUNK_VA};
    CHECK(kwin_vm_map(vm,LIST,PG,KWIN_VM_R,list,sizeof list));
    fail_after=0; CHECK(!kwin_crtinit_enable(&state,vm)); fail_after=-1;
    CHECK(kwin_crtinit_enable(&state,vm) && !kwin_crtinit_enable(&state,vm));
    CHECK(!kwin_crtinit_guard(&state,&guards,approve));
    seal();
    CHECK(kwin_vm_check(vm,KWIN_CRTINIT_RETURN,12,RX));
    CHECK(!kwin_vm_check(vm,KWIN_CRTINIT_RETURN,1,KWIN_VM_W));
    CHECK(kwin_vm_check(vm,KWIN_CRTINIT_RETURN+PG,16*PG,RW));
    CHECK(!kwin_vm_check(vm,KWIN_CRTINIT_RETURN+PG,1,KWIN_VM_X));
    DENY(_initterm,LIST,LIST+16);
    CHECK(!kwin_crtinit_guard(&state,NULL,approve));
    CHECK(!kwin_crtinit_guard(&state,&guards,NULL));
    CHECK(kwin_crtinit_guard(&state,&guards,approve));
    CHECK(!kwin_crtinit_guard(&state,&guards,approve));
}
static void teardown(void) {
    kwin_crtinit_release(&state); kwin_crtinit_release(&state);
    CHECK(!state.owner && !state.bank && !state.approved);
    finish();
}
static void basic(void) {
    const char *dll="api-ms-win-crt-runtime-l1-1-0.dll";
    CHECK(resolve(dll,"_initterm",0)==kwin_invoke_address(KINIT__initterm));
    CHECK(!resolve(dll,"_initterm",1) && !resolve(dll,"_initterm_E",0));
    CHECK(!resolve(dll,"KINIT_RETURN",0) && !resolve("kernel32.dll","_initterm",0));
    CHECK(!kwin_crtinit_op(0x400) && !kwin_crtinit_op(0x3f6) && kwin_crtinit_op(KINIT_RETURN));
    struct regs r=frame(KINIT_RETURN,0,0,0,0);
    CHECK(!dispatch(&r));
    r.rip=KWIN_CRTINIT_RETURN+10; CHECK(!dispatch(&r));
    DENY(_initterm,DATA,DATA+8);
    DENY(_initterm,LIST+8,LIST);
    DENY(_initterm,LIST,LIST+1);
    DENY(_initterm,LIST+1,LIST+8);
    DENY(_initterm,LIST,LIST+PG+8);
    DENY(_initterm,LIST+6*8,LIST+8*8);
    DENY(_initterm,LIST+8*8,LIST+9*8);
    DENY(_initterm,LIST+9*8,LIST+10*8);
    DENY(_initterm,LIST+10*8,LIST+11*8);
    CHECK(!kwin_crtinit_pending(&state));
    ended(CALL(_initterm,LIST,LIST),KINIT__initterm,0);
    ended(CALL(_initterm_e,LIST,LIST+8),KINIT__initterm_e,0);
    r=CALL(_initterm_e,LIST,LIST+48); CHECK(r.rip==F1 && r.rsp==TOP-88);
    r=resume(r,0); CHECK(r.rip==F2);
    r=resume(r,0xfedcbau); ended(r,KINIT__initterm_e,0xfedcbau);
    r=CALL(_initterm,LIST,LIST+48); CHECK(r.rip==F1);
    r=resume(r,12); CHECK(r.rip==F2);
    r=resume(r,34); CHECK(r.rip==F3);
    ended(resume(r,56),KINIT__initterm,0);
    call_at(LOW+8,KINIT__initterm,LIST,LIST+16,false);
}
/* Narrow tail caller witness: runtime itself checks signed target bytes,
 * service ID and arguments. MK1 takes no authority from the active view. */
static void initializer_tail(void) {
    const struct kwin_thread_view primary={proc.layout.teb,LOW,TOP,proc.tid};
    proc.active=&primary;
    struct regs r=CALL(_initterm,LIST,LIST+48);
    CHECK(kwin_crtinit_tail_initializer(&state,&proc,&r)==F1);
    CHECK(!kwin_crtinit_tail_onexit(&state,&proc,&r));
    struct regs t=r;
    t.rax=0x3b0; t.rip=kwin_invoke_address(0x3b0)+7;
    CHECK(kwin_crtinit_tail_initializer(&state,&proc,&t)==F1);
#define REJECT(field,bad) do { struct regs copy=t; copy.field=(bad); \
    CHECK(!kwin_crtinit_tail_initializer(&state,&proc,&copy)); } while (0)
    REJECT(rsp,t.rsp+16); REJECT(rsp,t.rsp-8);
    REJECT(cs,8); REJECT(ss,0); REJECT(err,1); REJECT(vec,0x81);
    REJECT(rflags,0); REJECT(rflags,0x602); REJECT(rflags,0x3202);
    REJECT(rbx,1); REJECT(rbp,1); REJECT(rdi,3); REJECT(rsi,255);
    REJECT(r12,1); REJECT(r13,2); REJECT(r14,3); REJECT(r15,4);
#undef REJECT
    struct kwin_thread_view other=primary;
    proc.active=&other;
#define FOREIGN(field) do { other=primary; ++other.field; \
    CHECK(!kwin_crtinit_tail_initializer(&state,&proc,&t)); } while (0)
    FOREIGN(teb); FOREIGN(tid); FOREIGN(stack_top); FOREIGN(stack_limit);
#undef FOREIGN
    proc.active=&primary;
    put(TOP-40,&(u64){F2},8);
    CHECK(!kwin_crtinit_tail_initializer(&state,&proc,&t));
    put(TOP-40,&(u64){RA},8);
    put(TOP-88,&(u64){F2},8);
    CHECK(!kwin_crtinit_tail_initializer(&state,&proc,&t));
    put(TOP-88,&(u64){KWIN_CRTINIT_RETURN},8);
    refuse=F1; CHECK(!kwin_crtinit_tail_initializer(&state,&proc,&t)); refuse=0;
    CHECK(kwin_crtinit_tail_initializer(&state,&proc,&t)==F1);
    struct regs nested=call_at(r.rsp-48,KINIT__initterm_e,LIST+24,LIST+32,true);
    CHECK(!kwin_crtinit_tail_initializer(&state,&proc,&t));
    CHECK(kwin_crtinit_tail_initializer(&state,&proc,&nested)==F2);
    nested=resume(nested,17);
    CHECK(nested.rax==17 && kwin_crtinit_tail_initializer(&state,&proc,&t)==F1);
    r=resume(r,0); CHECK(kwin_crtinit_tail_initializer(&state,&proc,&r)==F2);
    r=resume(r,0); CHECK(kwin_crtinit_tail_initializer(&state,&proc,&r)==F3);
    ended(resume(r,0),KINIT__initterm,0);
    CHECK(!kwin_crtinit_tail_initializer(&state,&proc,&t));
    proc.active=NULL;
}
static void bad_frames(void) {
    struct regs r=CALL(_initterm,LIST,LIST+16);
    r=returned(r,0);
#define REJECT(field,bad) do { struct regs copy=r; copy.field=(bad); CHECK(!dispatch(&copy)); } while (0)
    REJECT(rip,r.rip+1); REJECT(rip,kwin_invoke_address(KINIT_RETURN)+7);
    REJECT(rsp,r.rsp+8); REJECT(rsp,DATA); REJECT(r10,UINT64_MAX);
    REJECT(cs,8); REJECT(ss,0); REJECT(err,1); REJECT(vec,0x81);
    REJECT(rflags,0); REJECT(rflags,0x602); REJECT(rflags,0x3202);
    REJECT(rbx,1); REJECT(rbp,1); REJECT(rdi,3); REJECT(rsi,255);
    REJECT(r12,1); REJECT(r13,2); REJECT(r14,3); REJECT(r15,4);
#undef REJECT
    const struct kwin_thread_view other={proc.layout.teb,LOW,TOP,99};
    proc.active=&other; CHECK(!dispatch(&r)); proc.active=NULL;
    put(TOP-40,&(u64){F2},8); CHECK(!dispatch(&r)); put(TOP-40,&(u64){RA},8);
    put(TOP-88,&(u64){F2},8); CHECK(!dispatch(&r)); put(TOP-88,&(u64){KWIN_CRTINIT_RETURN},8);
    CHECK(dispatch(&r)); ended(r,KINIT__initterm,0);
    r=CALL(_initterm,LIST,LIST+16);
    struct regs nested=call_at(r.rsp-48,KINIT__initterm_e,LIST,LIST+16,true);
    CHECK(nested.rip==F1 && nested.rsp==r.rsp-96);
    nested=resume(nested,17);
    CHECK(nested.rax==17 && nested.rip==kwin_invoke_address(KINIT__initterm_e)+7);
    ended(resume(r,0),KINIT__initterm,0);
}
static void exits(void) {
    CHECK(CALL(_initialize_onexit_table,0,0).rax==UINT32_MAX);
    DENY(_initialize_onexit_table,LIST,0);
    DENY(_initialize_onexit_table,TOP-40,0);
    DENY(_initialize_onexit_table,KWIN_CRTINIT_RETURN+PG,0);
    CHECK(CALL(_execute_onexit_table,DATA,0).rax==UINT32_MAX);
    CHECK(CALL(_register_onexit_function,DATA,F1).rax==UINT32_MAX);
    CHECK(CALL(_initialize_onexit_table,DATA,0).rax==0);
    DENY(_initialize_onexit_table,DATA+8,0);
    DENY(_register_onexit_function,DATA,RA);
    CHECK(!CALL(_register_onexit_function,DATA,F1).rax);
    CHECK(!CALL(_register_onexit_function,DATA,F2).rax);
    CHECK(!CALL(_initialize_onexit_table,DATA,0).rax);
    const u64 array=ptr_at(DATA);
    CHECK(array && ptr_at(DATA+8)==array+16 && ptr_at(DATA+16)==array+PG);
    CHECK(ptr_at(array)==F1 && ptr_at(array+8)==F2);
    put(DATA+8,&(u64){HOLE},8); DENY(_execute_onexit_table,DATA,0); put(DATA+8,&(u64){array+16},8);
    struct regs r=CALL(_execute_onexit_table,DATA,0);
    CHECK(r.rip==F2);
    CHECK(kwin_crtinit_tail_onexit(&state,&proc,&r)==F2);
    CHECK(!kwin_crtinit_tail_initializer(&state,&proc,&r));
    struct regs badtail=r;
    badtail.rsp+=16; CHECK(!kwin_crtinit_tail_onexit(&state,&proc,&badtail));
    badtail=r; ++badtail.r12; CHECK(!kwin_crtinit_tail_onexit(&state,&proc,&badtail));
    badtail=r; badtail.cs=8; CHECK(!kwin_crtinit_tail_onexit(&state,&proc,&badtail));
    badtail=r; badtail.err=1; CHECK(!kwin_crtinit_tail_onexit(&state,&proc,&badtail));
    badtail=r; badtail.rflags|=0x100; CHECK(!kwin_crtinit_tail_onexit(&state,&proc,&badtail));
    put(r.rsp,&(u64){RA},8); CHECK(!kwin_crtinit_tail_onexit(&state,&proc,&r));
    put(r.rsp,&(u64){KWIN_CRTINIT_RETURN},8);
    refuse=F2; CHECK(!kwin_crtinit_tail_onexit(&state,&proc,&r)); refuse=0;
    CHECK(kwin_crtinit_tail_onexit(&state,&proc,&r)==F2);

    struct regs push=call_at(r.rsp-48,KINIT__register_onexit_function,DATA,F3,true);
    CHECK(!push.rax);
    r=resume(r,1); CHECK(r.rip==F3);
    r=resume(r,2); CHECK(r.rip==F1);
    CHECK(kwin_crtinit_tail_onexit(&state,&proc,&r)==F1);
    ended(resume(r,3),KINIT__execute_onexit_table,0);
    CHECK(!kwin_crtinit_tail_onexit(&state,&proc,&r));
    CHECK(!ptr_at(DATA) && !ptr_at(DATA+8) && !ptr_at(DATA+16));
    CHECK(CALL(_execute_onexit_table,DATA,0).rax==UINT32_MAX);
    CHECK(!CALL(_initialize_onexit_table,DATA,0).rax);
    ended(CALL(_execute_onexit_table,DATA,0),KINIT__execute_onexit_table,0);
    CHECK(!CALL(_crt_atexit,F1,0).rax); CHECK(!CALL(_crt_atexit,F2,0).rax);
    CHECK(!CALL(_register_thread_local_exe_atexit_callback,F3,0).rax);
    DENY(_register_thread_local_exe_atexit_callback,F2,0);
    DENY(_cexit,0,0);
    CHECK(kwin_crtinit_streams(&state,&closed,close_streams));
    CHECK(!kwin_crtinit_streams(&state,&closed,close_streams));
    r=CALL(_cexit,0,0); CHECK(r.rip==F3);
    r=resume(r,9); CHECK(r.rip==F2 && !closed);
    r=resume(r,10); CHECK(r.rip==F1 && !closed);
    ended(resume(r,11),KINIT__cexit,0); CHECK(closed==1);
    DENY(_cexit,0,0);
}
#ifdef KWIN_CRT_GRAPH
/* First/last RVAs are the actual arguments passed by the six import
 * call sites in the SHA-256-pinned files. Only read their data. Map
 * blank RX reservations for VM permission checks, never image code. */
struct sequence { u32 idx,op,start,end,count; };
static const struct sequence ranges[]={
    {0,KINIT__initterm_e,0x6da10,0x6da28,2}, {0,KINIT__initterm,0x6d9e0,0x6d9f8,2},
    {1,KINIT__initterm_e,0xa24e0,0xa24e8,0}, {1,KINIT__initterm,0xa2490,0xa24c8,6},
    {2,KINIT__initterm_e,0x63840,0x63850,1}, {2,KINIT__initterm,0x63670,0x63838,56}
};
static void actual_ranges(const char *dir,u64 delta) {
    static const char *names[]={"firefox.exe","mozglue.dll","msvcp140.dll",
                                "vcruntime140.dll","vcruntime140_1.dll"};
    struct kwin_pe_plan plans[5];
    struct kwin_guard_input input[5];
    u8 *images[5];
    u64 bases[5];
    begin(NULL,0);
    for (u32 j=0;j<5;j++) {
        char path[2048];
        int n=snprintf(path,sizeof path,"%s/%s",dir,names[j]);
        CHECK(n>0 && (size_t)n<sizeof path);
        FILE *f=fopen(path,"rb"); CHECK(f && !fseek(f,0,SEEK_END));
        long len=ftell(f); CHECK(len>0 && len<KWIN_PE_MAX_BYTES && !fseek(f,0,SEEK_SET));
        size_t bytes=(size_t)len;
        u8 *raw=malloc(bytes); CHECK(raw && fread(raw,1,bytes,f)==bytes && !fclose(f));
        struct kwin_pe_plan *p=plans+j;
        CHECK(!kwin_pe_parse(raw,bytes,p));
        images[j]=malloc(p->image_size); CHECK(images[j]);
        bases[j]=p->image_base+delta+(j>1?(j-1u)*UINT64_C(0x1000000):0);
        CHECK(!kwin_pe_stage(raw,bytes,p,bases[j],images[j],p->image_size));
        free(raw);
        input[j]=(struct kwin_guard_input){p,images[j],p->image_size,bases[j]};
        if (j>=3) continue;
        CHECK(p->sections[0].flags==(KWIN_PE_R|KWIN_PE_X));
        CHECK(p->sections[1].flags==KWIN_PE_R);
        const struct kwin_pe_section *text=p->sections,*ro=text+1;
        CHECK(kwin_vm_map(vm,bases[j]+text->rva,text->size,RX,NULL,0));
        CHECK(kwin_vm_map(vm,bases[j]+ro->rva,ro->size,KWIN_VM_R,images[j]+ro->rva,ro->size));
    }
    CHECK(kwin_five_index(&guards,input));
    CHECK(kwin_crtinit_enable(&state,vm)); seal();
    CHECK(kwin_crtinit_guard(&state,&guards,approve));
    u32 total=0;
    for (u32 i=0;i<ARRAY_LEN(ranges);i++) {
        const struct sequence *q=ranges+i;
        const u64 base=bases[q->idx];
        struct regs r=call(q->op,base+q->start,base+q->end,true);
        u32 count=0;
        for (u32 pos=q->start;pos<q->end;pos+=8) {
            const u64 expected=kd64(images[q->idx]+pos);
            if (!expected) continue;
            CHECK(kwin_five_classify(&guards,expected)==KWIN_FIVE_CANDIDATE);
            CHECK(r.rip==expected && r.rsp==TOP-88);
            r=resume(r,0); ++count;
        }
        ended(r,q->op,0);
        CHECK(count==q->count);
        total+=count;
    }
    CHECK(total==67);
    printf("6 authentic initializer tables, %u guarded frame destinations validated; PE instructions executed: 0\n",total);
    for (u32 j=0;j<5;j++) free(images[j]);
    teardown();
}
#endif
static u32 complete;
static bool done(void *ctx,struct kwin_process *p,struct regs *r,u32 token,u32 status) {
    CHECK(ctx==&complete && p==&proc && r->rcx==1 && r->rdx==2 && r->r8==3 && r->r9==4);
    CHECK(token==0x1234 && status==0xfedcbau && !kwin_crtinit_pending(&state));
    CHECK(r->rax==KCRT__callnewh && r->rsp==TOP-40 && r->rip==kwin_invoke_address(KCRT__callnewh)+7);
    ++complete; r->rax=1; return true;
}
static void callback(void) {
    setup();
    CHECK(kwin_crtinit_approves(&state,F1) && !kwin_crtinit_approves(&state,RA));
    struct regs r=frame(KCRT__callnewh,1,2,3,4);
    put(r.rsp,&(u64){RA},8);
    CHECK(!kwin_crtinit_callback(&state,&proc,&r,RA,123,done,&complete,0x1234));
    CHECK(kwin_crtinit_callback(&state,&proc,&r,F1,123,done,&complete,0x1234));
    CHECK(r.rip==F1 && r.rcx==123 && kwin_crtinit_pending(&state));
    r.rcx=0; r=returned(r,0xfedcbau);
    struct regs bad=r; bad.r12=123; CHECK(!dispatch(&bad) && !complete);
    CHECK(dispatch(&r) && complete==1 && r.rax==1);
    closed=0;
    CHECK(kwin_crtinit_streams(&state,&closed,close_streams));
    CHECK(!CALL(_crt_atexit,F2,0).rax);
    CHECK(!CALL(_c_exit,0,0).rax && !closed && !kwin_crtinit_pending(&state));
    DENY(_cexit,0,0);
    CHECK(CALL(_crt_atexit,F1,0).rax==UINT32_MAX && !closed);
    teardown();
}
static void filters(void) {
    setup();
    const u64 pair[]={OTHER,WIDE};
    u64 rec[19]={0,0,F1,0},context[154]={0};
    context[6]=0x10000f; context[7]=0x23; context[8]=0x1b0000;
    context[19]=TOP-160; context[31]=F1;
    put(DATA,pair,sizeof pair);
    put(WIDE,context,sizeof context);
    const u32 codes[]={0xc0000005,0xc000001d,0xc0000096,0xc000008d,0xc000008e,0xc000008f,
                       0xc0000090,0xc0000091,0xc0000092,0xc0000093,0xe06d7363,0xe0370001};
    for (u32 j=0;j<ARRAY_LEN(codes);j++) {
        rec[0]=codes[j]|((u64)(j&1)<<32); put(OTHER,rec,sizeof rec);
        CHECK(CALL(_seh_filter_exe,codes[j],DATA).rax==0);
        CHECK(CALL(_seh_filter_dll,codes[j],DATA).rax==0);
        DENY(_seh_filter_exe,codes[j]+1,DATA);
        matches(DATA,pair,sizeof pair); matches(OTHER,rec,sizeof rec); matches(WIDE,context,sizeof context);
    }
    const u32 code=(u32)rec[0];
    DENY(_seh_filter_dll,code,HOLE);
    rec[3]=16; put(OTHER,rec,sizeof rec); DENY(_seh_filter_exe,code,DATA);
    rec[3]=0; rec[1]=OTHER; put(OTHER,rec,sizeof rec); DENY(_seh_filter_dll,code,DATA);
    rec[1]=0; rec[0]|=UINT64_C(2)<<32; put(OTHER,rec,sizeof rec); DENY(_seh_filter_exe,code,DATA);
    rec[0]=code; put(OTHER,rec,sizeof rec);
    context[7]=8; put(WIDE,context,sizeof context); DENY(_seh_filter_exe,code,DATA);
    context[7]=0x23; context[31]=DATA; put(WIDE,context,sizeof context); DENY(_seh_filter_exe,code,DATA);
    context[31]=F1; context[19]=HOLE; put(WIDE,context,sizeof context); DENY(_seh_filter_exe,code,DATA);
    context[19]=TOP-160; context[6]=1; put(WIDE,context,sizeof context); DENY(_seh_filter_exe,code,DATA);
    put(DATA,(u64[]){OTHER,WIDE+8},16); DENY(_seh_filter_exe,code,DATA);
    put(DATA,(u64[]){OTHER,OTHER},16); DENY(_seh_filter_dll,code,DATA);
    teardown();
}
static void termination(void) {
    const u32 calls[]={KINIT_terminate,KINIT_abort,KINIT__exit,KINIT_exit};
    const enum kwin_crt_end reasons[]={KCRT_TERMINATE,KCRT_ABORT,KCRT_IMMEDIATE,KCRT_CLEANUP};
    for (u32 j=0;j<ARRAY_LEN(calls);j++) {
        setup();
        closed=0;
        CHECK(kwin_crtinit_streams(&state,&closed,close_streams));
        CHECK(!CALL(_crt_atexit,F1,0).rax);
        CHECK(!kwin_crtinit_exited(&state,vm,KWIN_CRTINIT_RETURN+55,3));
        struct regs r=call(calls[j],UINT64_C(0x12345678abcdefff),0,true);
        if (j==3) { CHECK(r.rip==F1); r=resume(r,0); CHECK(closed==1); }
        else CHECK(!closed);
        CHECK(r.rbx==(j<2?3:UINT64_C(0xabcdefff)));
        matches(r.rip,(u8[]){0xb8,2,0,0,0,0xcd,0x80,0x0f,0x0b},9);
        CHECK(kwin_crtinit_exited(&state,vm,r.rip+7,r.rbx)==reasons[j]);
        CHECK(!kwin_crtinit_exited(&state,vm,r.rip+6,r.rbx));
        CHECK(!kwin_crtinit_exited(&state,vm,r.rip+7,r.rbx+1));
        CHECK(!kwin_crtinit_exited(&state,NULL,r.rip+7,r.rbx));
        DENY(abort,0,0);
        teardown();
    }
}
static void nt_stop(void) {
    setup();
    struct regs callback=CALL(_initterm_e,LIST,LIST+32);
    CHECK(callback.rip==F1 && kwin_crtinit_pending(&state));
    struct regs r=frame(0x2da,UINT64_MAX,0xc0000042u,0,0);
    r.rsp=callback.rsp-48;
    put(r.rsp,&(u64){RA},8);
    CHECK(!kwin_crtinit_nt_stop(NULL,&proc,&r,7));
    CHECK(!kwin_crtinit_nt_stop(&state,NULL,&r,7));
    r.cs=0x8; CHECK(!kwin_crtinit_nt_stop(&state,&proc,&r,7));
    r.cs=0x23; ++r.rip; CHECK(!kwin_crtinit_nt_stop(&state,&proc,&r,7));
    --r.rip; CHECK(!kwin_crtinit_nt_stop(&state,&proc,&r,7));
    struct regs bad=frame(0x2d8,UINT64_MAX,7,0,0);
    CHECK(!kwin_crtinit_nt_stop(&state,&proc,&bad,7));
    CHECK(kwin_crtinit_nt_stop(&state,&proc,&r,0xc0000042u));
    CHECK(kwin_crtinit_pending(&state) && r.rbx==0xc0000042u);
    CHECK(kwin_crtinit_exited(&state,vm,r.rip+7,r.rbx)==KCRT_NT_STOP);
    CHECK(!kwin_crtinit_exited(&state,vm,r.rip+7-16,r.rbx));
    CHECK(!kwin_crtinit_exited(&state,vm,r.rip+7,0));
    struct regs resumed=returned(callback,0); CHECK(!dispatch(&resumed));
    CHECK(!kwin_crtinit_nt_stop(&state,&proc,&r,7));
    teardown();
    setup();
    r=frame(0x2d7,0x50001004,0,0,0);
    CHECK(kwin_crtinit_nt_stop(&state,&proc,&r,0));
    CHECK(kwin_crtinit_exited(&state,vm,r.rip+7,0)==KCRT_NT_STOP);
    teardown();
}
int main(int argc,char **argv) {
    setup(); basic(); initializer_tail(); bad_frames(); exits();
#ifdef KWIN_CRT_GRAPH
    CHECK(argc==2); graph(argv[1],resolve,kwin_crtinit_op,(u32[]){13,10,10,2,2});
    KWIN_CRTINIT_APIS(CRT_SEEN)
#else
    (void)argv; CHECK(argc==1);
#endif
    teardown(); termination(); nt_stop(); callback(); filters();
    setup();
    struct regs f=CALL(_initterm_e,LIST,LIST+32); CHECK(f.rip==F1);
    refuse=F2; struct regs r=returned(f,0); CHECK(!dispatch(&r)); refuse=0;
    teardown();
    setup();
    CHECK(!CALL(_initialize_onexit_table,DATA,0).rax);
    CHECK(!CALL(_register_onexit_function,DATA,F1).rax);
    put(ptr_at(DATA),&(u64){F2},8); DENY(_execute_onexit_table,DATA,0);
    teardown();
#ifdef KWIN_CRT_GRAPH
    actual_ranges(argv[1],UINT64_C(0x8000000));
    actual_ranges(argv[1],UINT64_C(0x12000000));
#endif
    printf("CRT init: %u checks, 15 exact imports plus private continuation, no leaked VM resources\n",assertions);
}
