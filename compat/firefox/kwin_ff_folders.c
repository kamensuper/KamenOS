/* Current private launch profile only. No shell extensions, host paths,
 * impersonation, redirection or synthetic system directories. */
#include "kwin_ff_folders.h"
#include "kwin_crtbytes.h"
#include "../dll/kwin_bytes.h"

#define F_BAD UINT32_C(0x80070057)
#define F_POINTER UINT32_C(0x80004003)
#define F_ACCESS UINT32_C(0x80070005)
#define F_NOMEM UINT32_C(0x8007000e)
#define F_IMPL UINT32_C(0x80004001)
#define F_DIR UINT32_C(0x80070003)
#define RW (KWIN_VM_R|KWIN_VM_W)
static const struct kcrt_contract api[]={
#define KFFD_API(dll,name,id,n) {#name,dll,id,n},
    KFF_FOLDERS_APIS(KFFD_API)
#undef KFFD_API
};
/* GUID bytes are in native Windows GUID layout: first three fields LE. */
static const struct folder {
    u8 id[16];
    u16 csidl,asset;
    const char *physical;
} folders[]={
    {{0x8f,0x85,0x6c,0x5e,0x22,0x0e,0x60,0x47,0x9a,0xfe,0xea,0x33,0x17,0xb6,0x71,0x73},
     0x28,0,"C:\\KamenOS"},
    {{0x85,0x27,0xb3,0xf1,0xba,0x6f,0xcf,0x4f,0x9d,0x55,0x7b,0x8e,0x7f,0x15,0x70,0x91},
     0x1c,3,"C:\\KamenOS\\AppData\\Local"},
    {{0xdb,0x85,0xb6,0x3e,0xf9,0x65,0xf6,0x4c,0xa0,0x3a,0xe3,0xef,0x65,0x72,0x9f,0x3d},
     0x1a,4,"C:\\KamenOS\\AppData\\Roaming"}
};
static bool valid(const struct kwin_ff_folders *s) {
    return s && s->owner && s->files && s->files->owner==s->owner &&
        s->files->broker && s->files->broker->owner==s->owner &&
        s->volume && s->volume==s->files->scratch && s->volume->ctx && s->volume->name;
}
static const u16 *path(const struct kwin_ff_scratch_api *v,const struct folder *f,u32 *bytes) {
    const u16 *p=v->name(v->ctx,f->asset);
    if (!p) return NULL;
    for (u32 j=0;j<KFF_FOLDERS_BLOCK/2;++j) {
        if (p[j]!=(u8)f->physical[j]) return NULL;
        if (!p[j]) {
            *bytes=(j+1)*2;
            return p;
        }
    }
    return NULL;
}
bool kwin_ff_folders_op(u64 op) { return !!kcrt_lookup(api,ARRAY_LEN(api),op); }
bool kwin_ff_folders_enable(struct kwin_ff_folders *s,kwin_vm *vm,
                            const struct kwin_ff_identity *files) {
    if (!s || s->owner || s->files || s->volume || !files || !vm || kwin_vm_cr3(vm))
        return false;
    struct kwin_ff_folders t={.owner=vm,.files=files,.volume=files->scratch};
    if (!valid(&t)) return false;
    for (u32 j=0;j<ARRAY_LEN(folders);++j) {
        u32 n=0;
        if (!path(t.volume,folders+j,&n) || !n) return false;
    }
    for (u32 j=0;j<ARRAY_LEN(api);++j)
        if (!kcrt_exact(vm,api[j].op)) return false;
    if (!kwin_vm_map(vm,KFF_FOLDERS_BASE,KFF_FOLDERS_BYTES,RW,NULL,0)) return false;
    *s=t;
    return true;
}
void kwin_ff_folders_release(struct kwin_ff_folders *s) {
    if (s) memset(s,0,sizeof *s);
}
u64 kwin_ff_folders_import(const struct kwin_ff_folders *s,const char *dll,
                           const char *name,u16 ordinal) {
    return valid(s)?kcrt_import(api,ARRAY_LEN(api),s->owner,dll,name,ordinal):0;
}
static bool release_task(struct kwin_ff_folders *s,u64 at) {
    if (!at) return true;
    if (at<KFF_FOLDERS_BASE || at-KFF_FOLDERS_BASE>=KFF_FOLDERS_BYTES ||
        (at-KFF_FOLDERS_BASE)%KFF_FOLDERS_BLOCK) return false;
    u32 j=(u32)(at-KFF_FOLDERS_BASE)/KFF_FOLDERS_BLOCK;
    u64 bit=UINT64_C(1)<<(j%64);
    static const u8 zeros[KFF_FOLDERS_BLOCK]={0};
    if (!(s->live[j/64]&bit) || !kwin_vm_write(s->owner,at,zeros,sizeof zeros)) return false;
    s->live[j/64]&=~bit;
    return true;
}
static bool folder_task(struct kwin_ff_folders *s,struct regs *r,const u16 *p,u32 n,u64 out) {
    for (u32 j=0;j<KFF_FOLDERS_COUNT;++j) {
        u64 bit=UINT64_C(1)<<(j%64);
        if (s->live[j/64]&bit) continue;
        u64 at=KFF_FOLDERS_BASE+j*KFF_FOLDERS_BLOCK;
        u8 buf[KFF_FOLDERS_BLOCK]={0};
        if (!n || n>sizeof buf) return false;
        memcpy(buf,p,n);
        if (!kwin_vm_write(s->owner,at,buf,sizeof buf)) return false;
        s->live[j/64]|=bit;
        if (!kwin_vm_write(s->owner,out,&at,sizeof at)) {
            (void)release_task(s,at);
            return false;
        }
        r->rax=0;
        return true;
    }
    r->rax=F_NOMEM;
    return true;
}
static bool status(struct regs *r,u32 value) {
    r->rax=value;
    return true;
}
bool kwin_ff_folders_call(struct kwin_ff_folders *s,struct kwin_process *p,struct regs *r) {
    if (!valid(s) || !p || p->vm!=s->owner || !kwin_process_ready(p) || !r ||
        r->cs!=0x23 || r->ss!=0x1b || r->vec!=0x80 || r->err) return false;
    const struct kcrt_contract *e=kcrt_lookup(api,ARRAY_LEN(api),r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(s->owner,e->op) || !kwin_invoke_args(s->owner,r,e->argc,a))
        return false;
    if (e->op==KFFD_CoTaskMemFree) {
        if (!release_task(s,a[0])) return false;
        return status(r,0);
    }
    const bool known=e->op==KFFD_SHGetKnownFolderPath;
    u32 flags=(u32)a[1];
    u8 guid[16]={0};
    bool readable=!known || kwin_vm_read(s->owner,guid,a[0],sizeof guid);
    u64 out=known?a[3]:a[4],zero=0;
    u32 needed=known?8u:520u;
    if (!kwin_vm_check(s->owner,out,needed,RW) ||
        kdintersects(out,needed,KFF_FOLDERS_BASE,KFF_FOLDERS_BYTES)) return status(r,F_POINTER);
    if (!kwin_vm_write(s->owner,out,&zero,known?8u:2u)) return false;
    if (!readable) return status(r,F_POINTER);
    if (a[2]) return status(r,F_ACCESS);
    if (known) {
        /* CREATE succeeds only for the existing immutable mount roots.
         * The profile has no aliases and no parent redirection. */
        if (flags&~0xd600u) return status(r,F_IMPL);
        if ((flags&0x200u) && !(flags&0x400u)) return status(r,F_BAD);
    } else {
        if (a[0] || (u32)a[3]>1u) return status(r,F_BAD);
        if (flags&~0xd0ffu) return status(r,F_IMPL);
    }
    for (u32 j=0;j<ARRAY_LEN(folders);++j) {
        const struct folder *f=folders+j;
        if (known?memcmp(guid,f->id,sizeof guid)!=0:(flags&255u)!=f->csidl) continue;
        u32 n=0;
        const u16 *path16=path(s->volume,f,&n);
        if (!path16) return status(r,F_DIR);
        if (known) return folder_task(s,r,path16,n,out);
        return kwin_vm_write(s->owner,out,path16,n) && status(r,0);
    }
    return status(r,F_BAD);
}
