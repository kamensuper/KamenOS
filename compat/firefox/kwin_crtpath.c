/* UCRT local-drive names and the authenticated read-only C:\Mozilla
 * installation. Lexical expansion never creates an access right. Guest
 * strings remain UTF-16LE, memory allocated by the process' own CRT heap. */
#include "kwin_crtpath.h"
#include "kwin_crtcwd.h"
#include "kwin_crtbytes.h"
#include "kwin_crtfs.h"
#include "kwin_guest_overlap.h"
#include "kwin_ff_manifest.h"
#define FILESYSTEM "api-ms-win-crt-filesystem-l1-1-0.dll"
#define ENVIRONMENT "api-ms-win-crt-environment-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTPATH_APIS(DEF) };
#undef DEF
#define HEAP_ID(name,id) H_##name=id,
enum heap_op { KWIN_MEMORY_APIS(HEAP_ID) };
#undef HEAP_ID
enum { LIMIT=260,P_NOENT=2,P_NOMEM=12,P_ACCESS=13,P_INVAL=22,P_RANGE=34,P_NOTEMPTY=41 };
bool kwin_crtpath_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_crtpath_import(const struct kwin_crtpath *s,const char *dll,const char *name,u16 ordinal) {
    return s?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}
bool kwin_crtpath_enable(struct kwin_crtpath *s,kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    s->owner=vm;
    return true;
}
void kwin_crtpath_release(struct kwin_crtpath *s) {
    if (s) memset(s,0,sizeof *s);
}
static bool sep(u16 ch) { return ch=='/' || ch=='\\'; }
static u16 lower(u16 ch) { return ch>='A' && ch<='Z'?(u16)(ch+32):ch; }
static bool equal(const u16 *s,const char *a) {
    for (;*a;a++,s++) if (lower(*s)!=(u8)*a) return false;
    return !*s;
}
static bool same(const u16 *a,const u16 *b) {
    while (*a && lower(*a)==lower(*b)) { ++a; ++b; }
    return !*a && !*b;
}
/* Returns -1 on a rejected VM read, positive errno for a bad logical
 * pathname. Reject device/UNC, ADS and drive-relative paths. */
static i32 canonical(struct kwin_crtpath *s,u64 path,bool query) {
    u16 *in=s->input,*out=s->result;
    u32 n=0;
    if (path) {
        while (n<=LIMIT) {
            if (path>=KWIN_VM_END || !kwin_vm_read(s->owner,in+n,path+2u*n,2)) return -1;
            if (!in[n]) break;
            ++n;
        }
        if (n>LIMIT) return P_RANGE;
    }
    if (!n && !query) return -1;
    if (n>1 && sep(in[0]) && sep(in[1])) return P_INVAL;
    u32 pos=0,used=s->count;
    if (n>1 && in[1]==':') {
        if (lower(in[0])!=lower(s->cwd[0])) return P_NOENT;
        if (n<3 || !sep(in[2])) return P_INVAL;
        used=3; pos=3;
    } else if (n && sep(in[0])) { used=3; pos=1; }
    memcpy(out,s->cwd,2u*used);
    while (pos<n) {
        while (pos<n && sep(in[pos])) ++pos;
        const u32 first=pos;
        while (pos<n && !sep(in[pos])) {
            const u16 ch=in[pos++];
            if (ch<32 || ch==':' || ch=='*' || ch=='?' || ch=='"' ||
                ch=='<' || ch=='>' || ch=='|') return P_INVAL;
        }
        const u32 size=pos-first;
        if (!size || (size==1 && in[first]=='.')) continue;
        if (size==2 && in[first]=='.' && in[first+1]=='.') {
            if (used<=3) return P_INVAL;
            while (used>3 && out[used-1]!='\\') --used;
            if (used>3) --used;
            continue;
        }
        if (in[pos-1]==' ' || in[pos-1]=='.') return P_INVAL;
        if (used+size+(u32)(used>3)>LIMIT) return P_RANGE;
        if (used>3) out[used++]='\\';
        memcpy(out+used,in+first,2u*size); used+=size;
    }
    if (query && n && sep(in[n-1]) && used>3) {
        if (used==LIMIT) return P_RANGE;
        out[used++]='\\';
    }
    out[used]=0; s->length=used;
    return 0;
}
static bool put_path(struct kwin_crtpath *s,struct kwin_process *p,struct kwin_memory *m,
                     struct kwin_crtstrings *crt,struct regs *r,u64 dst,u64 cap,bool cwd,u64 *retry) {
    const u32 bytes=2u*(s->length+1u);
    r->rax=0;
    if (dst) {
        if (!cap) return false;
        if (cap<=s->length) return kwin_crtstrings_error(crt,p,P_RANGE);
        if (!kwin_vm_check(p->vm,dst,bytes,KWIN_VM_W) ||
            kwin_guest_intersects(p->vm,dst,bytes,r->rsp,40)) return false;
    } else {
        const u64 allocation=cwd && cap>s->length?2*cap:bytes;
        struct regs h={.rax=H_GetProcessHeap};
        if (!kwin_memory_call(m,&h) || !h.rax) return false;
        h=(struct regs){.rax=H_HeapAlloc,.rcx=h.rax,.rdx=0,.r8=allocation};
        if (!kwin_memory_call(m,&h)) return false;
        if (!h.rax && retry && crt->new_mode==1) { *retry=allocation; return true; }
        if (!h.rax) return kwin_crtstrings_error(crt,p,P_NOMEM);
        dst=h.rax;
    }
    if (!kwin_vm_write(p->vm,dst,s->result,bytes)) return false;
    r->rax=dst; return true;
}
static bool installed(const struct kwin_ff_identity *files,const u16 *value) {
    const char prefix[]="c:\\mozilla\\";
    for (u32 i=0;i<sizeof prefix-1;i++) if (lower(value[i])!=(u8)prefix[i]) return false;
    for (u16 i=0;i<files->count;i++) if (files->source[i] &&
        equal(value+sizeof prefix-1,kfi_assets[i].name)) return true;
    return false;
}
bool kwin_crtpath_call(struct kwin_crtpath *s,struct kwin_process *p,
                       struct kwin_memory *m,struct kwin_crtstrings *crt,
                       const struct kwin_ff_identity *files,struct regs *r) {
    return kwin_crtpath_attempt(s,p,m,crt,files,r,NULL);
}
bool kwin_crtpath_attempt(struct kwin_crtpath *s,struct kwin_process *p,
                          struct kwin_memory *m,struct kwin_crtstrings *crt,
                          const struct kwin_ff_identity *files,struct regs *r,u64 *retry) {
    if (retry) *retry=0;
    if (!s || !p || !s->owner || s->owner!=p->vm || !crt || !files ||
        files->owner!=p->vm || (files->count!=2 && files->count!=KFI_MAX) ||
        !files->broker || files->broker->owner!=p->vm || !kwin_memory_owned_by(m,p) ||
        crt->owner!=p->vm || !crt->initial_locale || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a) ||
        !kwin_crt_cwd(p,s->cwd,&s->count)) return false;
    const bool cwd=e->op==KPATH__wgetcwd,query=cwd || e->op==KPATH__wfullpath;
    if (cwd && (i32)(u32)a[1]<=0) return false;
    i32 rc=canonical(s,cwd?0:query?a[1]:a[0],query);
    r->rax=query?0:UINT32_MAX;
    if (rc) return rc>0 && kwin_crtstrings_error(crt,p,rc);
    if (query) return put_path(s,p,m,crt,r,a[0],cwd?(u32)a[1]:a[2],cwd,retry);
    const bool here=same(s->result,s->cwd),root=s->length==3;
    const bool dir=here || root || equal(s->result,"c:\\mozilla");
    const bool file=installed(files,s->result);
    if (files->scratch && e->op!=KPATH__wchdir) {
        const struct kwin_ff_scratch_api *fs=files->scratch;
        if (!fs->rename || !fs->remove) return false;
        u32 status;
        if (e->op==KPATH__wrename) {
            u16 original[261];
            memcpy(original,s->result,2u*(s->length+1));
            rc=canonical(s,a[1],false);
            if (rc) return rc>0 && kwin_crtstrings_error(crt,p,rc);
            status=fs->rename(fs->ctx,original,s->result);
        } else status=fs->remove(fs->ctx,s->result,e->op==KPATH__wrmdir);
        if (!status) { r->rax=0; return true; }
        if (status!=KFS_OUTSIDE) return kwin_crtstrings_error(crt,p,kcrt_fs_errno(status));
    }
    if (e->op==KPATH__wchdir) {
        /* No mutable Windows current-directory authority in this profile. */
        if (here) { r->rax=0; return true; }
        rc=dir?P_ACCESS:P_NOENT;
    } else if (e->op==KPATH__wrmdir) {
        rc=dir?P_NOTEMPTY:P_NOENT;
    } else {
        if (!files->scratch && e->op==KPATH__wrename) {
            rc=canonical(s,a[1],false);
            if (rc) return rc>0 && kwin_crtstrings_error(crt,p,rc);
        }
        rc=dir || file?P_ACCESS:P_NOENT;
    }
    return kwin_crtstrings_error(crt,p,rc);
}
