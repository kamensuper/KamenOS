/* Private synchronous UCRT stream profile. See CRT-IO.md. Guest FILE*
 * selects an exact fixed slot only. The supervisor owns every real handle,
 * path, cursor, buffer extent, access right and lifetime. */
#include "kwin_crtio.h"
#include "kwin_crtbytes.h"
#include "kwin_crtfs.h"
#include "kwin_guest_overlap.h"
#include "kwin_ff_manifest.h"
#define KERNEL "kernel32.dll"
#define STDIO "api-ms-win-crt-stdio-l1-1-0.dll"
#define FILESYSTEM "api-ms-win-crt-filesystem-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTIO_APIS(DEF) };
#undef DEF
#define RW (KWIN_VM_R|KWIN_VM_W)
#define ROOT KWIN_CRTIO_BASE
#define NS KWIN_CRTIO_COUNT
#define PG KWIN_VM_PAGE_SIZE
#define SPAN ((NS+1u)*PG)
#define RECORD(i) (ROOT+KWIN_CRTIO_FILE*(i))
#define BYTES(i) (ROOT+PG+PG*(i))
#define LIMIT (2u<<20)
#define NONE UINT32_MAX
#define WNONE UINT16_MAX
enum { IO_NOENT=2,IO_BADF=9,IO_ACCES=13,IO_INVAL=22,IO_MFILE=24,IO_NOSPC=28,IO_RANGE=34 };
enum kind { CLOSED,DETACHED,INPUT,CAPTURE,PROFILE };
struct capture { u32 used; u8 bytes[KWIN_CRTIO_CAPTURE]; };
/* First three fields of the MSVC stream representation are exposed by
 * _get_stream_buffer_pointers. Their guest values never choose storage. */
struct view { u64 ptr,base; u32 count,pad; };
struct stream {
    u64 handle,buffer,teb;
    u32 cap,filled,consumed,tid,depth;
    u16 pushed;
    u8 push_width,last_width;
    enum kind type;
    bool binary,used,wide_push,ctrl_z;
    bool readable,writable,append,reading,writing,eof;
};
struct kwin_crtio_bank {
    struct stream f[NS];
    u8 scratch[4096];
    struct capture *output[2];
    bool complete;
};
struct call {
    struct kwin_crtio *s;
    struct kwin_process *p;
    struct kwin_crtstrings *crt;
    struct regs *r;
    u64 a[12];
    u32 op,i;
    struct stream *f;
    struct kwin_ffh_object *file;
    const u8 *bytes;
    u32 size;
};
_Static_assert(ROOT+SPAN<=0x4e180000,"CRT I/O mapping");
_Static_assert(KWIN_CRTIO_FILE>=sizeof(struct view) && NS*KWIN_CRTIO_FILE<=PG,"FILE cells");
_Static_assert(ARRAY_LEN(kfi_assets)==KFI_MAX,"signed file index");
static bool live(const struct kwin_crtio *s) {
    return s && s->owner && s->bank && s->files && s->files->owner==s->owner &&
           s->files->broker && s->files->broker->owner==s->owner &&
           s->env && s->env->owner==s->owner && s->env->bank &&
           s->fmt && s->fmt->owner==s->owner && s->fmt->bank;
}
bool kwin_crtio_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_crtio_import(const struct kwin_crtio *s,const char *dll,const char *name,u16 ordinal) {
    return live(s)?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}
bool kwin_crtio_enable(struct kwin_crtio *s,kwin_vm *vm,const struct kwin_ff_identity *files,
                       const struct kwin_crtenv *env,struct kwin_crtfmt *fmt) {
    if (!s || s->owner || s->bank || !vm || kwin_vm_cr3(vm) || !files ||
        files->owner!=vm || !files->broker || files->broker->owner!=vm ||
        (files->count!=2 && files->count!=KFI_MAX) || !env || env->owner!=vm || !env->bank ||
        !fmt || fmt->owner!=vm || !fmt->bank) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    struct kwin_crtio_bank *b=kmalloc_try(sizeof *b);
    if (!b) return false;
    if (!kwin_vm_map(vm,ROOT,SPAN,RW,NULL,0)) { kfree(b); return false; }
    memset(b,0,sizeof *b);
    for (u32 j=0;j<3;j++) b->f[j].type=DETACHED;
    *s=(struct kwin_crtio){.owner=vm,.bank=b,.files=files,.env=env,.fmt=fmt};
    return true;
}
bool kwin_crtio_capture(struct kwin_crtio *s,u32 fd,bool binary) {
    if (!live(s) || kwin_vm_cr3(s->owner) || fd<1 || fd>2 || s->bank->output[fd-1] ||
        s->bank->f[fd].type!=DETACHED) return false;
    struct capture *out=kmalloc_try(sizeof *out);
    if (!out) return false;
    memset(out,0,sizeof *out);
    s->bank->output[fd-1]=out; s->bank->f[fd].type=CAPTURE;
    s->bank->f[fd].binary=binary;
    return true;
}
bool kwin_crtio_collected(const struct kwin_crtio *s,const kwin_vm *owner,u32 fd,
                          const u8 **bytes,u32 *used) {
    if (!live(s) || s->owner!=owner || !kwin_vm_cr3(owner) || !bytes || !used ||
        fd<1 || fd>2 || !s->bank->output[fd-1]) return false;
    const struct capture *out=s->bank->output[fd-1];
    *bytes=out->bytes; *used=out->used;
    return true;
}
static bool retire(struct kwin_crtio *s,struct stream *f) {
    if (f->type==INPUT) return kwin_ffh_file_close_read(s->files->broker,f->handle);
    if (f->type!=PROFILE) return true;
    const struct kwin_ff_scratch_api *fs=s->files->scratch;
    return fs && fs->close && !fs->close(fs->ctx,f->handle);
}
static bool close_at(struct kwin_crtio *s,u32 i) {
    struct stream *f=s->bank->f+i;
    if (f->depth || !retire(s,f)) return false;
    *f=(struct stream){0};
    const struct view zero={0};
    return kwin_vm_write(s->owner,RECORD(i),&zero,sizeof zero);
}
bool kwin_crtio_flush_close(void *ctx,const kwin_vm *owner) {
    struct kwin_crtio *s=ctx;
    if (!live(s) || s->owner!=owner || !kwin_vm_cr3(owner) || s->bank->complete) return false;
    for (u32 i=0;i<NS;i++) if (s->bank->f[i].type && !close_at(s,i)) return false;
    s->bank->complete=true;
    return true;
}
void kwin_crtio_release(struct kwin_crtio *s) {
    if (!s) return;
    if (s->bank) {
        if (live(s)) for (u32 i=0;i<NS;i++) (void)retire(s,s->bank->f+i);
        for (u32 j=0;j<2;j++) if (s->bank->output[j]) {
            volatile u8 *q=(volatile u8 *)s->bank->output[j];
            for (u32 k=0;k<sizeof(struct capture);k++) q[k]=0;
            kfree(s->bank->output[j]);
        }
        volatile u8 *ptr=(volatile u8 *)s->bank;
        for (u32 j=0;j<sizeof *s->bank;j++) ptr[j]=0;
        kfree(s->bank);
    }
    *s=(struct kwin_crtio){0};
}
static bool error(struct call *c,i32 what,u64 value) {
    c->r->rax=value; return kwin_crtstrings_error(c->crt,c->p,what);
}
static bool dest(struct call *c,u64 va,u32 n) {
    kwin_vm *vm=c->s->owner;
    if (!kwin_vm_check(vm,va,n,KWIN_VM_W) || kwin_guest_intersects(vm,va,n,c->r->rsp,40) ||
        kwin_guest_intersects(vm,va,n,ROOT,SPAN)) return false;
    for (u32 i=0;i<NS;i++) {
        const struct stream *f=c->s->bank->f+i;
        if (f->cap && kwin_guest_intersects(vm,va,n,f->buffer,f->cap)) return false;
    }
    return true;
}
static bool publish(struct call *c) {
    const struct stream *f=c->f;
    const struct view v={f->buffer+f->consumed,f->buffer,f->filled-f->consumed,0};
    return kwin_vm_write(c->s->owner,RECORD(c->i),&v,sizeof v);
}
/* MSVC streambuf may consume bytes between traps. It can only advance
 * within the previously published window; no caller pointer is followed. */
static bool accept_window(struct call *c) {
    struct stream *f=c->f;
    struct view v;
    if (!kwin_vm_read(c->s->owner,&v,RECORD(c->i),sizeof v) ||
        v.base!=f->buffer || v.ptr<v.base || v.ptr-v.base>f->filled ||
        v.count!=f->filled-(v.ptr-v.base) || v.ptr-v.base<f->consumed) return false;
    if (f->cap && (!kwin_vm_check(c->s->owner,f->buffer,f->cap,RW) ||
        kwin_guest_intersects(c->s->owner,f->buffer,f->cap,c->r->rsp,40))) return false;
    f->consumed=(u32)(v.ptr-v.base);
    return true;
}
static bool select_file(struct call *c,u64 va) {
    if (va<ROOT || va>=RECORD(NS) || (va-ROOT)%KWIN_CRTIO_FILE) return false;
    c->i=(u32)((va-ROOT)/KWIN_CRTIO_FILE);
    struct stream *f=c->f=c->s->bank->f+c->i;
    const u32 tid=c->p->active?c->p->active->tid:c->p->tid;
    const u64 teb=c->p->active?c->p->active->teb:c->p->layout.teb;
    if (!tid || !teb || !f->type || (f->depth && (f->tid!=tid || f->teb!=teb))) return false;
    if (f->type==INPUT) {
        if (kwin_ffh_file_access(c->s->files->broker,f->handle,&c->file) ||
            c->file->asset>=c->s->files->count || !c->s->files->source[c->file->asset]) return false;
        c->bytes=c->s->files->source[c->file->asset];
        c->size=kfi_assets[c->file->asset].bytes;
    } else if (f->type==PROFILE) {
        /* Reacquire on every operation. A write through another handle
         * may have moved or replaced the backing bytes since our last call. */
        const struct kwin_ff_scratch_api *fs=c->s->files->scratch;
        if (!fs || !fs->view ||
            fs->view(fs->ctx,f->handle,f->readable?KFS_READ:0,&c->file,&c->bytes,&c->size) ||
            !c->file || (f->readable && c->size && !c->bytes)) return false;
    }
    return accept_window(c);
}
static bool lock_file(struct call *c) {
    struct stream *f=c->f;
    if (c->op==KIO__lock_file) {
        if (f->depth==UINT32_MAX) return false;
        f->tid=c->p->active?c->p->active->tid:c->p->tid;
        f->teb=c->p->active?c->p->active->teb:c->p->layout.teb;
        ++f->depth; return true;
    }
    if (!f->depth) return false;
    if (!--f->depth) { f->tid=0; f->teb=0; }
    return true;
}
struct access_mode { bool binary,read,write,append,exclusive; u32 disposition,share; };
static bool parse_mode(struct call *c,bool wide,struct access_mode *m) {
    const u32 unit=wide?2u:1u;
    bool kind=false,plus=false;
    u16 head=0;
    *m=(struct access_mode){.binary=c->s->env->fmode==0x8000,.share=3};
    for (u32 j=0;j<24;j++) {
        u16 ch=0;
        if (c->a[1]>=KWIN_VM_END || !kwin_vm_read(c->s->owner,&ch,c->a[1]+j*unit,unit)) return false;
        if (!ch) {
            if (!head || (!kind && c->s->env->fmode==0x10000)) return false;
            m->read=head=='r' || plus;
            m->write=head!='r' || plus;
            m->append=head=='a';
            m->disposition=head=='r'?3u:head=='a'?4u:m->exclusive?1u:2u;
            return true;
        }
        if (ch==' ') continue;
        if (!head) {
            if (ch!='r' && ch!='a' && ch!='w') return false;
            head=ch;
        } else if (ch=='+' && !plus) plus=true;
        else if (ch=='x' && head=='w' && !m->exclusive) m->exclusive=true;
        else if ((ch=='t' || ch=='b') && !kind) { kind=true; m->binary=ch=='b'; }
        else if (ch!='S' && ch!='R' && ch!='N') return false;
    }
    return false;
}
static u32 private_path(struct call *c,bool wide,u16 out[260]) {
    const u32 step=wide?2u:1u;
    if (c->a[0]>=KWIN_VM_END) return 998;
    for (u32 j=0;j<260;j++) {
        u16 ch=0;
        if (!kwin_vm_read(c->s->owner,&ch,c->a[0]+j*step,step)) return 998;
        if (!wide) ch=kcrt_decode1252((u8)ch);
        out[j]=ch=='/'?'\\':ch;
        if (!ch) return 0;
    }
    return 206;
}
static bool open_file(struct call *c) {
    const bool wide=c->op==KIO__wfopen || c->op==KIO__wfsopen;
    const bool reopen=c->op==KIO_freopen;
    const bool sharing=c->op==KIO__fsopen || c->op==KIO__wfsopen;
    struct access_mode m;
    if (!c->a[0] || !parse_mode(c,wide,&m)) return false;
    if (sharing) switch ((u32)c->a[2]) {
    case 0x10: m.share=0; break; /* _SH_DENYRW */
    case 0x20: m.share=1; break; /* _SH_DENYWR */
    case 0x30: m.share=2; break; /* _SH_DENYRD */
    case 0x40: break;            /* _SH_DENYNO */
    default: return false;
    }
    const struct kwin_ff_scratch_api *fs=c->s->files->scratch;
    u16 path[260]={0};
    if (fs) {
        if (!fs->open || !fs->close || !fs->view || !fs->write || !fs->truncate) return false;
        const u32 rc=private_path(c,wide,path);
        if (rc) return rc!=998 && error(c,kcrt_fs_errno(rc),0);
    }
    u32 i=3;
    if (reopen) {
        if (!select_file(c,c->a[2]) || c->f->depth) return false;
        i=c->i;
        if (!close_at(c->s,i)) return error(c,IO_BADF,0);
    } else {
        while (i<NS && c->s->bank->f[i].type) ++i;
    }
    /* Never create or truncate if no FILE slot exists. */
    if (i==NS) return error(c,IO_MFILE,0);
    u64 handle=0;
    u32 rc=KFS_OUTSIDE;
    if (fs) {
        const u32 access=(m.read?KFS_READ:0u)|
            (m.write?(m.append && (!m.read || m.binary)?KFS_APPEND:KFS_WRITE):0u);
        rc=fs->open(fs->ctx,path,access,m.share,m.disposition,&handle);
        if (!rc && m.append) {
            const u8 *bytes=NULL;
            u32 size=0;
            struct kwin_ffh_object *obj=NULL;
            u32 status=fs->view(fs->ctx,handle,m.read?KFS_READ:0,&obj,&bytes,&size);
            /* Text a+ removes a terminal ^Z. Plain a never does. Even
             * after a seek every subsequent append write is forced to EOF. */
            if (!status && m.read && !m.binary && size && bytes && bytes[size-1]==26)
                status=fs->truncate(fs->ctx,handle,--size);
            if (status || !obj) {
                if (fs->close(fs->ctx,handle)) return false;
                return status && error(c,kcrt_fs_errno(status),0);
            }
            obj->cursor=m.read?0:size;
        }
    }
    const bool temporary=rc!=KFS_OUTSIDE;
    if (temporary) {
        if (rc) return error(c,kcrt_fs_errno(rc),0);
    } else {
        if (!(m.share&1u)) return false;
        u16 asset=0;
        rc=kwin_ffi_lookup_path(c->s->files,c->a[0],&asset,wide);
        if (rc==998 || rc==87) return false;
        if (rc) return error(c,IO_NOENT,0);
        if (m.write) return error(c,IO_ACCES,0);
        if (!kwin_ffh_file_open_read(c->s->files->broker,asset,&handle)) return error(c,IO_MFILE,0);
    }
    c->i=i; c->f=c->s->bank->f+i;
    *c->f=(struct stream){.type=temporary?PROFILE:INPUT,.handle=handle,.binary=m.binary,
                         .readable=m.read,.writable=m.write,.append=m.append};
    c->r->rax=RECORD(i); return publish(c);
}
static bool pointers(struct call *c) {
    const u64 fields[]={RECORD(c->i)+8,RECORD(c->i),RECORD(c->i)+16};
    for (u32 j=0;j<3;j++) if (c->a[j+1]) {
        if (!dest(c,c->a[j+1],8)) return false;
        for (u32 k=0;k<j;k++) if (c->a[k+1] &&
            kwin_guest_intersects(c->s->owner,c->a[k+1],8,c->a[j+1],8)) return false;
    }
    for (u32 j=0;j<3;j++) if (c->a[j+1] &&
        !kwin_vm_write(c->s->owner,c->a[j+1],fields+j,8)) return false;
    return true;
}
static bool set_buffer(struct call *c) {
    struct stream *f=c->f;
    const u32 mode=(u32)c->a[2];
    if (f->used || f->cap) return false;
    if (mode==4) return true; /* _IONBF is also the initial policy. */
    if ((mode && mode!=64) || c->a[3]<2 || c->a[3]>INT32_MAX) return false;
    if (!f->binary || !c->file || f->writable || c->a[3]>(c->a[1]?32768u:PG))
        return error(c,IO_RANGE,NONE);
    /* In Windows, _IOLBF acts the same as _IOFBF. */
    const u32 n=(u32)c->a[3]&~1u;
    if (c->a[1] && !dest(c,c->a[1],n)) return false;
    f->buffer=c->a[1]?c->a[1]:BYTES(c->i); f->cap=n;
    return publish(c);
}
static bool position(struct call *c,u64 *offset) {
    const struct stream *f=c->f;
    const u32 pending=f->filled-f->consumed+f->push_width;
    if (pending>c->file->cursor || c->file->cursor>INT64_MAX) return false;
    *offset=c->file->cursor-pending;
    return true;
}
static bool seek_file(struct call *c) {
    if (!c->file) return error(c,IO_BADF,NONE);
    struct stream *f=c->f;
    u64 off=0,base=0;
    u32 origin=0;
    switch (c->op) {
    case KIO_fgetpos:
        if (!dest(c,c->a[1],8)) return false;
        if (!position(c,&off)) return error(c,IO_INVAL,NONE);
        return kwin_vm_write(c->s->owner,c->a[1],&off,8);
    case KIO_fsetpos:
        if (!kwin_vm_read(c->s->owner,&off,c->a[1],8)) return false;
        break;
    default:
        off=c->op==KIO_fseek?(u64)(i64)(i32)(u32)c->a[1]:c->a[1];
        origin=(u32)c->a[2];
        if (origin>2) return error(c,IO_INVAL,NONE);
        if (origin==1 && !position(c,&base)) return error(c,IO_INVAL,NONE);
        if (origin==2) base=c->size;
    }
    if (off>>63) {
        const u64 distance=UINT64_C(0)-off;
        if (distance>base) return error(c,IO_INVAL,NONE);
        off=base-distance;
    } else {
        if (off>INT64_MAX-base) return error(c,IO_INVAL,NONE);
        off+=base;
    }
    f->used=true; f->filled=f->consumed=0; f->push_width=f->last_width=0; f->ctrl_z=false;
    f->reading=f->writing=f->eof=false;
    c->file->cursor=off;
    return publish(c);
}
/* EOF returns zero, memory failure -1, a successfully extracted byte 1.
 * Request offsets are measured in original file bytes, not text units. */
static int byte(struct call *c,u8 *out) {
    struct stream *f=c->f;
    struct kwin_ffh_object *o=c->file;
    const u32 end=c->size;
    const u8 *src=c->bytes;
    if (f->ctrl_z) return 0;
    if (f->cap) {
        if (f->consumed==f->filled) {
            if (o->cursor>=end) return 0;
            const u32 count=MIN(f->cap,end-(u32)o->cursor);
            if (!kwin_vm_write(c->s->owner,f->buffer,src+o->cursor,count)) return -1;
            f->filled=count; f->consumed=0; o->cursor+=count;
        }
        if (!kwin_vm_read(c->s->owner,out,f->buffer+f->consumed,1)) return -1;
        ++f->consumed; f->last_width=1; return 1;
    }
    if (o->cursor>=end) return 0;
    u8 ch=src[o->cursor++];
    if (!f->binary && ch==26) { f->ctrl_z=true; return 0; }
    f->last_width=1;
    if (!f->binary && ch==13 && o->cursor<end && src[o->cursor]==10) {
        ++o->cursor; ch=10; f->last_width=2;
    }
    *out=ch; return 1;
}
static int take(struct call *c,bool wide,u16 *out) {
    struct stream *f=c->f;
    if (f->push_width) {
        if (f->wide_push!=wide) return -1;
        *out=f->pushed; f->last_width=f->push_width; f->push_width=0; return 1;
    }
    u8 a,b;
    int rc=byte(c,&a);
    if (rc<=0) return rc;
    *out=a;
    if (wide && f->binary) {
        rc=byte(c,&b); if (rc<=0) return rc;
        *out=(u16)(a+256u*b);
        f->last_width=2;
    }
    return 1;
}
static bool unget(struct call *c) {
    struct stream *f=c->f;
    const bool wide=c->op==KIO_ungetwc;
    const u32 v=wide?(u16)c->a[0]:(u32)c->a[0];
    const u32 none=wide?WNONE:NONE;
    if (!c->file || !f->readable) return error(c,IO_BADF,none);
    if (f->writing) return error(c,IO_INVAL,none);
    if (v==none || f->push_width || (wide && !f->binary && v>255)) {
        c->r->rax=none; return true;
    }
    const u32 n=f->filled-f->consumed;
    if (c->file->cursor<n) return false;
    c->file->cursor-=n;
    f->filled=f->consumed=0;
    f->used=true;
    f->reading=true; f->eof=false;
    f->pushed=wide?(u16)v:(u8)v;
    f->wide_push=wide;
    f->push_width=f->last_width?f->last_width:(u8)(wide && f->binary?2u:1u);
    c->r->rax=f->pushed;
    return publish(c);
}
static bool read_file(struct call *c) {
    struct stream *f=c->f;
    const bool raw=c->op==KIO_fread,line=c->op==KIO_fgets,wide=c->op==KIO_fgetwc;
    const u32 none=raw || line?0:(wide?WNONE:NONE);
    u32 n=0;
    if (raw) {
        if (!c->a[1] || !c->a[2]) return true;
        if (c->a[1]>LIMIT || c->a[2]>LIMIT/c->a[1]) return false;
        n=(u32)(c->a[1]*c->a[2]);
    }
    if (line) {
        n=(u32)c->a[1];
        if (!n || n>LIMIT) return false;
    }
    if ((line || raw) && !dest(c,c->a[0],n)) return false;
    if (!c->file || !f->readable) return error(c,IO_BADF,none);
    if (f->writing) return error(c,IO_INVAL,none);
    f->used=true; f->reading=true; f->eof=false;
    if (!line && !raw) {
        u16 ch=0;
        int rc=take(c,wide,&ch);
        if (rc<0) return false;
        f->eof=!rc;
        c->r->rax=rc?ch:none;
        return publish(c);
    }
    u32 done=0;
    if (raw && f->binary && !f->cap && !f->push_width) {
        const u32 end=c->size;
        if (c->file->cursor<end) {
            done=MIN(n,end-(u32)c->file->cursor);
            const u8 *src=c->bytes+c->file->cursor;
            if (!kwin_vm_write(c->s->owner,c->a[0],src,done)) return false;
            c->file->cursor+=done; f->last_width=1;
        }
    } else {
        u8 *scratch=c->s->bank->scratch;
        bool end=false;
        while (!end && done<n-(u32)line) {
            const u32 block=MIN((u32)sizeof c->s->bank->scratch,n-(u32)line-done);
            u32 used=0;
            while (used<block) {
                u16 ch=0;
                int rc=take(c,false,&ch);
                if (rc<0) return false;
                if (!rc) { f->eof=true; end=true; break; }
                scratch[used++]=(u8)ch;
                if (line && ch==10) { end=true; break; }
            }
            if (used && !kwin_vm_write(c->s->owner,c->a[0]+done,scratch,used)) return false;
            done+=used;
        }
    }
    if (line) {
        if (done || n==1) {
            const u8 nul=0;
            if (!kwin_vm_write(c->s->owner,c->a[0]+done,&nul,1)) return false;
            c->r->rax=c->a[0];
        }
    } else { f->eof=done<n; c->r->rax=done/c->a[1]; }
    return publish(c);
}
/* Stage a complete request before changing a file. The volume never sees
 * guest addresses or a pointer to a guest-defined descriptor. Streaming
 * writes use a bounded, private bounce buffer, except very short writes
 * which reuse the per-process temporary block. */
static bool output_private(struct call *c,const void *buf,u64 guest,u32 count,u64 value,
                           u32 none,bool wide,bool text) {
    struct stream *f=c->f;
    const struct kwin_ff_scratch_api *fs=c->s->files->scratch;
    if (!f->writable) return error(c,IO_BADF,none);
    const bool direct=c->op==KIO__write;
    if (!fs || !fs->write || !c->file) return false;
    if (f->filled!=f->consumed || f->push_width || (!direct && f->reading && !f->eof))
        return error(c,IO_INVAL,none);
    if (text) {
        count=0;
        for (;count<LIMIT;count++) {
            u8 ch=0;
            if (!kwin_vm_read(c->s->owner,&ch,guest+count,1)) return false;
            if (!ch) break;
        }
        if (count==LIMIT) return false;
    }
    if (count>LIMIT) return false;
    const u32 capacity=f->binary && !wide?count:2u*count;
    const bool large=capacity>sizeof c->s->bank->scratch;
    u8 *ptr=large?kmalloc_try(capacity):c->s->bank->scratch;
    if (!ptr) return error(c,12,none);
    u32 done=0;
    i32 rc=0;
    if (f->binary) {
        done=capacity;
        if (buf) memcpy(ptr,buf,done);
        else if (done && !kwin_vm_read(c->s->owner,ptr,guest,done)) rc=-1;
    } else {
        for (u32 j=0;j<count;j++) {
            u16 ch=0;
            if (buf) ch=wide?((const u16 *)buf)[j]:((const u8 *)buf)[j];
            else if (!kwin_vm_read(c->s->owner,&ch,guest+j,1)) { rc=-1; break; }
            if (ch>255) { rc=42; break; } /* EILSEQ: initial C locale. */
            if (ch==10) ptr[done++]=13;
            ptr[done++]=(u8)ch;
        }
    }
    if (!rc) {
        const u32 status=fs->write(fs->ctx,f->handle,ptr,done,f->append);
        if (status) rc=kcrt_fs_errno(status);
    }
    if (large) {
        volatile u8 *wipe=ptr;
        for (u32 i=0;i<done;i++) wipe[i]=0;
        kfree(ptr);
    }
    if (rc) return rc>0 && error(c,rc,none);
    if (!direct && done) {
        f->used=f->writing=true;
        f->reading=f->ctrl_z=f->eof=false;
        f->last_width=0;
    }
    c->r->rax=value;
    return true;
}
/* A capture is an explicit, per-process, non-console destination. Commit
 * its visible length only after all guest reads and conversion succeed. */
static bool output(struct call *c) {
    const u32 op=c->op;
    const bool wide=op==KIO_fputwc || op==KIO___stdio_common_vfwprintf_s;
    const bool formatted=op==KIO___stdio_common_vfprintf || op==KIO___stdio_common_vfwprintf_s;
    const bool text=op==KIO_fputs;
    const u32 none=op==KIO_fwrite?0:(op==KIO_fputwc?WNONE:NONE);
    const void *buf=NULL;
    u64 guest=c->a[0],value=0;
    u32 count=0;
    u16 one=0;
    if (op==KIO_fwrite) {
        if (!c->a[1] || !c->a[2]) return true;
        if (c->a[1]>LIMIT || c->a[2]>LIMIT/c->a[1]) return false;
        count=(u32)(c->a[1]*c->a[2]); value=c->a[2];
    } else if (op==KIO__write) {
        guest=c->a[1]; count=(u32)c->a[2];
        if (!count) return true;
        if (count>LIMIT) return false;
        value=count;
    } else if (text) {
        count=KWIN_CRTIO_CAPTURE+1;
    } else if (formatted) {
        if (!kwin_crtfmt_text(c->s->fmt,c->p,c->crt,wide,c->a[0],c->a[2],c->a[3],c->a[4],&buf,&count))
            return false;
        value=count;
    } else {
        one=wide?(u16)c->a[0]:(u8)c->a[0]; buf=&one; count=1; value=one;
    }
    if (!buf && (!guest || !kwin_vm_check(c->s->owner,guest,text?1:count,KWIN_VM_R))) return false;
    if (c->f->type==PROFILE)
        return output_private(c,buf,guest,count,value,none,wide,text);
    if (c->f->type!=CAPTURE) return error(c,IO_BADF,none);
    if (c->i<1 || c->i>2 || !c->s->bank->output[c->i-1]) return false;
    struct capture *out=c->s->bank->output[c->i-1];
    u32 pos=out->used;
    for (u32 j=0;j<count;j++) {
        u16 ch=0;
        if (buf) {
            if (wide) ch=((const u16 *)buf)[j];
            else ch=((const u8 *)buf)[j];
        } else {
            if (!kwin_vm_read(c->s->owner,&ch,guest+j,1)) return false;
            if (text && !ch) break;
        }
        const bool pair=c->f->binary?wide:ch==10;
        if (!c->f->binary && ch>255) return error(c,42,none); /* EILSEQ, initial C locale */
        if (pos>KWIN_CRTIO_CAPTURE-1u-(u32)pair) return error(c,IO_NOSPC,none);
        if (!c->f->binary && pair) out->bytes[pos++]=13;
        out->bytes[pos++]=(u8)ch;
        if (c->f->binary && wide) out->bytes[pos++]=(u8)(ch>>8);
    }
    out->used=pos; c->f->used=true; c->r->rax=value; return true;
}
bool kwin_crtio_call(struct kwin_crtio *s,struct kwin_process *p,
                     struct kwin_crtstrings *crt,struct regs *r) {
    if (!live(s) || s->bank->complete || !p || s->owner!=p->vm || !crt ||
        crt->owner!=p->vm || !crt->initial_locale || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    struct call c={.s=s,.p=p,.crt=crt,.r=r};
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,c.a)) return false;
    c.op=e->op; r->rax=0;
    u64 stream=c.a[0];
    switch (c.op) {
    case KIO_AttachConsole:
        /* Same standalone profile as NtQueryInformationProcess: PID is
         * present but has no console; no Windows parent or other PID exists. */
        return kwin_process_write_error(p,(u32)c.a[0]==p->pid?6u:87u);
    case KIO___acrt_iob_func:
        if ((u32)c.a[0]>=3) return false;
        r->rax=RECORD((u32)c.a[0]); return true;
    case KIO__get_osfhandle:
        if ((u32)c.a[0]==UINT32_MAX-1u) { r->rax=UINT64_MAX-1; return true; }
        if ((u32)c.a[0]>=NS || !select_file(&c,RECORD((u32)c.a[0]))) return false;
        if (c.f->type==CAPTURE) return false; /* diagnostic stream has no OS handle */
        r->rax=c.file?c.f->handle:UINT64_MAX-1; return true;
    case KIO__wfopen: case KIO__fsopen: case KIO__wfsopen: case KIO_freopen:
        return open_file(&c);
    case KIO__write:
        if ((u32)c.a[0]==UINT32_MAX-1u) return error(&c,IO_BADF,NONE);
        if ((u32)c.a[0]>=NS) return false;
        stream=RECORD((u32)c.a[0]); break;
    case KIO_fputc: case KIO_fputwc: case KIO_fputs:
    case KIO___stdio_common_vfprintf: case KIO___stdio_common_vfwprintf_s:
        stream=c.a[1]; break;
    case KIO_fread: case KIO_fwrite: stream=c.a[3]; break;
    case KIO_fgets: stream=c.a[2]; break;
    case KIO_ungetc: case KIO_ungetwc: stream=c.a[1]; break;
    case KIO_fflush:
        if (!stream) {
            /* Unbuffered output has already committed. fflush(NULL)
             * permits update streams to resume reading afterward. */
            for (u32 i=0;i<NS;i++) s->bank->f[i].writing=false;
            return true;
        }
        break;
    default: break;
    }
    if (!select_file(&c,stream)) return false;
    switch (c.op) {
    case KIO__fileno: r->rax=c.f->type==DETACHED?UINT32_MAX-1u:c.i; return true;
    case KIO__write: case KIO_fputc: case KIO_fputwc: case KIO_fputs: case KIO_fwrite:
    case KIO___stdio_common_vfprintf: case KIO___stdio_common_vfwprintf_s:
        return output(&c);
    case KIO_fclose:
        if (c.f->depth) return false;
        return close_at(s,c.i) || error(&c,IO_BADF,NONE);
    case KIO_fflush:
        c.f->writing=false; return true; /* Retain input windows. */
    case KIO__lock_file: case KIO__unlock_file: return lock_file(&c);
    case KIO__get_stream_buffer_pointers: return pointers(&c);
    case KIO_setvbuf: return set_buffer(&c);
    case KIO_fseek: case KIO__fseeki64: case KIO_fgetpos: case KIO_fsetpos:
        return seek_file(&c);
    case KIO_fgetc: case KIO_fgetwc: case KIO_fread: case KIO_fgets: return read_file(&c);
    case KIO_ungetc: case KIO_ungetwc: return unget(&c);
    default: return false;
    }
}
