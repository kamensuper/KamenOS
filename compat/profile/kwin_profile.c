/* One process, single CPU, non-reentrant service gate. All memory allocated
 * before launch. The kernel never trusts a pointer from the guest PEB,
 * process parameters, environment, or a previously returned snapshot. */
#include "kwin_profile.h"
#include "kwin_invoke.h"

#define OP(n,id) P_##n = id,
enum { KWIN_PROCESS_APIS(OP) KWIN_PROFILE_APIS(OP) };
#undef OP
#define WORDS KWIN_PROFILE_UNITS
#define CAP KWIN_PROFILE_STRIDE
#define RW (KWIN_VM_R|KWIN_VM_W)
#define MAX_VARS KWIN_STARTUP_MAX_ENV
#define KEY_MAX KWIN_PROFILE_KEY
enum { ERR_NOMEM=8, ERR_PARAM=87, ERR_SPACE=122, ERR_ABSENT=203,
       ERR_ACCESS=998, ERR_FLAGS=1004, ERR_UNICODE=1113,
       CP_UTF8=65001, MB_STRICT=8, WC_STRICT=128, REPLACEMENT=0xfffd };
_Static_assert(CAP==65536u && WORDS==32768u, "bounded conversion scratch");
_Static_assert(KWIN_PROCESS_ENV_SLOTS<=32, "environment snapshot mask");

struct field { u16 key, key_len, value, value_len; };
struct table {
    u32 count, length; /* length includes both terminating NULs */
    struct field fields[MAX_VARS];
    u16 words[WORDS];
};
struct kwin_profile {
    struct kwin_process *p;
    kwin_vm *vm;
    u32 selected, open;
    struct table bank[2];
    union { u8 bytes[CAP]; u16 wide[WORDS]; } input;
    union { u8 bytes[2*CAP]; u16 wide[CAP]; } output;
};

static bool fail(struct kwin_profile *s, struct regs *r, u32 error) {
    r->rax=0;
    return kwin_process_write_error(s->p,error);
}
static bool result(struct regs *r, u64 n) { r->rax=n; return true; }
static bool overlap(u64 a, u64 an, u64 b, u64 bn) {
    return an && bn && (a<b ? b-a<an : a-b<bn);
}
static bool collides(u64 base,u64 length) {
    return overlap(base,length,KWIN_PROFILE_BASE,KWIN_PROFILE_BYTES);
}
static u16 fold(u16 c) { return c>='a' && c<='z' ? (u16)(c-32) : c; }
static bool key_valid(const u16 *key, u32 n) {
    if (!n || n>KEY_MAX) return false;
    for (u32 i=0;i<n;++i)
        if (key[i]<32 || key[i]>126 || key[i]=='=') return false;
    return true;
}
static int compare(const u16 *a,u32 na,const u16 *b,u32 nb) {
    u32 n=MIN(na,nb);
    for (u32 i=0;i<n;++i) {
        int d=(int)fold(a[i])-(int)fold(b[i]);
        if (d) return d;
    }
    return (na>nb)-(na<nb);
}
static u32 lookup(const struct table *t,const u16 *key,u32 n,bool *present) {
    u32 lo=0, hi=t->count;
    while (lo<hi) {
        u32 mid=lo+(hi-lo)/2;
        const struct field *e=&t->fields[mid];
        int cmp=compare(t->words+e->key,e->key_len,key,n);
        if (!cmp) { *present=true; return mid; }
        if (cmp<0) lo=mid+1; else hi=mid;
    }
    *present=false;
    return lo;
}
static bool index_table(struct table *t,u32 length) {
    if (length<2 || length>WORDS || t->words[length-1] || t->words[length-2]) return false;
    t->count=0;
    t->length=length;
    if (!t->words[0]) return length==2;
    u32 i=0;
    while (i<length-1) {
        u32 key=i;
        while (i<length-1 && t->words[i] && t->words[i]!='=') ++i;
        if (i>=length-1 || t->words[i]!='=' || t->count>=MAX_VARS ||
            !key_valid(t->words+key,i-key)) return false;
        u32 value=++i;
        while (i<length-1 && t->words[i]) ++i;
        if (i>=length-1) return false;
        if (t->count) {
            const struct field *last=&t->fields[t->count-1];
            if (compare(t->words+last->key,last->key_len,t->words+key,value-key-1)>=0)
                return false;
        }
        t->fields[t->count++]=(struct field){(u16)key,(u16)(value-key-1),(u16)value,(u16)(i-value)};
        ++i;
    }
    return i==length-1;
}

/* Probe a page at a time, stopping at the terminator. An unaligned WCHAR
 * spanning a boundary is read with one all-pages checked copy. No unbounded
 * scan, speculative read into a guard page, or per-byte VA translation. */
static u32 read_z(kwin_vm *vm,u64 at,void *dst,u32 units,u32 width,u32 *used) {
    if (!at) return ERR_PARAM;
    u8 *buf=dst;
    const u32 cap=units*width;
    for (u32 n=0;n<cap;) {
        u32 left=(u32)(KWIN_VM_PAGE_SIZE-(at&(KWIN_VM_PAGE_SIZE-1)));
        u32 take=MIN(left,cap-n);
        if (width==2) take=take==1 ? 2 : take&~1u;
        if (!kwin_vm_read(vm,buf+n,at,take)) return ERR_ACCESS;
        for (u32 j=0;j<take;j+=width)
            if (!buf[n+j] && (width==1 || !buf[n+j+1])) {
                *used=(n+j)/width+1;
                return 0;
            }
        at+=take;
        n+=take;
    }
    return ERR_SPACE;
}

/* RFC 3629 scalar decoding. On ill-formed input consume only the maximal
 * well-formed prefix of the current subsequence. A following valid scalar
 * must be reprocessed, not swallowed by permissive replacement. */
static bool decode8(const u8 *src,u32 size,u32 *pos,u32 *cp) {
    u32 b=src[(*pos)++];
    if (b<128) { *cp=b; return true; }
    if (b<0xc2 || b>0xf4) return false;
    u32 need=b<0xe0?1u:b<0xf0?2u:3u;
    u32 value=b&(0x3fu>>need);
    for (u32 j=0;j<need;++j) {
        if (*pos==size) return false;
        u32 c=src[*pos];
        if ((c&0xc0u)!=0x80u ||
            (!j && ((b==0xe0 && c<0xa0) || (b==0xed && c>0x9f) ||
                    (b==0xf0 && c<0x90) || (b==0xf4 && c>0x8f)))) return false;
        ++*pos;
        value=(value<<6)|(c&63u);
    }
    *cp=value;
    return true;
}
static bool decode16(const u16 *src,u32 size,u32 *pos,u32 *cp) {
    u32 a=src[(*pos)++];
    if (a<0xd800 || a>0xdfff) { *cp=a; return true; }
    if (a>=0xdc00 || *pos==size) return false;
    u32 b=src[*pos];
    if (b<0xdc00 || b>0xdfff) return false;
    ++*pos;
    *cp=0x10000u+((a-0xd800u)<<10)+(b-0xdc00u);
    return true;
}
static u32 emit8(u8 *dst,u32 cp) {
    if (cp<128) { dst[0]=(u8)cp; return 1; }
    u32 n=cp<0x800 ? 2u : cp<0x10000 ? 3u : 4u;
    for (u32 i=n-1;i;--i) {
        dst[i]=(u8)(0x80u|(cp&63u));
        cp>>=6;
    }
    dst[0]=(u8)((n==2?0xc0u:n==3?0xe0u:0xf0u)|cp);
    return n;
}
static u32 emit16(u16 *dst,u32 cp) {
    if (cp<0x10000) { dst[0]=(u16)cp; return 1; }
    cp-=0x10000;
    dst[0]=(u16)(0xd800u+(cp>>10)); dst[1]=(u16)(0xdc00u+(cp&1023u));
    return 2;
}

static bool convert(struct kwin_profile *s,struct regs *r,const u64 *a,bool from8) {
    const u32 cp=(u32)a[0], flags=(u32)a[1];
    const i32 src_count=(i32)(u32)a[3], dest_count=(i32)(u32)a[5];
    const u32 width=from8?1u:2u, max_in=CAP/width;
    if (cp!=CP_UTF8 || !a[2] || !src_count || src_count< -1 || dest_count<0 ||
        (dest_count && !a[4]) || (!from8 && (a[6] || a[7])))
        return fail(s,r,ERR_PARAM);
    if (flags && flags!=(from8?MB_STRICT:WC_STRICT)) return fail(s,r,ERR_FLAGS);
    u32 size=0;
    if (src_count== -1) {
        u32 err=read_z(s->vm,a[2],&s->input,max_in,width,&size);
        if (err) return fail(s,r,err);
    } else {
        size=(u32)src_count;
        if (size>max_in) return fail(s,r,ERR_SPACE);
        if (!kwin_vm_read(s->vm,&s->input,a[2],size*width)) return fail(s,r,ERR_ACCESS);
    }
    /* Each input byte yields at most one UTF-16 unit. Each UTF-16 unit
     * yields at most three UTF-8 bytes. Both worst cases fit output. */
    u32 n=0;
    for (u32 i=0;i<size;) {
        u32 scalar;
        bool ok=from8 ? decode8(s->input.bytes,size,&i,&scalar) :
                        decode16(s->input.wide,size,&i,&scalar);
        if (!ok) {
            if (flags) return fail(s,r,ERR_UNICODE);
            scalar=REPLACEMENT;
        }
        n+=from8 ? emit16(s->output.wide+n,scalar) : emit8(s->output.bytes+n,scalar);
    }
    if (!dest_count) return result(r,n);
    const u32 bytes=from8?2*n:n;
    if (overlap(a[2],size*width,a[4],bytes)) return fail(s,r,ERR_PARAM);
    if (n>(u32)dest_count) return fail(s,r,ERR_SPACE);
    if (!kwin_vm_write(s->vm,a[4],&s->output,bytes)) return fail(s,r,ERR_ACCESS);
    return result(r,n);
}

/* Never follow a guest-mutated Environment pointer or use the guest's
 * claimed size. Validate the complete publication before changing bytes.
 * All destinations are fixed, non-arena RW/NX process data. */
static bool publish(struct kwin_profile *s,const struct table *t) {
    const u64 params=s->p->layout.params, base=KWIN_PROFILE_BASE, bytes=2*t->length;
    return kwin_vm_check(s->vm,base,CAP,RW) &&
           kwin_vm_check(s->vm,params+0x80,8,RW) && kwin_vm_check(s->vm,params+0x3f0,8,RW) &&
           kwin_vm_write(s->vm,base,t->words,CAP) &&
           kwin_vm_write(s->vm,params+0x3f0,&bytes,8) && kwin_vm_write(s->vm,params+0x80,&base,8);
}
static bool environment(struct kwin_profile *s,struct regs *r,const u64 *a,bool set) {
    u16 key[KEY_MAX+1];
    u32 n=0;
    u32 err=read_z(s->vm,a[0],key,KEY_MAX+1,2,&n);
    if (err) return fail(s,r,err==ERR_SPACE ? ERR_PARAM : err);
    --n;
    if (!key_valid(key,n)) return fail(s,r,set?ERR_PARAM:ERR_ABSENT);
    const struct table *t=&s->bank[s->selected];
    bool found;
    u32 pos=lookup(t,key,n,&found);
    const struct field *record=found ? t->fields+pos : NULL;
    if (!set) {
        if (!found) return fail(s,r,ERR_ABSENT);
        u32 length=record->value_len, capacity=(u32)a[2];
        if (capacity<=length) return result(r,length+1);
        if (!kwin_vm_write(s->vm,a[1],t->words+record->value,2*(length+1)))
            return fail(s,r,ERR_ACCESS);
        return result(r,length);
    }
    if (!a[1] && !found) return fail(s,r,ERR_ABSENT);
    if (!found && t->count==MAX_VARS) return fail(s,r,ERR_NOMEM);
    u32 value_len=0;
    if (a[1]) {
        err=read_z(s->vm,a[1],s->input.wide,WORDS,2,&value_len);
        if (err) return fail(s,r,err);
        for (u32 i=0;i<value_len;) {
            u32 scalar;
            if (!decode16(s->input.wide,value_len,&i,&scalar)) return fail(s,r,ERR_UNICODE);
        }
    }
    /* Splice the sorted block in a separate bank. The final extra NUL is
     * appended once, and an empty table retains exactly two NULs. */
    u32 prior=t->count?t->length-1:0;
    u32 start=pos<t->count?t->fields[pos].key:prior;
    u32 end=found ? (u32)record->value+record->value_len+1 : start;
    u32 add=a[1]?n+1+value_len:0;
    u32 used=start+add+(prior-end);
    if (used>=WORDS) return fail(s,r,ERR_NOMEM);
    struct table *next=&s->bank[1-s->selected];
    memset(next,0,sizeof(*next));
    memcpy(next->words,t->words,2*start);
    if (a[1]) {
        memcpy(next->words+start,key,2*n);
        next->words[start+n]='=';
        memcpy(next->words+start+n+1,s->input.wide,2*value_len);
    }
    memcpy(next->words+start+add,t->words+end,2*(prior-end));
    if (!index_table(next,used?used+1:2) || !publish(s,next)) return false;
    s->selected=1-s->selected;
    return result(r,1);
}

static bool expand(struct kwin_profile *s,struct regs *r,const u64 *a) {
    u32 len=0,n=0;
    u16 *src=s->input.wide, *dst=s->output.wide;
    u32 err=read_z(s->vm,a[0],src,WORDS,2,&len);
    if (err) return fail(s,r,err);
    const struct table *t=&s->bank[s->selected];
    for (u32 i=0;i<len-1;) {
        u32 start=i++,take=1;
        const u16 *part=src+start;
        if (src[start]=='%') {
            u32 j=i;
            while (j<len-1 && src[j]!='%') ++j;
            if (j==len-1) { take=j-start; i=j; }
            else {
                bool found=false;
                u32 pos=0;
                if (key_valid(src+i,j-i)) pos=lookup(t,src+i,j-i,&found);
                i=j+1;
                if (found) {
                    part=t->words+t->fields[pos].value;
                    take=t->fields[pos].value_len;
                } else take=i-start; /* unknown or empty name: literal */
            }
        }
        if (take>WORDS-1-n) return fail(s,r,ERR_SPACE);
        memcpy(dst+n,part,2*take);
        n+=take;
    }
    dst[n++]=0;
    if ((u32)a[2] && overlap(a[0],2*len,a[1],2*n)) return fail(s,r,ERR_PARAM);
    if ((u32)a[2]<n) return result(r,n);
    if (!kwin_vm_write(s->vm,a[1],dst,2*n)) return fail(s,r,ERR_ACCESS);
    return result(r,n);
}
static bool snapshot(struct kwin_profile *s,struct regs *r,u64 addr,bool release) {
    const struct table *t=&s->bank[s->selected];
    for (u32 i=0;i<KWIN_PROCESS_ENV_SLOTS;++i) {
        const u32 bit=1u<<i;
        const u64 base=KWIN_PROFILE_BASE+CAP*(1+i);
        if (release) {
            if (!(s->open&bit) || addr!=base) continue;
            memset(s->output.bytes,0,CAP);
            if (!kwin_vm_write(s->vm,base,s->output.bytes,CAP)) return false;
            s->open&=~bit;
            return result(r,1);
        }
        if (s->open&bit) continue;
        if (!kwin_vm_write(s->vm,base,t->words,CAP)) return false;
        s->open|=bit;
        return result(r,base);
    }
    return fail(s,r,release?ERR_PARAM:ERR_NOMEM);
}

struct kwin_profile *kwin_profile_open(struct kwin_process *p,
                                       const struct kwin_startup_request *req) {
    if (!p || !p->vm || !p->snapshot || !req || kwin_vm_cr3(p->vm) || p->env_in_use ||
        req->image_base!=p->image_base || req->base!=p->layout.teb ||
        req->stack_limit!=p->stack_limit || req->stack_top!=p->stack_top ||
        req->module_count!=p->layout.module_count || (req->module_count && !req->modules) ||
        req->module_count>KWIN_STARTUP_MAX_MODULES || collides(req->image_base,req->image_bytes) ||
        collides(p->stack_limit-KWIN_VM_PAGE_SIZE,p->stack_top-p->stack_limit+KWIN_VM_PAGE_SIZE))
        return NULL;
    for (size_t i=0;i<req->module_count;++i)
        if (collides(req->modules[i].base,req->modules[i].image_size)) return NULL;
    u64 off=p->layout.environment-p->layout.teb;
    u32 bytes=p->layout.environment_bytes;
    if (off>p->layout.bytes || bytes>p->layout.bytes-off || (bytes&1) || bytes>CAP) return NULL;
    struct kwin_profile *s=kmalloc_try(sizeof(*s));
    if (!s) return NULL;
    memset(s,0,sizeof(*s));
    s->p=p;
    s->vm=p->vm;
    memcpy(s->bank[0].words,p->snapshot+off,bytes);
    if (!index_table(&s->bank[0],bytes/2) ||
        !kwin_vm_map(s->vm,KWIN_PROFILE_BASE,KWIN_PROFILE_BYTES,RW,NULL,0) ||
        !publish(s,&s->bank[0])) {
        kwin_profile_close(s);
        return NULL;
    }
    return s;
}
void kwin_profile_close(struct kwin_profile *s) {
    if (!s) return;
    memset(s,0,sizeof(*s));
    kfree(s);
}
u32 kwin_profile_live_copies(const struct kwin_profile *s) {
    u32 n=0;
    if (s) for (u32 v=s->open;v;v>>=1) n+=v&1;
    return n;
}
bool kwin_profile_call(struct kwin_profile *s,struct regs *r) {
    if (!s || !r || !s->p || s->vm!=s->p->vm || !kwin_vm_cr3(s->vm)) return false;
    u64 a[12];
    u32 count=r->rax==P_MultiByteToWideChar?6u:r->rax==P_WideCharToMultiByte?8u:4u;
    if (!kwin_invoke_args(s->vm,r,count,a)) return false;
    switch (r->rax) {
    case P_GetEnvironmentVariableW: return environment(s,r,a,false);
    case P_SetEnvironmentVariableW: return environment(s,r,a,true);
    case P_ExpandEnvironmentStringsW: return expand(s,r,a);
    case P_GetEnvironmentStringsW: return snapshot(s,r,0,false);
    case P_FreeEnvironmentStringsW: return snapshot(s,r,a[0],true);
    case P_MultiByteToWideChar: return convert(s,r,a,true);
    case P_WideCharToMultiByte: return convert(s,r,a,false);
    default: return kwin_process_call(s->p,r);
    }
}

bool kwin_profile_lookup_private(const struct kwin_profile *s,const struct kwin_process *owner,
                                 const u16 *key,u32 length,const u16 **value,u32 *units) {
    if (!value || !units) return false;
    *value=NULL; *units=0;
    if (!s || !owner || s->p!=owner || !s->vm || s->vm!=owner->vm ||
        !kwin_vm_cr3(s->vm) || !key || !key_valid(key,length)) return false;
    const struct table *t=&s->bank[s->selected];
    bool present=false;
    u32 index=lookup(t,key,length,&present);
    if (present) {
        const struct field *e=&t->fields[index];
        *value=t->words+e->value;
        *units=e->value_len;
    }
    return true;
}
