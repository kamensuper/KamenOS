/* Startup registry subset. Per-VM RAM only; no native registry, user profile,
 * file system, executable lookup or process-security policy integration.
 * The broker serializes calls. Input names are copied and normalized before
 * outputs or state change. Memory and handle quotas are applied per launch. */
#include "kwin_ff_registry.h"
#include "kwin_crtbytes.h"

enum {
    MISSING=2, DENIED=5, BAD_HANDLE=6, MEMORY=8, BAD_DATA=13, NOT_SUPPORTED=50,
    BAD_ARG=87, BAD_NAME=123, RANGE=206, MORE=234, ACCESS=998, BAD_KEY=1010,
    MISMATCH=1629, UNSUPPORTED_TYPE=1630,
    KEYS=96, VALUES=128, HANDLES=48, PATH=1023, SEGMENT=255, DEPTH=32,
    ONE_VALUE=65536, BANK_LIMIT=262144,
    HKCR=0, HKCU=1, HKLM=2, HKU=3, HKCC=5, ROOTS=6,
    QUERY=1, SET=2, CREATE=4, READ_RIGHTS=0x20019, WRITE_RIGHTS=0x20006,
    ALL_RIGHTS=0xf003f, VIEW64=0x100, VIEW32=0x200,
    T_NONE=0, T_SZ=1, T_EXPAND=2, T_BINARY=3, T_DWORD=4, T_MULTI=7, T_QWORD=11,
    FILTER_ALL=0xffff, FILTER_DWORD=0x18, FILTER_QWORD=0x48,
    GET64=0x10000, GET32=0x20000, NO_EXPAND=0x10000000, ZERO_FAIL=0x20000000
};
#define ROOT UINT64_C(0xffffffff80000000)
#define TAG UINT32_C(0x5c000000)
#define CONTRACT "api-ms-win-core-registry-l1-1-0.dll"
#define KFR_ROW(name,op,argc) {#name,CONTRACT,op,argc},
static const struct kcrt_contract exports[]={
    KWIN_FF_REGISTRY_APIS(KFR_ROW)
};
#undef KFR_ROW
struct segment { u16 units[SEGMENT]; u16 length; };
struct key { struct segment name; u32 parent,depth; };
struct value { struct segment name; u32 key,type,size; void *bytes; };
struct handle { u64 token; u32 key,rights; };
struct kfr_store {
    struct key key[KEYS];
    struct value value[VALUES];
    struct handle handle[HANDLES];
    u32 keys,values,serial,bytes;
#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
    struct handle current;  /* Internal HKCU association, not a closable guest handle. */
    bool uncached;
#endif
    /* Per-call staging, accessed only by the serialized owner. */
    u16 name[PATH+1];
};
_Static_assert(sizeof(struct kfr_store)<128*1024,"registry metadata quota");

bool kwin_ff_registry_enable(struct kwin_ff_registry *s,const kwin_vm *vm) {
    if (!s || s->owner || s->store || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(exports);j++) if (!kcrt_exact(vm,exports[j].op)) return false;
    s->owner=vm;
    return true;
}
void kwin_ff_registry_release(struct kwin_ff_registry *s) {
    if (!s) return;
    if (s->store) {
        for (u32 i=0;i<s->store->values;i++)
            if (s->store->value[i].bytes) kfree(s->store->value[i].bytes);
        kfree(s->store);
    }
    memset(s,0,sizeof *s);
}
bool kwin_ff_registry_op(u64 op) {
    return kcrt_lookup(exports,ARRAY_LEN(exports),op)!=NULL;
}
u64 kwin_ff_registry_import(const struct kwin_ff_registry *s,const char *dll,
                            const char *name,u16 ordinal) {
    if (!s || !s->owner || !dll || strcmp(dll,CONTRACT) || !name || ordinal) return 0;
    for (u32 i=0;i<ARRAY_LEN(exports);i++)
        if (!strcmp(exports[i].name,name) && kcrt_exact(s->owner,exports[i].op))
            return kwin_invoke_address(exports[i].op);
    return 0;
}

static bool predefined(u64 h) {
    return h>=ROOT && h<=ROOT+HKCC && h!=ROOT+4;
}
static struct handle *slot(struct kfr_store *s,u64 id) {
    for (u32 i=0;i<HANDLES;i++)
        if (s->handle[i].token==id) return s->handle+i;
    return NULL;
}
#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
/* One loaded hive, exactly kwin_ff_token.c:principal(). Only the private
 * guest identity is accepted. No impersonation or machine registry exists. */
static const u16 current_sid[]=u"S-1-5-21-1264676197-1850692353-1-1001";
static u32 current_key(struct kfr_store *s,u32 *key,u32 *rights) {
    if (!s->uncached && s->current.token==ROOT+HKCU) {
        *key=s->current.key;
        *rights=s->current.rights;
        return 0;
    }
    const struct key *hive=s->key+HKCU;
    if (hive->parent!=HKU || hive->name.length!=ARRAY_LEN(current_sid)-1 ||
        memcmp(hive->name.units,current_sid,sizeof current_sid-2)) return BAD_KEY;
    *key=HKCU;
    *rights=ALL_RIGHTS;
    if (!s->uncached) s->current=(struct handle){ROOT+HKCU,*key,*rights};
    return 0;
}
#endif
static u32 lookup_handle(struct kfr_store *s,u64 h,u32 *key,u32 *rights) {
    if (predefined(h)) {
#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
        if (h==ROOT+HKCU) return current_key(s,key,rights);
#endif
        *key=(u32)(h-ROOT);
        *rights=*key==HKCU?ALL_RIGHTS:READ_RIGHTS;
        return 0;
    }
    const struct handle *e=h?slot(s,h):NULL;
    if (!e) return BAD_HANDLE;
    *key=e->key;
    *rights=e->rights;
    return 0;
}
static u32 close_key(struct kfr_store *s,u64 h) {
    if (predefined(h)) return 0;
    struct handle *e=h?slot(s,h):NULL;
    if (!e) return BAD_HANDLE;
    memset(e,0,sizeof *e);
    return 0;
}
static bool intersects(u64 a,u32 n,u64 b,u32 m) {
    return a && b && n && m && (a<b ? b-a<n : a-b<m);
}
/* Same narrow, one-code-unit insensitive profile as kwin_ntstrings. No
 * substitution in key names: unknown folds are rejected, never aliased. */
static bool canonical(u16 *cp) {
    u16 c=*cp;
    if ((c>='a' && c<='z') || (c>=0xe0 && c<=0xf6) || (c>=0xf8 && c<=0xfe) ||
        (c>=0x430 && c<=0x44f)) c=(u16)(c-32);
    else if (c>=0x450 && c<=0x45f) c=(u16)(c-80);
    else if (c==0xff) c=0x178;
    else if (c==0x153 || c==0x161 || c==0x17e) c--;
    else if (!(c<=0xff || c==0x152 || c==0x160 || c==0x178 || c==0x17d ||
               (c>=0x400 && c<=0x42f))) return false;
    *cp=c;
    return true;
}
static u32 name_in(struct kfr_store *s,const kwin_vm *vm,u64 at,u32 limit,u32 *len) {
    if (!at) { *len=0; return 0; }
    if (at>=KWIN_VM_END) return ACCESS;
    for (u32 i=0;i<=limit;i++) {
        u16 c;
        if (!kwin_vm_read(vm,&c,at+2*i,2)) return ACCESS;
        if (!c) { *len=i; return 0; }
        if (!canonical(&c)) return NOT_SUPPORTED;
        s->name[i]=c;
    }
    return RANGE;
}
static bool equal_name(const struct segment *n,const u16 *p,u32 len) {
    return len==n->length && !memcmp(n->units,p,len*2);
}
static void save_name(struct segment *n,const u16 *p,u32 len) {
    n->length=(u16)len;
    if (len) memcpy(n->units,p,len*2);
}
/* Build missing suffix in unused slots, commit key count only on success.
 * No writable path leads from a machine root to the private HKCU hive. */
static u32 walk(struct kfr_store *s,const kwin_vm *vm,u64 at,u32 *key,
                bool create,bool can_create,u32 *next) {
    u32 length=0,status=name_in(s,vm,at,PATH,&length);
    if (status) return status;
    u32 limit=s->keys;
    for (u32 pos=0;pos<length;) {
        u32 start=pos;
        while (pos<length && s->name[pos]!='\\') ++pos;
        u32 n=pos-start;
        if (!n) return BAD_NAME;
        if (n>SEGMENT || s->key[*key].depth>=DEPTH) return RANGE;
        const u16 *part=s->name+start;
#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
        /* The HKU path retains the parent's read-only access mask. Only
         * HKCU and handles with explicit SET access permit value changes. */
        if (*key==HKU && equal_name(&s->key[HKCU].name,part,n)) {
            *key=HKCU;
            ++pos;
            continue;
        }
#endif
        u32 i=ROOTS;
        for (;i<limit;i++) {
            if (s->key[i].parent==*key && equal_name(&s->key[i].name,part,n)) break;
        }
        if (i==limit) {
            if (!create) return MISSING;
            if (!can_create) return DENIED;
            if (limit==KEYS) return MEMORY;
            struct key *e=s->key+limit++;
            e->depth=s->key[*key].depth+1;
            e->parent=*key;
            save_name(&e->name,part,n);
        }
        *key=i;
        ++pos;
    }
    *next=limit;
    return 0;
}
static u32 open_key(struct kfr_store *s,kwin_vm *vm,const u64 *a,bool create) {
    u64 parent=a[0],sub=a[1],out=create?a[7]:a[4],disposition=create?a[8]:0;
    u32 want=(u32)(create?a[5]:a[3]),key,rights;
    u32 status=lookup_handle(s,parent,&key,&rights);
    if (status) return status;
    if (!out || (create && !sub) || (u32)a[2] || intersects(out,8,disposition,4)) return BAD_ARG;
    if (create && ((u32)a[4]>1 || a[6])) return NOT_SUPPORTED;
    if ((want&VIEW64) && (want&VIEW32)) return BAD_ARG;
    if (want&VIEW32) return NOT_SUPPORTED;
    want&=~(u32)VIEW64;
    if (want&UINT32_C(0x80000000)) want=(want&~UINT32_C(0x80000000))|READ_RIGHTS;
    if (want&UINT32_C(0x40000000)) want=(want&~UINT32_C(0x40000000))|WRITE_RIGHTS;
    if (want&UINT32_C(0x20000000)) want=(want&~UINT32_C(0x20000000))|READ_RIGHTS;
    if (want&UINT32_C(0x10000000)) want=(want&~UINT32_C(0x10000000))|ALL_RIGHTS;
    if (want&~(u32)ALL_RIGHTS) return NOT_SUPPORTED;
    if (!kwin_vm_check(vm,out,8,KWIN_VM_W) ||
        (disposition && !kwin_vm_check(vm,disposition,4,KWIN_VM_W))) return ACCESS;
    u32 limit=0;
    status=walk(s,vm,sub,&key,create,!!(rights&CREATE),&limit);
    if (status) return status;
    if (want&~rights) return DENIED;
    if (!create && predefined(parent) && key==parent-ROOT)
        return kwin_vm_write(vm,out,&parent,8)?0:ACCESS;
    struct handle *e=slot(s,0);
    if (!e || s->serial>=0x3fffff) return MEMORY;
    u64 token=TAG+4*(s->serial+1);
    u32 result=limit>s->keys?1u:2u;
    if (!kwin_vm_write(vm,out,&token,8) ||
        (disposition && !kwin_vm_write(vm,disposition,&result,4))) return ACCESS;
    *e=(struct handle){token,key,want};
    ++s->serial;
    s->keys=limit;
    return 0;
}
static struct value *find_value(struct kfr_store *s,u32 key,u32 len) {
    for (u32 i=0;i<s->values;i++)
        if (s->value[i].key==key && equal_name(&s->value[i].name,s->name,len))
            return s->value+i;
    return NULL;
}
static u32 type_bit(u32 type) {
    switch (type) {
    case T_NONE: return 1;
    case T_SZ: return 2;
    case T_EXPAND: return 4;
    case T_BINARY: return 8;
    case T_DWORD: return 16;
    case T_MULTI: return 32;
    case T_QWORD: return 64;
    default: return 0;
    }
}
static u32 set_value(struct kfr_store *s,const kwin_vm *vm,const u64 *a) {
    u32 key,rights,name_len=0,type=(u32)a[3],n=(u32)a[5];
    u32 status=lookup_handle(s,a[0],&key,&rights);
    if (status) return status;
    if (!(rights&SET)) return DENIED;
    if ((u32)a[2] || (n && !a[4])) return BAD_ARG;
    if (!type_bit(type)) return NOT_SUPPORTED;
    bool text=type==T_SZ || type==T_EXPAND || type==T_MULTI;
    if ((text && (n&1)) || (type==T_DWORD && n!=4) || (type==T_QWORD && n!=8))
        return BAD_DATA;
    if (n>ONE_VALUE) return MORE;
    status=name_in(s,vm,a[1],SEGMENT,&name_len);
    if (status) return status;
    struct value *target=find_value(s,key,name_len);
    if (!target && s->values==VALUES) return MEMORY;
    u32 total=s->bytes-(target?target->size:0)+n;
    if (total>BANK_LIMIT) return MEMORY;
    /* Reserve two spare wide terminators without changing raw query size. */
    void *copy=kmalloc_try(n+4);
    if (!copy) return MEMORY;
    if (n && !kwin_vm_read(vm,copy,a[4],n)) { kfree(copy); return ACCESS; }
    memset((u8 *)copy+n,0,4);
    if (!target) {
        target=s->value+s->values++;
        target->key=key;
        save_name(&target->name,s->name,name_len);
    } else kfree(target->bytes);
    target->type=type;
    target->size=n;
    target->bytes=copy;
    s->bytes=total;
    return 0;
}
/* One-pass expansion against the existing private, mutable wide environment.
 * Empty or unknown names are literal. Substitutions are not re-interpreted. */
static bool can_expand(const u16 *name,u32 n) {
    if (!n || n>KWIN_PROFILE_KEY) return false;
    for (u32 j=0;j<n;j++)
        if (name[j]<32 || name[j]>126 || name[j]=='=') return false;
    return true;
}
static u32 expand(const struct kwin_profile *profile,const struct kwin_process *p,
                  const u16 *in,u32 units,u16 *out,u32 *size) {
    u32 count=0,len=0;
    while (len<units && in[len]) len++;
    for (u32 i=0;i<len;) {
        const u16 *src=in+i;
        u32 start=i++,take=1;
        if (in[start]=='%') {
            u32 end=i;
            while (end<len && in[end]!='%') end++;
            if (end<len) {
                const u16 *value=NULL;
                u32 amount=0;
                if (can_expand(in+i,end-i) &&
                    !kwin_profile_lookup_private(profile,p,in+i,end-i,&value,&amount)) return BAD_DATA;
                i=end+1;
                if (value) { src=value; take=amount; }
                else take=i-start;
            } else { take=len-start; i=len; }
        }
        if (take>ONE_VALUE/2-1-count) return RANGE;
        memcpy(out+count,src,2*take);
        count+=take;
    }
    out[count++]=0;
    *size=2*count;
    return 0;
}
struct output { u64 type,data,size; u32 capacity; };
static u32 read_value(struct kfr_store *s,struct kwin_process *p,
                      const struct kwin_profile *profile,const u64 *a,
                      bool get,const struct output *out) {
    u32 key,rights,n=0,flags=get?(u32)a[3]:0;
    u32 status=lookup_handle(s,a[0],&key,&rights);
    if (status) return status;
    if (!(rights&QUERY)) return DENIED;
    if (!get && a[2]) return BAD_ARG;
    u32 filter=flags&FILTER_ALL;
    if ((flags&~(u32)(FILTER_ALL|GET64|GET32|NO_EXPAND|ZERO_FAIL)) ||
        (filter!=FILTER_ALL && filter>127) ||
        ((flags&GET64) && (flags&GET32)) ||
        (filter==4 && !(flags&NO_EXPAND))) return BAD_ARG;
    if ((flags&GET32) && a[1]) return NOT_SUPPORTED;
    if (get && a[1]) {
        u32 limit=0;
        status=walk(s,p->vm,a[1],&key,false,false,&limit);
        if (status) return status;
    }
    status=name_in(s,p->vm,get?a[2]:a[1],SEGMENT,&n);
    if (status) return status;
    struct value *v=find_value(s,key,n);
    if (!v) return MISSING;
    u32 type=v->type,size=v->size;
    const void *data=v->bytes;
    u16 *expanded=NULL;
    if (get && type==T_EXPAND && !(flags&NO_EXPAND)) {
        expanded=kmalloc_try(ONE_VALUE);
        if (!expanded) return MEMORY;
        status=expand(profile,p,v->bytes,v->size/2,expanded,&size);
        type=T_SZ;
        data=expanded;
    } else if (get && (type==T_SZ || type==T_MULTI || type==T_EXPAND)) {
        const u16 *str=data;
        u32 count=size/2;
        if (!count || str[count-1]) ++count;
        if (type==T_MULTI && (count<2 || str[count-2])) ++count;
        size=2*count;
    }
    if (!status && filter && !(filter&type_bit(type))) status=UNSUPPORTED_TYPE;
    if (!status && type==T_BINARY &&
        ((filter==FILTER_DWORD && size!=4) || (filter==FILTER_QWORD && size!=8)))
        status=MISMATCH;
    if (!status && out->data && out->capacity<size) status=MORE;
    if (!status && out->data && size && !kwin_vm_check(p->vm,out->data,size,KWIN_VM_W))
        status=ACCESS;
    if (!status || status==MORE) {
        if ((out->type && !kwin_vm_write(p->vm,out->type,&type,4)) ||
            (out->size && !kwin_vm_write(p->vm,out->size,&size,4)) ||
            (!status && out->data && size && !kwin_vm_write(p->vm,out->data,data,size)))
            status=ACCESS;
    }
    if (expanded) kfree(expanded);
    return status;
}
static u32 query(struct kfr_store *s,struct kwin_process *p,const struct kwin_profile *profile,
                 const u64 *a,bool get) {
    u32 at=get?4u:3u;
    struct output out={a[at],a[at+1],a[at+2],0};
    if (out.data && !out.size) return BAD_ARG;
    if ((out.type && !kwin_vm_check(p->vm,out.type,4,KWIN_VM_W)) ||
        (out.size && !kwin_vm_check(p->vm,out.size,4,KWIN_VM_W)) ||
        (out.data && !kwin_vm_read(p->vm,&out.capacity,out.size,4))) return ACCESS;
    if (intersects(out.type,4,out.size,4) || intersects(out.type,4,out.data,out.capacity) ||
        intersects(out.size,4,out.data,out.capacity)) return BAD_ARG;
    bool zero=get && ((u32)a[3]&ZERO_FAIL) && out.data && out.capacity;
    if (zero && out.capacity>ONE_VALUE+4) return RANGE;
    if (zero && !kwin_vm_check(p->vm,out.data,out.capacity,KWIN_VM_W)) return ACCESS;
    u32 status=read_value(s,p,profile,a,get,&out);
    if (status && zero) {
        static const u8 empty[256]={0};
        for (u32 i=0;i<out.capacity;i+=sizeof empty) {
            u32 take=MIN((u32)sizeof empty,out.capacity-i);
            if (!kwin_vm_write(p->vm,out.data+i,empty,take)) return ACCESS;
        }
    }
    return status;
}
static bool acquire(struct kwin_ff_registry *s) {
    if (s->store) return true;
    s->store=kmalloc_try(sizeof *s->store);
    if (!s->store) return false;
    memset(s->store,0,sizeof *s->store);
    s->store->keys=ROOTS;
#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
    s->store->key[HKCU].parent=HKU;
    save_name(&s->store->key[HKCU].name,current_sid,ARRAY_LEN(current_sid)-1);
#endif
    return true;
}
bool kwin_ff_registry_call(struct kwin_ff_registry *s,struct kwin_process *p,
                           const struct kwin_profile *profile,struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(exports,ARRAY_LEN(exports),r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    /* Lazy storage keeps the pre-entry path free of registry allocations. */
    if (!s->store) {
        if (e->op==KFREG_RegCloseKey) { r->rax=predefined(a[0])?0:BAD_HANDLE; return true; }
        if (!acquire(s)) { r->rax=MEMORY; return true; }
    }
    /* Registry exports return LSTATUS directly; never replace TEB LastError. */
    switch (e->op) {
    case KFREG_RegCloseKey: r->rax=close_key(s->store,a[0]); break;
    case KFREG_RegOpenKeyExW: r->rax=open_key(s->store,p->vm,a,false); break;
    case KFREG_RegCreateKeyExW: r->rax=open_key(s->store,p->vm,a,true); break;
    case KFREG_RegSetValueExW: r->rax=set_value(s->store,p->vm,a); break;
    case KFREG_RegQueryValueExW: r->rax=query(s->store,p,profile,a,false); break;
    case KFREG_RegGetValueW: r->rax=query(s->store,p,profile,a,true); break;
    default: return false;
    }
    return true;
}

#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
static const struct kcrt_contract late[]={
    {"RegDeleteValueW","advapi32.dll",KFREG_RegDeleteValueW,2},
    {"RegDisablePredefinedCache","advapi32.dll",KFREG_RegDisablePredefinedCache,0}
};
u64 kwin_ff_registry_late_import(const struct kwin_ff_registry *s,const char *dll,
                                 const char *name,u16 ordinal) {
    return s?kcrt_import(late,ARRAY_LEN(late),s->owner,dll,name,ordinal):0;
}
static u32 delete_value(struct kfr_store *s,const kwin_vm *vm,const u64 *a) {
    u32 key,rights,n=0;
    u32 status=lookup_handle(s,a[0],&key,&rights);
    if (status) return status;
    if (!(rights&SET)) return DENIED;
    status=name_in(s,vm,a[1],SEGMENT,&n);
    if (status) return status;
    struct value *v=find_value(s,key,n);
    if (!v) return MISSING;
    /* No public references to a value slot: open handles name the key.
     * Move the tail into this hole and return both budgets in one step. */
    s->bytes-=v->size;
    kfree(v->bytes);
    struct value *tail=s->value+(--s->values);
    if (v!=tail) *v=*tail;
    memset(tail,0,sizeof *tail);
    return 0;
}
bool kwin_ff_registry_late_call(struct kwin_ff_registry *s,struct kwin_process *p,
                                struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(late,ARRAY_LEN(late),r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    if (!acquire(s)) { r->rax=MEMORY; return true; }
    switch (e->op) {
    case KFREG_RegDeleteValueW:
        r->rax=delete_value(s->store,p->vm,a);
        return true;
    case KFREG_RegDisablePredefinedCache:
        s->store->uncached=true;
        memset(&s->store->current,0,sizeof s->store->current);
        r->rax=0;
        return true;
    default:
        return false;
    }
}
#endif
