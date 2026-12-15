/* Win64 launch identity and SID/ACL/absolute SECURITY_DESCRIPTOR bytes.
 * See Microsoft securitybaseapi.h, processthreadsapi.h and winnt.h.
 * The broker's issuer is the KamenOS launch supervisor, never the host.
 * No security descriptor created here changes access to ANY resource. */
#include "kwin_ff_token.h"

enum { BAD_PARAM=87, UNSUPPORTED=50, SHORT=122, NO_ACCESS=998, BAD_REVISION=1305,
       BAD_ACL=1336, BAD_SID=1337, BAD_SD=1338, FULL=1344, BAD_FORMAT=1361,
       OWNER_DEF=1, GROUP_DEF=2, DACL_SET=4, DACL_DEF=8, SELF_RELATIVE=0x8000 };
#define SEC "api-ms-win-security-base-l1-1-0.dll"
#define PROC "api-ms-win-core-processthreads-l1-1-0.dll"
static const struct route { const char *dll,*name; u32 op,count; } routes[]={
    {PROC,"OpenProcessToken",KFT_OpenProcessToken,3},
    {SEC,"GetTokenInformation",KFT_GetTokenInformation,5},
    {SEC,"CreateWellKnownSid",KFT_CreateWellKnownSid,4},
    {SEC,"InitializeAcl",KFT_InitializeAcl,3},
    {SEC,"AddAccessAllowedAce",KFT_AddAccessAllowedAce,4},
    {SEC,"InitializeSecurityDescriptor",KFT_InitializeSecurityDescriptor,2},
    {SEC,"SetSecurityDescriptorDacl",KFT_SetSecurityDescriptorDacl,4},
    {SEC,"SetSecurityDescriptorOwner",KFT_SetSecurityDescriptorOwner,3},
    {SEC,"SetSecurityDescriptorGroup",KFT_SetSecurityDescriptorGroup,3}
};
static const struct route *find_op(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(routes);++j) if (op==routes[j].op) return routes+j;
    return NULL;
}
bool kwin_ff_token_op(u64 op) { return find_op(op)!=NULL; }
static bool live(const struct kwin_ff_token *s) {
    return s && s->owner && s->handles && s->handles->owner==s->owner;
}
bool kwin_ff_token_enable(struct kwin_ff_token *s,struct kwin_ff_handles *h) {
    if (!s || s->owner || !h || !h->owner || kwin_vm_cr3(h->owner)) return false;
    for (u32 i=0;i<ARRAY_LEN(routes);++i) {
        const u32 op=routes[i].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || find_op(op)!=routes+i ||
            !kwin_vm_check(h->owner,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(h->owner,va,sizeof buf,KWIN_VM_W) ||
            !kwin_vm_read(h->owner,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    *s=(struct kwin_ff_token){h->owner,h};
    return true;
}
u64 kwin_ff_token_import(const struct kwin_ff_token *s,const char *dll,const char *name,u16 ordinal) {
    if (!live(s) || ordinal || !name || !dll) return 0;
    for (u32 i=0;i<ARRAY_LEN(routes);++i)
        if (!strcmp(dll,routes[i].dll) && !strcmp(name,routes[i].name))
            return kwin_invoke_address(routes[i].op);
    return 0;
}

struct sid { u8 revision,count,authority[6]; u32 rid[15]; };
struct acl { u8 revision,pad; u16 bytes,count,reserved; };
struct ace { u8 type,flags; u16 bytes; u32 mask; struct sid sid; };
struct absolute_sd { u8 revision,sbz; u16 control; u32 pad; u64 owner,group,sacl,dacl; };
_Static_assert(sizeof(struct sid)==68 && sizeof(struct acl)==8 &&
               sizeof(struct absolute_sd)==40 && sizeof(struct ace)==76,"Win64 security layouts");
static u32 sid_size(const struct sid *s) { return 8u+4u*s->count; }
static struct sid principal(void) {
    /* Local guest profile's unprivileged user, fixed within this issuer.
     * This is a separate private SID namespace, not a local machine SID. */
    return (struct sid){1,5,{0,0,0,0,0,5},{21,0x4b616d65,0x6e4f5301,1,1001}};
}
static struct sid users(void) {
    return (struct sid){1,2,{0,0,0,0,0,5},{32,545}};
}
static bool well_known(u32 kind,struct sid *out) {
    switch (kind) {
    case 1: *out=(struct sid){1,1,{0,0,0,0,0,1},{0}}; break; /* Everyone */
    case 22: *out=(struct sid){1,1,{0,0,0,0,0,5},{18}}; break;
    case 26: *out=(struct sid){1,2,{0,0,0,0,0,5},{32,544}}; break;
    case 27: *out=users(); break;
    case 84: *out=(struct sid){1,2,{0,0,0,0,0,15},{2,1}}; break;
    default: return false;
    }
    return true;
}
static u32 read_sid(const kwin_vm *vm,u64 addr,struct sid *out) {
    if (!kwin_vm_read(vm,out,addr,8)) return NO_ACCESS;
    if (out->revision!=1 || out->count>15) return BAD_SID;
    if (!kwin_vm_read(vm,out,addr,sid_size(out))) return NO_ACCESS;
    return 0;
}
/* Preflight all output ranges, including aliases into pagefile sections.
 * Failure due to a short buffer publishes only the required byte length. */
static u32 publish(kwin_vm *vm,u64 dest,u32 cap,u64 len,const void *data,u32 need) {
    if (!kwin_vm_check(vm,len,4,KWIN_VM_W)) return NO_ACCESS;
    if (dest && cap>=need && !kwin_vm_check(vm,dest,need,KWIN_VM_W)) return NO_ACCESS;
    if (dest && cap && kwin_vm_overlap(vm,dest,cap<need?cap:need,len,4)) return BAD_PARAM;
    if (!kwin_vm_write(vm,len,&need,4)) return NO_ACCESS;
    if (cap<need) return SHORT;
    return kwin_vm_write(vm,dest,data,need)?0:NO_ACCESS;
}
static u32 create_sid(kwin_vm *vm,const u64 *a) {
    struct sid sid;
    if (a[1] || !well_known((u32)a[0],&sid)) return UNSUPPORTED;
    u32 cap;
    if (!kwin_vm_read(vm,&cap,a[3],4)) return NO_ACCESS;
    return publish(vm,a[2],cap,a[3],&sid,sid_size(&sid));
}
static u32 info(struct kwin_ff_token *s,u32 pid,const u64 *a) {
    u32 error=kwin_ffh_token_query(s->handles,a[0],pid);
    if (error) return error;
    const u32 cls=(u32)a[1];
    u8 output[104]={0};
    u32 bytes;
    switch (cls) {
    case 1: /* TokenUser */ case 4: /* TokenOwner */ case 5: { /* TokenPrimaryGroup */
        struct sid sid=cls==5?users():principal();
        const u32 offset=cls==1?16u:8u;
        const u64 address=a[2]+offset;
        memcpy(output,&address,8);
        memcpy(output+offset,&sid,sid_size(&sid));
        bytes=offset+sid_size(&sid);
        break;
    }
    case 2: { /* TokenGroups: Everyone and Users, enabled and mandatory */
        struct sid world={0},group=users();
        if (!well_known(1,&world)) return BAD_SID;
        u32 count=2,flags=7;
        u64 first=a[2]+40u,second=a[2]+56u;
        memcpy(output,&count,4);
        memcpy(output+8,&first,8); memcpy(output+16,&flags,4);
        memcpy(output+24,&second,8); memcpy(output+32,&flags,4);
        memcpy(output+40,&world,sid_size(&world));
        memcpy(output+56,&group,sid_size(&group));
        bytes=56u+sid_size(&group);
        break;
    }
    case 3: /* TokenPrivileges: no privileges */
    case 20: /* TokenElevation */
    case 29: /* TokenIsAppContainer */ bytes=4; break;
    case 8: /* TokenType: primary */
    case 18: /* TokenElevationType: default */ output[0]=1; bytes=4; break;
    case 31: /* TokenAppContainerSid: no AppContainer */ bytes=8; break;
    default: return UNSUPPORTED;
    }
    return publish(s->owner,a[2],(u32)a[3],a[4],output,bytes);
}
static u32 init_acl(kwin_vm *vm,const u64 *a) {
    const u32 size=(u32)a[1],rev=(u32)a[2];
    if (rev!=2 && rev!=4) return BAD_REVISION;
    if (size<8 || size>UINT16_MAX || (size&3) || (a[0]&3)) return BAD_PARAM;
    const struct acl acl={.revision=(u8)rev,.bytes=(u16)size};
    if (!kwin_vm_check(vm,a[0],size,KWIN_VM_R|KWIN_VM_W) ||
        !kwin_vm_write(vm,a[0],&acl,sizeof acl)) return NO_ACCESS;
    return 0;
}
static u32 inspect_acl(const kwin_vm *vm,u64 addr,struct acl *acl,u32 *used) {
    if (!kwin_vm_read(vm,acl,addr,8)) return NO_ACCESS;
    if ((addr&3) || (acl->revision!=2 && acl->revision!=4) || acl->bytes<8 ||
        (acl->bytes&3) || acl->pad || acl->reserved) return BAD_ACL;
    if (!kwin_vm_check(vm,addr,acl->bytes,KWIN_VM_R)) return NO_ACCESS;
    u32 offset=8;
    for (u32 i=0;i<acl->count;i++) {
        struct ace item={0};
        if (offset+16u>acl->bytes || !kwin_vm_read(vm,&item,addr+offset,8)) return BAD_ACL;
        if (item.type || item.bytes<16 || (item.bytes&3) || offset+item.bytes>acl->bytes ||
            read_sid(vm,addr+offset+8,&item.sid) || item.bytes!=8u+sid_size(&item.sid))
            return BAD_ACL;
        offset+=item.bytes;
    }
    *used=offset;
    return 0;
}
static u32 add_ace(kwin_vm *vm,const u64 *a) {
    struct acl acl;
    u32 used;
    u32 e=inspect_acl(vm,a[0],&acl,&used);
    if (e) return e;
    if ((u32)a[1]!=2 && (u32)a[1]!=4) return BAD_REVISION;
    struct ace entry={.mask=(u32)a[2]};
    e=read_sid(vm,a[3],&entry.sid);
    if (e) return e;
    entry.bytes=(u16)(8u+sid_size(&entry.sid));
    if (used+entry.bytes>acl.bytes || acl.count==UINT16_MAX) return FULL;
    if (!kwin_vm_check(vm,a[0],acl.bytes,KWIN_VM_W)) return NO_ACCESS;
    if (kwin_vm_overlap(vm,a[0],acl.bytes,a[3],sid_size(&entry.sid))) return BAD_PARAM;
    if ((u32)a[1]>acl.revision) acl.revision=(u8)a[1];
    ++acl.count;
    if (!kwin_vm_write(vm,a[0]+used,&entry,entry.bytes) ||
        !kwin_vm_write(vm,a[0],&acl,8)) return NO_ACCESS;
    return 0;
}
static u32 descriptor(kwin_vm *vm,u32 op,const u64 *a) {
    struct absolute_sd sd={.revision=1};
    if (!kwin_vm_check(vm,a[0],sizeof sd,KWIN_VM_R|KWIN_VM_W)) return NO_ACCESS;
    if (op==KFT_InitializeSecurityDescriptor) {
        if ((u32)a[1]!=1) return BAD_REVISION;
    } else {
        if (!kwin_vm_read(vm,&sd,a[0],sizeof sd)) return NO_ACCESS;
        if (sd.revision!=1) return BAD_SD;
        if (sd.control&SELF_RELATIVE) return BAD_FORMAT;
        if (op==KFT_SetSecurityDescriptorDacl) {
            sd.control=(u16)(sd.control&~(DACL_SET|DACL_DEF));
            if ((u32)a[1]) {
                if (!a[2]) return UNSUPPORTED; /* no null grants */
                struct acl acl;
                u32 used,e=inspect_acl(vm,a[2],&acl,&used);
                if (e) return e;
                if (kwin_vm_overlap(vm,a[0],sizeof sd,a[2],acl.bytes)) return BAD_PARAM;
                sd.control|=DACL_SET;
                if ((u32)a[3]) sd.control|=DACL_DEF;
                sd.dacl=a[2];
            } else sd.dacl=0;
        } else {
            if (a[1]) {
                struct sid sid;
                u32 e=read_sid(vm,a[1],&sid);
                if (e) return e;
                if (kwin_vm_overlap(vm,a[0],sizeof sd,a[1],sid_size(&sid))) return BAD_PARAM;
            }
            const bool owner=op==KFT_SetSecurityDescriptorOwner;
            const u16 mask=(u16)(owner?OWNER_DEF:GROUP_DEF);
            sd.control=(u16)(sd.control&~mask);
            if ((u32)a[2]) sd.control|=mask;
            if (owner) sd.owner=a[1]; else sd.group=a[1];
        }
    }
    return kwin_vm_write(vm,a[0],&sd,sizeof sd)?0:NO_ACCESS;
}
bool kwin_ff_token_call(struct kwin_ff_token *s,struct kwin_process *p,struct regs *r) {
    if (!live(s) || !p || p->vm!=s->owner || !p->pid || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct route *fn=find_op(r->rax);
    u64 a[12];
    if (!fn || !kwin_invoke_args(p->vm,r,fn->count,a)) return false;
    u32 error;
    switch (fn->op) {
    case KFT_OpenProcessToken:
        error=kwin_ffh_token_open(s->handles,a[0],p->pid,(u32)a[1],a[2]);
        break;
    case KFT_GetTokenInformation: error=info(s,p->pid,a); break;
    case KFT_CreateWellKnownSid: error=create_sid(s->owner,a); break;
    case KFT_InitializeAcl: error=init_acl(s->owner,a); break;
    case KFT_AddAccessAllowedAce: error=add_ace(s->owner,a); break;
    default: error=descriptor(s->owner,fn->op,a); break;
    }
    r->rax=!error;
    return !error || kwin_process_write_error(p,error);
}
