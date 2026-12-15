/* Local DOS and simple relative path editing for Firefox's
 * GetMSVCP140VersionInfo. This is not a loader, path resolver, canonicalizer
 * for device paths, or a mechanism granting access to the resulting names. */
#include "kwin_ff_paths.h"

#define ENTRY(name,id,count) {#name,id,count},
static const struct operation { const char *name; u32 id,argc; } operations[]={
    KWIN_FF_PATH_APIS(ENTRY)
};
#undef ENTRY
enum { LIMIT=260 };
enum read_status { READ_OK, READ_FAULT, OVER_LIMIT };

static const struct operation *find(u64 id) {
    for (unsigned j=0;j<ARRAY_LEN(operations);j++)
        if (id==operations[j].id) return operations+j;
    return NULL;
}
bool kwin_ff_paths_op(u64 op) { return find(op)!=NULL; }
bool kwin_ff_paths_enable(struct kwin_ff_paths *s,const kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    for (unsigned i=0;i<ARRAY_LEN(operations);i++) {
        const u32 id=operations[i].id;
        const u64 va=kwin_invoke_address(id);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)id,(u8)(id>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) || !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    s->owner=vm;
    return true;
}
u64 kwin_ff_paths_import(const struct kwin_ff_paths *s,const char *dll,
                         const char *name,u16 ordinal) {
    if (!s || !s->owner || !name || !dll || ordinal || strcmp(dll,"shlwapi.dll")) return 0;
    for (unsigned j=0;j<ARRAY_LEN(operations);j++)
        if (!strcmp(operations[j].name,name)) return kwin_invoke_address(operations[j].id);
    return 0;
}
static enum read_status read_path(const kwin_vm *vm,u64 addr,u16 *text,unsigned *length) {
    for (unsigned i=0;i<LIMIT;i++) {
        if (addr>=KWIN_VM_END || !kwin_vm_read(vm,&text[i],addr,2)) return READ_FAULT;
        if (!text[i]) { *length=i; return READ_OK; }
        addr+=2;
    }
    return OVER_LIMIT;
}
static bool drive(u16 c) { return (c>='a' && c<='z') || (c>='A' && c<='Z'); }
/* Recognize local absolute paths, root-relative paths, or ordinary components.
 * Reject forms needing other Win32 namespace/canonicalization rules rather
 * than producing a misleading, partially normalized path. Preserve case,
 * spaces, and all well-formed UTF-16 (including supplementary characters). */
static bool valid(const u16 *text,unsigned length,bool suffix,unsigned *root) {
    unsigned base=0;
    if (length>=2 && text[1]==':') {
        if (suffix || !drive(text[0]) || length<3 || text[2]!='\\') return false;
        base=3;
    } else if (length && text[0]=='\\') base=1;
    unsigned start=base;
    for (unsigned i=base;i<=length;i++) {
        const u16 c=text[i];
        if (!c || c=='\\') {
            if (i==start && c) return false; /* includes UNC/device prefixes */
            if ((i-start==1 && text[start]=='.') ||
                (i-start==2 && text[start]=='.' && text[start+1]=='.')) return false;
            start=i+1;
        } else if (c<32 || c=='/' || c==':' || c=='"' || c=='*' ||
                   c=='?' || c=='<' || c=='>' || c=='|') return false;
        else if (c>=0xd800 && c<=0xdbff) {
            if (++i>=length || text[i]<0xdc00 || text[i]>0xdfff) return false;
        } else if (c>=0xdc00 && c<=0xdfff) return false;
    }
    *root=base;
    return true;
}
static bool write_zero(kwin_vm *vm,u64 dst) {
    const u16 zero=0;
    return kwin_vm_write(vm,dst,&zero,sizeof zero);
}
static bool remove_leaf(kwin_vm *vm,u64 dst,const u16 *path,unsigned count,unsigned root) {
    if (count<=root) return false;
    unsigned cut=count;
    while (cut>root && path[cut-1]!='\\') cut--;
    if (cut>root) cut--;
    return write_zero(vm,dst+cut*2);
}
static bool transform(kwin_vm *vm,const u64 *a,bool append) {
    u16 path[LIMIT],extra[LIMIT];
    unsigned count=0,more=0,base=0,skip=0;
    enum read_status st=read_path(vm,a[0],path,&count);
    if (st==READ_FAULT) return false;
    if (st==OVER_LIMIT) {
        if (append && a[1]) (void)write_zero(vm,a[0]);
        return false;
    }
    if (!valid(path,count,false,&base)) return false;
    if (!append) return remove_leaf(vm,a[0],path,count,base);
    /* Capture both input strings before any successful in-place update.
     * A suffix may point into the caller's own destination. */
    st=read_path(vm,a[1],extra,&more);
    if (st==READ_FAULT) return false;
    if (st==OVER_LIMIT) { (void)write_zero(vm,a[0]); return false; }
    if (!valid(extra,more,true,&skip)) return false;
    const unsigned size=more-skip;
    bool separator=count && size && path[count-1]!='\\';
    if (count+size+(unsigned)separator>=LIMIT) {
        (void)write_zero(vm,a[0]); /* PathAppend overflow clears pszPath */
        return false;
    }
    if (separator || (!size && !count)) path[count++]='\\';
    for (unsigned j=skip;j<more;j++) path[count++]=extra[j];
    path[count]=0;
    return kwin_vm_write(vm,a[0],path,(count+1)*2);
}
/* PathMatchSpecW: compare the entire input, not a file on the system.
 * The Firefox installation is ASCII. Other well-formed UTF-16 literals
 * compare exactly; this is not a locale-specific Unicode casing service.
 * A question mark consumes one UTF-16 unit. The only remembered wildcard
 * is the latest star, avoiding recursive backtracking or unbounded work.
 * See https://learn.microsoft.com/windows/win32/api/shlwapi/nf-shlwapi-pathmatchspecw
 */
static u16 fold_unit(u16 c) { return c>='a' && c<='z' ? (u16)(c-32) : c; }
static bool well_formed(const u16 *s,unsigned n) {
    for (unsigned i=0;i<n;++i) {
        if (s[i]>=0xd800 && s[i]<=0xdbff) {
            if (++i==n || s[i]<0xdc00 || s[i]>0xdfff) return false;
        } else if (s[i]>=0xdc00 && s[i]<=0xdfff) return false;
    }
    return true;
}
static bool wildcard(const u16 *s,unsigned n,const u16 *pat,unsigned m) {
    if (m==3 && pat[0]=='*' && pat[1]=='.' && pat[2]=='*') return true;
    unsigned i=0,j=0,after_star=0,consumed=0;
    while (i<n) {
        if (j<m && pat[j]=='*') { after_star=++j; consumed=i; }
        else if (j<m && (pat[j]=='?' || fold_unit(s[i])==fold_unit(pat[j]))) { ++i; ++j; }
        else if (after_star && consumed<n) { i=++consumed; j=after_star; }
        else return false;
    }
    while (j<m && pat[j]=='*') ++j;
    return j==m;
}
static bool match_spec(const kwin_vm *vm,const u64 *a) {
    u16 name[LIMIT],pattern[LIMIT];
    unsigned n=0,m=0;
    if (read_path(vm,a[0],name,&n)!=READ_OK || read_path(vm,a[1],pattern,&m)!=READ_OK ||
        !well_formed(name,n) || !well_formed(pattern,m)) return false;
    unsigned first=0;
    while (first<m) {
        while (first<m && pattern[first]==' ') ++first;
        unsigned last=first;
        while (last<m && pattern[last]!=';') ++last;
        if (last>first && wildcard(name,n,pattern+first,last-first)) return true;
        first=last+1;
    }
    return false;
}

bool kwin_ff_paths_call(const struct kwin_ff_paths *s,struct kwin_process *p,struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct operation *op=find(r->rax);
    u64 a[12];
    if (!op || !kwin_invoke_args(p->vm,r,op->argc,a)) return false;
    r->rax=op->id==KFP_PathMatchSpecW ? match_spec(p->vm,a) :
            transform(p->vm,a,op->id==KFP_PathAppendW);
    /* SHLWAPI BOOL only. No TEB LastError changes, including failures. */
    return true;
}
