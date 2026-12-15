/* An intentionally narrow, allocation-free Win64 RT_VERSION reader.
 * Original file bytes never become executable or guest host pointers. */
#include "kwin_version.h"
enum {
    MISSING=2, INVALID_DATA=13, INVALID_PARAMETER=87, INSUFFICIENT=122,
    NO_ACCESS=998, BAD_RESOURCE=1812, NO_NAME=1814,
    MAX_INFO=4096, MAX_PATH_CHARS=96, FIXED_SIZE=52
};
static const struct { const char *name; u32 op,argc; } ops[]={
#define DEF(name,id,count) {#name,id,count},
    KWIN_VERSION_APIS(DEF)
#undef DEF
};
static u16 word(const u8 *p) { return (u16)(p[0] | p[1]<<8); }
static u32 dword(const u8 *p) { return (u32)word(p) | (u32)word(p+2)<<16; }
static bool span(u32 a,u32 n,u32 limit) { return a<=limit && n<=limit-a; }
static u32 align4(u32 n) { return (n+3u)&~3u; }
static unsigned fold(unsigned c) { return c>='A' && c<='Z'?c+32:c; }
static bool eq(const char *a,const char *b) {
    for (;*a && *b;a++,b++) if (fold((u8)*a)!=fold((u8)*b)) return false;
    return !*a && !*b;
}
static bool key_eq(const u8 *data,u32 start,u32 chars,const char *s) {
    for (u32 i=0;i<chars;i++)
        if (!s[i] || fold(word(data+start+2*i))!=fold((u8)s[i])) return false;
    return !s[chars];
}
/* Walk the bounded IMAGE_RESOURCE_DIRECTORY hierarchy, not section names.
 * Each sought integer ID must occur exactly once and on its expected level.
 * The pinned originals each have a single language table, en-US. */
static bool child(const u8 *r,u32 n,u32 off,u16 id,bool dir,u32 *next) {
    if ((off&3) || !span(off,16,n)) return false;
    u32 named=word(r+off+12),ids=word(r+off+14),total=named+ids;
    if (!ids || !span(off+16,total*8,n) || (off && total!=1)) return false;
    bool found=false;
    for (u32 i=named;i<total;i++) {
        const u8 *p=r+off+16+i*8;
        if (dword(p)!=id) continue;
        u32 value=dword(p+4);
        if (found || !!(value>>31)!=dir) return false;
        *next=value&0x7fffffffu;
        if ((*next&3) || *next<off+16+total*8 || !span(*next,16,n)) return false;
        found=true;
    }
    return found;
}
struct node { u32 end,key,chars,type,value,units,after; };
static bool node(const u8 *data,u32 at,u32 limit,struct node *b) {
    if ((at&3) || !span(at,8,limit)) return false;
    u32 len=word(data+at),units=word(data+at+2),type=word(data+at+4);
    if (type>1 || len<8 || !span(at,len,limit)) return false;
    u32 key=at+6,cur=key,end=at+len;
    while (span(cur,2,end) && word(data+cur)) cur+=2;
    if (cur==key || !span(cur,2,end)) return false;
    u32 value=align4(cur+2),bytes=type?2*units:units;
    if (!span(value,bytes,end)) return false;
    *b=(struct node){end,key,(cur-key)/2,type,value,units,value+bytes};
    return true;
}
static bool named(const u8 *data,const struct node *b,const char *key) {
    return key_eq(data,b->key,b->chars,key);
}
static bool container(const struct node *b) {
    return b->type==1 && !b->units && b->after<b->end;
}
static bool table_key(const u8 *data,u32 off,u32 *code) {
    u32 v=0;
    for (u32 i=0;i<8;i++) {
        unsigned c=fold(word(data+off+2*i));
        if (c>='0' && c<='9') c-='0';
        else if (c>='a' && c<='f') c=c-'a'+10;
        else return false;
        v=(v<<4)|c;
    }
    *code=v;
    return true;
}
static bool parse_strings(struct kwin_version_asset *f,const struct node *n) {
    const u8 *r=f->data;
    struct node table;
    if (!node(r,n->after,n->end,&table) || table.end!=n->end || !container(&table) ||
        table.chars!=8) return false;
    f->table=(u16)table.key;
    for (u32 i=table.after;i<table.end;) {
        struct node b;
        if (!node(r,i,table.end,&b) || !b.type || !b.units || b.after!=b.end ||
            b.chars>=MAX_PATH_CHARS || f->fields>=KVER_FIELDS || word(r+b.after-2)) return false;
        for (u32 j=0;j<b.chars;j++) {
            u16 c=word(r+b.key+j*2);
            if (c<32 || c>126 || c=='\\') return false;
        }
        for (u32 j=0;j+1<b.units;j++) if (!word(r+b.value+2*j)) return false;
        for (u32 j=0;j<f->fields;j++) {
            const struct kwin_version_value *e=&f->entry[j];
            if (e->chars!=b.chars) continue;
            u32 k=0;
            while (k<b.chars && fold(word(r+e->key+2*k))==fold(word(r+b.key+2*k))) k++;
            if (k==b.chars) return false;
        }
        f->entry[f->fields++]=(struct kwin_version_value){
            (u16)b.key,(u16)b.chars,(u16)b.value,(u16)b.units};
        i=align4(b.end);
    }
    return f->fields!=0;
}
static bool index_info(struct kwin_version_asset *f) {
    const u8 *r=f->data;
    struct node root;
    if (!node(r,0,f->bytes,&root) || root.end!=f->bytes || root.type ||
        !named(r,&root,"VS_VERSION_INFO") || root.units!=FIXED_SIZE ||
        dword(r+root.value)!=0xfeef04bdu || dword(r+root.value+4)!=0x10000) return false;
    f->root=(u16)root.value;
    for (u32 i=align4(root.after);i<root.end;) {
        struct node n;
        if (!node(r,i,root.end,&n) || !container(&n)) return false;
        if (named(r,&n,"StringFileInfo")) {
            if (f->table || !parse_strings(f,&n)) return false;
        } else if (named(r,&n,"VarFileInfo")) {
            struct node b;
            if (f->translation || !node(r,n.after,n.end,&b) || b.type || b.units!=4 ||
                !named(r,&b,"Translation") || b.after!=b.end || b.end!=n.end) return false;
            f->translation=(u16)b.value;
        } else return false;
        i=align4(n.end);
    }
    u32 code;
    return f->table && f->translation && table_key(r,f->table,&code) &&
           (code>>16)==word(r+f->translation) && (code&65535)==word(r+f->translation+2);
}
bool kwin_version_add(struct kwin_versions *v,unsigned slot,const struct kwin_pe_plan *p,
                      const u8 *file,size_t length) {
    if (!v || slot>=KVER_IMAGES || v->owner || v->file[slot].data || !p || !file ||
        length>UINT32_MAX || p->headers_size>length || p->headers_size<64 ||
        p->section_count>KWIN_PE_MAX_SECTIONS || !(p->directory_mask&4) ||
        !!(p->characteristics&0x2000u)!=!!slot) return false;
    u32 nt=dword(file+60);
    if (!span(nt,24+112+3*8,p->headers_size)) return false;
    const u8 *resource=file+nt+24+112+2*8;
    u32 rva=dword(resource),bytes=dword(resource+4);
    if (!rva || !bytes || !span(rva,bytes,p->image_size)) return false;
    const u8 *r=NULL;
    for (u32 i=0;i<p->section_count;i++) {
        const struct kwin_pe_section *s=&p->sections[i];
        if (s->flags!=KWIN_PE_R || s->rva>rva || !span(rva-s->rva,bytes,s->size) ||
            !span(rva-s->rva,bytes,s->file_size)) continue;
        if (r || !span(s->file_offset,s->file_size,(u32)length)) return false;
        r=file+s->file_offset+(rva-s->rva);
    }
    u32 type=0,id=0,raw=0;
    if (!r || !child(r,bytes,0,16,true,&type) || !child(r,bytes,type,1,true,&id) ||
        !child(r,bytes,id,1033,false,&raw)) return false;
    u32 addr=dword(r+raw),size=dword(r+raw+4);
    if (addr<rva || (addr&3) || addr-rva<raw+16 || size>MAX_INFO ||
        !span(addr-rva,size,bytes) || dword(r+raw+12)) return false;
    struct kwin_version_asset f={.data=r+(addr-rva),.bytes=(u16)size};
    if (!index_info(&f)) return false;
    v->file[slot]=f;
    return true;
}
bool kwin_version_enable(struct kwin_versions *v,kwin_vm *vm) {
    if (!v || v->owner || !v->file[0].data || !v->file[1].data || !vm || kwin_vm_cr3(vm)) return false;
    for (int i=0;i<ARRAY_LEN(ops);i++) {
        u32 op=ops[i].op;
        u64 va=kwin_invoke_address(op);
        const u8 expected[]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[sizeof expected];
        if (!va || !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) || !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    v->owner=vm;
    return true;
}
u64 kwin_version_import(const struct kwin_versions *v,const char *dll,const char *name,u16 ordinal) {
    if (!v || !v->owner || !dll || !name || ordinal) return 0;
    for (int i=0;i<ARRAY_LEN(ops);i++) {
        const char *contract=ops[i].op==KVER_VerQueryValueW?
            KWIN_VER_QUERY_CONTRACT:KWIN_VER_FILE_CONTRACT;
        if (eq(dll,contract) && !strcmp(ops[i].name,name)) return kwin_invoke_address(ops[i].op);
    }
    return 0;
}
static u32 guest_string(kwin_vm *vm,u64 p,char *buf) {
    if (!p) return INVALID_PARAMETER;
    for (unsigned i=0;i<MAX_PATH_CHARS;i++) {
        u16 c;
        if (p>=KWIN_VM_END || !kwin_vm_read(vm,&c,p,2)) return NO_ACCESS;
        if (c>126 || (c && c<32)) return MISSING;
        buf[i]=(char)c;
        if (!c) return i?0:INVALID_PARAMETER;
        p+=2;
    }
    return MISSING;
}
static u32 file_info(const struct kwin_versions *v,const u64 *a,bool size,u64 *result) {
    char path[MAX_PATH_CHARS];
    u32 error=guest_string(v->owner,a[0],path);
    if (size && a[1] && !kwin_vm_write(v->owner,a[1],&(u32){0},4)) return NO_ACCESS;
    if (error) return error;
    const struct kwin_version_asset *f;
    if (eq(path,"C:\\Mozilla\\firefox.exe")) f=&v->file[0];
    else if (eq(path,"C:\\Mozilla\\mozglue.dll")) f=&v->file[1];
    else return MISSING;
    if (size) { *result=f->bytes; return 0; }
    u32 n=(u32)a[2];
    if (!a[3]) return INVALID_PARAMETER;
    if (!n) return INSUFFICIENT;
    /* Microsoft documents truncation for an undersized destination. */
    if (!kwin_vm_write(v->owner,a[3],f->data,MIN(n,(u32)f->bytes))) return NO_ACCESS;
    *result=1;
    return 0;
}
static bool same(const struct kwin_version_asset *f,const kwin_vm *vm,u64 p) {
    u8 sample[128];
    if (!kwin_vm_check(vm,p,f->bytes,KWIN_VM_R)) return false;
    for (u32 i=0;i<f->bytes;i+=sizeof sample) {
        size_t n=MIN((size_t)(f->bytes-i),sizeof sample);
        if (!kwin_vm_read(vm,sample,p+i,n) || memcmp(sample,f->data+i,n)) return false;
    }
    return true;
}
static u32 query(const struct kwin_versions *v,const u64 *a,u64 *result) {
    u64 blob=a[0],where=a[2],length=a[3];
    if (!blob || !where || !length) return INVALID_PARAMETER;
    char path[MAX_PATH_CHARS];
    u32 err=guest_string(v->owner,a[1],path);
    if (err) return err==MISSING?NO_NAME:err;
    u16 n;
    if (!kwin_vm_read(v->owner,&n,blob,sizeof n)) return NO_ACCESS;
    /* Never trust lengths, offsets, or strings in the caller's copy. Match
     * the complete original, then return an offset INTO THE CALLER'S BLOCK. */
    const struct kwin_version_asset *f=NULL;
    for (unsigned i=0;i<KVER_IMAGES;i++)
        if (v->file[i].bytes==n && same(&v->file[i],v->owner,blob)) { f=&v->file[i]; break; }
    if (!f) return BAD_RESOURCE;
    u32 offset=0,units=0;
    if (eq(path,"\\")) { offset=f->root; units=FIXED_SIZE; }
    else if (eq(path,"\\VarFileInfo\\Translation")) { offset=f->translation; units=4; }
    else {
        const char prefix[]="\\StringFileInfo\\";
        size_t pos=sizeof prefix-1;
        if (strlen(path)<=pos+9 || path[pos+8]!='\\') return NO_NAME;
        path[pos+8]=0;
        if (!key_eq(f->data,f->table,8,path+pos)) return NO_NAME;
        path[pos]=0;
        if (!eq(path,prefix)) return NO_NAME;
        for (u32 j=0;j<f->fields;j++) {
            const struct kwin_version_value *e=&f->entry[j];
            if (key_eq(f->data,e->key,e->chars,path+pos+9)) { offset=e->value; units=e->units; break; }
        }
        if (!offset) return NO_NAME;
    }
    if (!kwin_vm_check(v->owner,where,8,KWIN_VM_W) ||
        !kwin_vm_check(v->owner,length,4,KWIN_VM_W)) return NO_ACCESS;
    /* Separate section views can address the same backing. The returned
     * pointer must refer to the unmodified, verified caller-owned bytes. */
    if (kwin_vm_overlap(v->owner,where,8,length,4) ||
        kwin_vm_overlap(v->owner,blob,n,where,8) ||
        kwin_vm_overlap(v->owner,blob,n,length,4)) return INVALID_PARAMETER;
    u64 pointer=blob+offset;
    if (!kwin_vm_write(v->owner,where,&pointer,8) ||
        !kwin_vm_write(v->owner,length,&units,4)) return INVALID_DATA;
    *result=1;
    return 0;
}
bool kwin_version_call(const struct kwin_versions *v,kwin_vm *vm,struct regs *r,u32 *error) {
    if (!v || !vm || v->owner!=vm || !kwin_vm_cr3(vm) || !r || (r->cs&3)!=3 || !error) return false;
    u32 argc=0;
    for (int i=0;i<ARRAY_LEN(ops);i++) if (ops[i].op==r->rax) argc=ops[i].argc;
    u64 args[12],out=0;
    if (!argc || !kwin_invoke_args(vm,r,argc,args)) return false;
    *error=r->rax==KVER_VerQueryValueW?query(v,args,&out):
           file_info(v,args,r->rax==KVER_GetFileVersionInfoSizeW,&out);
    r->rax=out;
    return true;
}

