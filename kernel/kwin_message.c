/* English guest diagnostics, not host resources. Do not pass guest strings
 * to a printf-family function or cast a guest va_list to a kernel pointer.
 * https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-formatmessagea */
#include "kwin_message.h"
#define HEAP_ID(name,id) MSG_##name=id,
enum { KWIN_MEMORY_APIS(HEAP_ID) };
#undef HEAP_ID
enum {
    WIDTH=0xff, ALLOC=0x100, IGNORE=0x200, STRING=0x400, MODULE=0x800,
    SYSTEM=0x1000, ARRAY=0x2000, OPTIONS=WIDTH|ALLOC|IGNORE|STRING|MODULE|SYSTEM|ARRAY,
    NOMEM=8, UNSUPPORTED=50, INVALID=87, SHORT=122, MORE_DATA=234, NO_WORK=235, MISSING=317,
    NO_ACCESS=998, BAD_FLAGS=1004, NO_LANGUAGE=1815,
    MAX_SOURCE=8192, MAX_OUTPUT=65536
};
bool kwin_message_op(u64 op) { return op==KWMSG_FormatMessageA; }
bool kwin_message_enable(struct kwin_message *s,kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    const u32 op=KWMSG_FormatMessageA;
    const u64 va=kwin_invoke_address(op);
    const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
    u8 bytes[KWIN_THUNK_LEN];
    if (!va || !kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_R|KWIN_VM_X) ||
        kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_W) ||
        !kwin_vm_read(vm,bytes,va,sizeof bytes) ||
        memcmp(bytes,expected,sizeof bytes)) return false;
    s->owner=vm;
    return true;
}
void kwin_message_release(struct kwin_message *s) { if (s) s->owner=NULL; }
u64 kwin_message_import(const struct kwin_message *s,const char *dll,const char *name,u16 ordinal) {
    if (!s || !s->owner || !dll || !name || ordinal || strcmp(name,"FormatMessageA") ||
        (strcmp(dll,"kernel32.dll") && strcmp(dll,KWIN_MESSAGE_LOCALIZATION))) return 0;
    return kwin_invoke_address(KWMSG_FormatMessageA);
}
/* KamenOS messages, indexed by the Win32 error codes the process profile
 * produces. An unmapped code is NOT an "unknown error" success. */
static const char *description(u32 id) {
    if ((id&0xffff0000u)==0x80070000u) id&=0xffffu;
    switch (id) {
    case 0: return "The operation completed successfully.";
    case 1: return "Incorrect function.";
    case 2: return "File not found.";
    case 3: return "Path not found.";
    case 5: return "Access is denied.";
    case 6: return "The handle is invalid.";
    case 8: return "Not enough memory.";
    case 13: return "Invalid data.";
    case 14: return "Out of memory.";
    case 15: return "Drive not found.";
    case 18: return "No more files.";
    case 21: return "Device not ready.";
    case 32: return "The file is already in use.";
    case 38: return "End of file.";
    case 50: return "This operation is not supported.";
    case 80: return "The file exists.";
    case 87: return "The parameter is incorrect.";
    case 109: return "Broken pipe.";
    case 112: return "Disk full.";
    case 120: return "This operation is not implemented.";
    case 122: return "Insufficient buffer space.";
    case 123: return "Invalid file or directory name.";
    case 126: return "Module not found.";
    case 127: return "Procedure not found.";
    case 145: return "The directory is not empty.";
    case 183: return "The destination already exists.";
    case 193: return "Invalid executable format.";
    case 206: return "File name too long.";
    case 234: return "More data is available.";
    case 258: return "The wait timed out.";
    case 317: return "Message not found.";
    case 487: return "Invalid address.";
    case 534: return "Arithmetic overflow.";
    case 577: return "Invalid image signature.";
    case 740: return "Elevation is required.";
    case 995: return "Operation canceled.";
    case 996: return "I/O incomplete.";
    case 997: return "I/O pending.";
    case 998: return "Invalid memory access.";
    case 1004: return "Invalid flags.";
    case 1008: return "No token is available.";
    case 1113: return "Character conversion failed.";
    case 1168: return "Element not found.";
    case 1223: return "The request was canceled.";
    case 1314: return "A required privilege is missing.";
    case 1460: return "Operation timed out.";
    case 1815: return "Requested language unavailable.";
    case 0x80004005u: return "Unspecified error.";
    case 0x80040154u: return "Class not registered.";
    case 0x800401f0u: return "COM has not been initialized.";
    case 0x80010106u: return "The COM apartment model cannot be changed.";
    default: return NULL;
    }
}
struct output { char *buf; u32 n; };
static bool emit(struct output *out,char c) {
    if (out->n>=MAX_OUTPUT-1) return false;
    out->buf[out->n++]=c;
    return true;
}
/* Read no more than one small block at a time. A terminator at the end of
 * a valid mapping does not require the following mapping to be present. */
static u32 fetch(const kwin_vm *vm,u64 va,char *buf,u32 capacity,u32 *size) {
    if (!va) return INVALID;
    if (va<KWIN_VM_LOW || va>=KWIN_VM_END) return NO_ACCESS;
    for (u32 n=0;n<capacity;) {
        const u32 take=MIN(64u,capacity-n);
        u32 step=take;
        if (!kwin_vm_read(vm,buf+n,va+n,take)) {
            if (!kwin_vm_read(vm,buf+n,va+n,1)) return NO_ACCESS;
            step=1;
        }
        for (u32 i=0;i<step;i++)
            if (!buf[n+i]) { *size=n+i; return 0; }
        n+=step;
    }
    return MORE_DATA;
}
static u32 insertion(const kwin_vm *vm,struct output *out,u64 arguments,u32 index,
                     bool array,const char *spec,u32 n) {
    if (!arguments || index<1 || index>99) return INVALID;
    u64 base=arguments,value;
    if (!array && !kwin_vm_read(vm,&base,arguments,8)) return NO_ACCESS;
    if (base<KWIN_VM_LOW || base>=KWIN_VM_END ||
        !kwin_vm_read(vm,&value,base+(index-1u)*8u,8)) return NO_ACCESS;
    if (!n || (n==1 && spec[0]=='s')) {
        u32 len=0;
        const u32 error=fetch(vm,value,out->buf+out->n,MAX_OUTPUT-out->n,&len);
        out->n+=len;
        return error;
    }
    const char style=spec[n-1];
    if (style!='u' && style!='d' && style!='x' && style!='X') return UNSUPPORTED;
    u32 width=0;
    if (n>1 && spec[0]!='0') return UNSUPPORTED;
    for (u32 i=0;i+1<n;i++) {
        if (spec[i]<'0' || spec[i]>'9') return UNSUPPORTED;
        width=10u*width+(u32)(spec[i]-'0');
        if (width>32) return UNSUPPORTED;
    }
    const bool negative=style=='d' && (i32)value<0;
    const u32 radix=style=='x' || style=='X' ? 16u : 10u;
    u32 v=negative ? 0u-(u32)value : (u32)value;
    const char *digits=style=='X' ? "0123456789ABCDEF" : "0123456789abcdef";
    char reversed[32];
    u32 count=0;
    do { reversed[count++]=digits[v%radix]; v/=radix; } while (v);
    if (negative && !emit(out,'-')) return MORE_DATA;
    while (count+(negative?1u:0u)<width) reversed[count++]='0';
    while (count) if (!emit(out,reversed[--count])) return MORE_DATA;
    return 0;
}
static u32 format(const kwin_vm *vm,const char *src,u32 flags,u64 arguments,struct output *out) {
    for (u32 i=0;src[i];) {
        char c=src[i++];
        if (c=='\r' || c=='\n') {
            if (c=='\r' && src[i]=='\n') ++i;
            if (flags&WIDTH) c=' ';
            else { if (!emit(out,'\r')) return MORE_DATA; c='\n'; }
        } else if (c=='%') {
            const char next=src[i];
            if (!next) return INVALID;
            if (next=='0') break;
            if (next>='1' && next<='9') {
                if (flags&IGNORE) { if (!emit(out,'%')) return MORE_DATA; continue; }
                u32 index=(u32)(src[i++]-'0');
                if (src[i]>='0' && src[i]<='9') index=index*10u+(u32)(src[i++]-'0');
                const char *spec=NULL;
                u32 n=0;
                if (src[i]=='!') {
                    const u32 begin=++i;
                    while (src[i] && src[i]!='!') ++i;
                    if (!src[i] || i==begin) return INVALID;
                    spec=src+begin;
                    n=i++-begin;
                }
                const u32 error=insertion(vm,out,arguments,index,(flags&ARRAY)!=0,spec,n);
                if (error) return error;
                continue;
            }
            c=src[i++];
            if (c=='n') { if (!emit(out,'\r')) return MORE_DATA; c='\n'; }
            else if (c=='r') c='\r';
            else if (c=='t') c='\t';
        }
        if (!emit(out,c)) return MORE_DATA;
    }
    return 0;
}
static u32 build(struct kwin_process *p,const u64 *a,struct output *out,u32 *source_size) {
    const u32 flags=(u32)a[0],language=(u32)a[3];
    if (flags&~(u32)OPTIONS) return BAD_FLAGS;
    if (!(flags&(STRING|MODULE|SYSTEM)) || ((flags&STRING) && (flags&(MODULE|SYSTEM))))
        return INVALID;
    if ((flags&MODULE) || ((flags&WIDTH) && (flags&WIDTH)!=WIDTH)) return UNSUPPORTED;
    if (flags&SYSTEM) {
        if (language && language!=0x409 && language!=0x400 && language!=0x800)
            return NO_LANGUAGE;
        const char *message=description((u32)a[2]);
        if (!message) return MISSING;
        while (*message) if (!emit(out,*message++)) return MORE_DATA;
        if (flags&WIDTH) return emit(out,' ') ? 0 : MORE_DATA;
        return emit(out,'\r') && emit(out,'\n') ? 0 : MORE_DATA;
    }
    char *source=out->buf+MAX_OUTPUT;
    u32 n=0;
    const u32 err=fetch(p->vm,a[1],source,MAX_SOURCE,&n);
    if (err) return err;
    *source_size=n+1;
    return format(p->vm,source,flags,a[6],out);
}
static bool error(struct kwin_process *p,struct regs *r,u32 reason) {
    r->rax=0;
    return kwin_process_write_error(p,reason);
}
bool kwin_message_call(struct kwin_message *s,struct kwin_process *p,struct kwin_memory *memory,
                       struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        (memory && !kwin_memory_owned_by(memory,p)) || !r || (r->cs&3)!=3 ||
        !kwin_message_op(r->rax)) return false;
    u64 a[12];
    if (!kwin_invoke_args(p->vm,r,7,a)) return false;
    const u32 flags=(u32)a[0],minimum=(u32)a[5];
    const u64 dest=a[4];
    const bool allocate=(flags&ALLOC)!=0;
    if (!allocate && !minimum) return error(p,r,SHORT);
    if (allocate && (!memory || !dest)) return error(p,r,NOMEM);
    if (minimum>MAX_OUTPUT) return error(p,r,MORE_DATA);
    if (allocate && !kwin_vm_check(p->vm,dest,8,KWIN_VM_W)) return error(p,r,NO_ACCESS);
    struct output out={.buf=kmalloc_try(MAX_OUTPUT+MAX_SOURCE)};
    if (!out.buf) return error(p,r,NOMEM);
    u32 size=0;
    u32 reason=build(p,a,&out,&size);
    out.buf[out.n]='\0';
    const u32 required=out.n+1;
    const u32 published=allocate ? 8u : required;
    if (!reason && !out.n) reason=NO_WORK;
    if (!reason && !allocate && required>minimum) reason=SHORT;
    if (!reason && !kwin_vm_check(p->vm,dest,published,KWIN_VM_W)) reason=NO_ACCESS;
    if (!reason && size && kwin_vm_overlap(p->vm,dest,published,a[1],size)) reason=INVALID;
    bool ok=true;
    if (!reason && allocate) {
        /* Same fixed process heap that the launcher's LocalFree owns. */
        const u32 bytes=MAX(required,minimum);
        struct regs alloc={.rax=MSG_HeapAlloc,.rcx=KWIN_HEAP_VA,.rdx=8,.r8=bytes};
        ok=kwin_memory_call(memory,&alloc);
        if (!ok || !alloc.rax) reason=NOMEM;
        else {
            if (kwin_vm_overlap(p->vm,dest,8,alloc.rax,bytes)) reason=INVALID;
            else if (!kwin_vm_write(p->vm,alloc.rax,out.buf,required) ||
                     !kwin_vm_write(p->vm,dest,&alloc.rax,8)) reason=NO_ACCESS;
            if (reason) {
                struct regs rollback={.rax=MSG_HeapFree,.rcx=KWIN_HEAP_VA,.r8=alloc.rax};
                ok=ok && kwin_memory_call(memory,&rollback) && rollback.rax;
            }
        }
    } else if (!reason && !kwin_vm_write(p->vm,dest,out.buf,required)) reason=NO_ACCESS;
    kfree(out.buf);
    if (!ok) return false;
    if (reason) {
        if (allocate && (!size || !kwin_vm_overlap(p->vm,dest,8,a[1],size)) &&
            !kwin_vm_write(p->vm,dest,&(u64){0},8)) return false;
        return error(p,r,reason);
    }
    r->rax=out.n;
    return true;
}
