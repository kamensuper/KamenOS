/* Microsoft STL xlocinfo/xloctime: days/months are colon-separated name
 * pairs, the time vector is an opaque free()-owned snapshot. Gregorian
 * formatting follows the documented strftime C profile with guest wchar_t
 * width and KamenOS' same fixed UTC offset as the existing _time64 lane. */
#include "kwin_crttime.h"
#include "kwin_crtbytes.h"
#define TIME "api-ms-win-crt-time-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTTIME_APIS(DEF) };
#undef DEF
#undef TIME
#define HOP(name,id) H_##name=id,
enum heap_ops { KWIN_MEMORY_APIS(HOP) };
#undef HOP
enum { CRT_NOMEM=12, CRT_INVALID=22, CRT_RANGE=34, MAX_UNITS=65536 };
struct civil { i32 sec,min,hour,mday,mon,year,wday,yday,isdst; };
_Static_assert(sizeof(struct civil)==36,"guest tm layout");
struct time_names {
    char day[7][10], month[12][10], ampm[2][3];
};
static const struct time_names english={
    .day={"Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"},
    .month={"January","February","March","April","May","June","July","August",
            "September","October","November","December"},
    .ampm={"AM","PM"}
};

bool kwin_crttime_enable(struct kwin_crttime *s,kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    s->owner=vm;
    return true;
}
bool kwin_crttime_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_crttime_import(const struct kwin_crttime *s,const char *dll,const char *name,u16 ordinal) {
    return s?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}

/* No imaginary user VA. Allocate from exactly the heap backing CRT free. */
static bool heap(struct kwin_memory *m,u32 op,u64 token,u64 arg,u64 *result) {
    struct regs h={.rax=op,.rcx=token,.r8=arg};
    if (!kwin_memory_call(m,&h)) return false;
    *result=h.rax;
    return true;
}
static bool duplicate(struct kwin_process *p,struct kwin_memory *m,
                       struct kwin_crtstrings *crt,struct regs *r,const void *data,u32 len) {
    u64 token,addr,ok;
    if (!heap(m,H_GetProcessHeap,0,0,&token) || !token || !heap(m,H_HeapAlloc,token,len,&addr))
        return false;
    r->rax=addr;
    if (!addr) return kwin_crtstrings_error(crt,p,CRT_NOMEM);
    if (kwin_vm_write(p->vm,addr,data,len)) return true;
    (void)heap(m,H_HeapFree,token,addr,&ok);
    return false;
}
/* Only a live, exact C-locale snapshot may be passed as a fifth argument.
 * No pointer, format template or callback address is read out of a token. */
static bool snapshot(const kwin_vm *vm,struct kwin_memory *m,u64 ptr,struct time_names *names) {
    if (!ptr) { *names=english; return true; }
    u64 token,size;
    return heap(m,H_GetProcessHeap,0,0,&token) && token &&
           heap(m,H_HeapSize,token,ptr,&size) && size==sizeof *names &&
           kwin_vm_read(vm,names,ptr,size) && !memcmp(names,&english,sizeof *names);
}

struct line { u8 *data; u32 unit,count,cap; i32 error; };
static bool emit(struct line *q,u16 c) {
    /* Keep room for the trailing zero, including on an empty format. */
    if (q->count>=q->cap-1u) { q->error=CRT_RANGE; return false; }
    memcpy(q->data+q->count*q->unit,&c,q->unit);
    ++q->count;
    return true;
}
static bool text(struct line *q,const char *src,u32 limit) {
    for (u32 i=0;i<limit && src[i];i++) if (!emit(q,(u8)src[i])) return false;
    return true;
}
static bool name_list(struct kwin_process *p,struct kwin_memory *m,struct kwin_crtstrings *crt,
                      struct regs *r,bool month,bool wide) {
    const char (*label)[10]=month?english.month:english.day;
    u8 data[384];
    struct line q={data,wide?2u:1u,0,wide?192u:384u,0};
    for (u32 i=0;i<(month?12u:7u);i++)
        if (!emit(&q,':') || !text(&q,label[i],3) || !emit(&q,':') ||
            !text(&q,label[i],10)) return false;
    memset(data+q.count*q.unit,0,q.unit);
    return duplicate(p,m,crt,r,data,(q.count+1)*q.unit);
}
static bool number(struct line *q,u32 n,u32 width,bool unpad,bool space) {
    u8 reversed[10]; u32 digits=0;
    do { reversed[digits++]=(u8)('0'+n%10); n/=10; } while (n);
    if (!unpad)
        while (width>digits) { if (!emit(q,space?' ':'0')) return false; --width; }
    while (digits) if (!emit(q,reversed[--digits])) return false;
    return true;
}
static bool leap(i32 y) { return !(y%4) && (y%100 || !(y%400)); }
static i32 weeks(i32 y,i32 start) {
    return start==4 || (start==3 && leap(y))?53:52;
}
static bool iso(const struct civil *t,u32 *year,u32 *week) {
    if (t->year< -1900 || t->year>8099 || t->yday<0 || t->yday>365 ||
        t->wday<0 || t->wday>6) return false;
    i32 y=t->year+1900;
    i32 jan=(t->wday+7-t->yday%7)%7;
    i32 w=(t->yday+11-(t->wday?t->wday:7))/7;
    if (!w) {
        --y;
        w=weeks(y,(jan+7-(leap(y)?2:1))%7);
    } else if (w>weeks(y,jan)) { ++y; w=1; }
    if (y<0 || y>9999) return false;
    *year=(u32)y;
    *week=(u32)w;
    return true;
}
static bool zone(struct line *q,bool label) {
    const i32 bias=tz_offset_min;
    if (bias<=-1440 || bias>=1440) return true; /* unknown zone */
    if (label && !text(q,"UTC",3)) return false;
    if (label && !bias) return true;
    const u32 minutes=(u32)(bias<0?-bias:bias);
    return emit(q,bias<0?'-':'+') && number(q,minutes/60,2,false,false) &&
           (!label || emit(q,':')) && number(q,minutes%60,2,false,false);
}
/* Composite directives expand through fixed local patterns only. No
 * recursion via guest memory or guest-controlled timezone strings. */
static bool field(struct line *q,const struct civil *t,const struct time_names *names,
                  u16 token,bool alternate,u32 depth);
static bool pattern(struct line *q,const struct civil *t,const struct time_names *names,
                    const char *fmt,bool alternate,u32 depth) {
    if (depth>=3) return false;
    for (;*fmt;fmt++) {
        if (*fmt!='%') { if (!emit(q,(u8)*fmt)) return false; continue; }
        ++fmt;
        bool alt=alternate;
        if (*fmt=='#') { alt=true; ++fmt; }
        if (!*fmt || !field(q,t,names,(u8)*fmt,alt,depth+1)) return false;
    }
    return true;
}
static bool field(struct line *q,const struct civil *t,const struct time_names *names,
                  u16 token,bool alternate,u32 depth) {
    const bool month=t->mon>=0 && t->mon<12,day=t->wday>=0 && t->wday<7;
    const bool hour=t->hour>=0 && t->hour<24,year=t->year>= -1900 && t->year<=8099;
    const bool yday=t->yday>=0 && t->yday<366;
    const u32 y=(u32)t->year+1900u;
    switch (token) {
    case '%': return emit(q,'%');
    case 'n': return emit(q,'\n');
    case 't': return emit(q,'\t');
    case 'a': case 'A': return day && text(q,names->day[t->wday],token=='A'?10u:3u);
    case 'b': case 'B': case 'h': return month && text(q,names->month[t->mon],token=='B'?10u:3u);
    case 'c': return pattern(q,t,names,alternate?"%A, %B %#d, %Y, %T":"%a %b %e %T %Y",false,depth);
    case 'C': return year && number(q,y/100,2,false,false);
    case 'd': case 'e':
        return t->mday>=1 && t->mday<=31 && number(q,(u32)t->mday,2,alternate,token=='e');
    case 'D': return pattern(q,t,names,"%m/%d/%y",alternate,depth);
    case 'F': return pattern(q,t,names,"%Y-%m-%d",alternate,depth);
    case 'g': case 'G': case 'V': {
        u32 yy,w;
        if (!iso(t,&yy,&w)) return false;
        if (token=='V') return number(q,w,2,alternate,false);
        return token=='g'?number(q,yy%100,2,false,false):number(q,yy,4,false,false);
    }
    case 'H': return hour && number(q,(u32)t->hour,2,alternate,false);
    case 'I': return hour && number(q,((u32)t->hour+11)%12+1,2,alternate,false);
    case 'j': return yday && number(q,(u32)t->yday+1,3,alternate,false);
    case 'm': return month && number(q,(u32)t->mon+1,2,alternate,false);
    case 'M': return t->min>=0 && t->min<60 && number(q,(u32)t->min,2,alternate,false);
    case 'p': return hour && text(q,names->ampm[t->hour>=12],2);
    case 'r': return pattern(q,t,names,"%I:%M:%S %p",alternate,depth);
    case 'R': return pattern(q,t,names,"%H:%M",alternate,depth);
    case 'S': return t->sec>=0 && t->sec<=60 && number(q,(u32)t->sec,2,alternate,false);
    case 'T': return pattern(q,t,names,"%H:%M:%S",alternate,depth);
    case 'u': return day && number(q,t->wday?(u32)t->wday:7,1,false,false);
    case 'U': case 'W': {
        u32 dow=token=='W'?((u32)t->wday+6)%7:(u32)t->wday;
        return day && yday && number(q,((u32)t->yday+7-dow)/7,2,alternate,false);
    }
    case 'w': return day && number(q,(u32)t->wday,1,false,false);
    case 'x': return pattern(q,t,names,alternate?"%A, %B %#d, %Y":"%m/%d/%y",false,depth);
    case 'X': return pattern(q,t,names,"%H:%M:%S",false,depth);
    case 'y': return year && number(q,y%100,2,alternate,false);
    case 'Y': return year && number(q,y,4,alternate,false);
    case 'z': case 'Z': return zone(q,token=='Z');
    default: return false;
    }
}
static bool next_unit(const kwin_vm *vm,u64 src,u32 unit,u32 *index,u16 *c) {
    if (*index>=MAX_UNITS || src>=KWIN_VM_END) return false;
    *c=0;
    bool ok=kwin_vm_read(vm,c,src+*index*unit,unit);
    ++*index;
    return ok;
}
static bool compose(const kwin_vm *vm,u64 src,struct line *q,
                    const struct civil *t,const struct time_names *names) {
    u32 index=0;
    for (;;) {
        u16 c;
        if (!next_unit(vm,src,q->unit,&index,&c)) return false;
        if (!c) return true;
        if (c!='%') { if (!emit(q,c)) return false; continue; }
        if (!next_unit(vm,src,q->unit,&index,&c)) return false;
        bool alternate=c=='#';
        if (alternate && !next_unit(vm,src,q->unit,&index,&c)) return false;
        /* Invariant C locale has no alternative era or digit forms. */
        if (c=='E' || c=='O') {
            const char *allowed=c=='E'?"cCxXyY":"deHImMSuUVwWy";
            if (!next_unit(vm,src,q->unit,&index,&c)) return false;
            while (*allowed && (u8)*allowed!=c) ++allowed;
            if (!*allowed) { q->error=CRT_INVALID; return false; }
        }
        if (!field(q,t,names,c,alternate,0)) {
            if (!q->error) q->error=CRT_INVALID;
            return false;
        }
    }
}
static bool format(struct kwin_process *p,struct kwin_memory *memory,
                   struct kwin_crtstrings *crt,struct regs *r,const u64 *a,u32 unit) {
    struct time_names names;
    struct civil t;
    if (!a[0] || !a[1] || !a[2] || !a[3] ||
        !kwin_vm_check(p->vm,a[0],unit,KWIN_VM_W) ||
        !kwin_vm_read(p->vm,&t,a[3],sizeof t) ||
        !snapshot(p->vm,memory,a[4],&names)) return false;
    u32 cap=(u32)MIN((u64)MAX_UNITS,a[1]);
    struct line q={kmalloc_try(cap*unit),unit,0,cap,0};
    r->rax=0;
    if (!q.data) return kwin_crtstrings_error(crt,p,CRT_NOMEM);
    bool ok=compose(p->vm,a[2],&q,&t,&names);
    if (ok) {
        memset(q.data+q.count*unit,0,unit);
        ok=kwin_vm_write(p->vm,a[0],q.data,(q.count+1)*unit);
        if (ok) r->rax=q.count;
    } else if (q.error) {
        const u16 zero=0;
        ok=kwin_vm_write(p->vm,a[0],&zero,unit) && kwin_crtstrings_error(crt,p,q.error);
    }
    kfree(q.data);
    return ok;
}
bool kwin_crttime_call(struct kwin_crttime *s,struct kwin_process *p,struct kwin_memory *memory,
                       struct kwin_crtstrings *crt,struct regs *r) {
    if (!s || !s->owner || !p || s->owner!=p->vm || !crt || crt->owner!=p->vm ||
        !crt->initial_locale || !kwin_process_ready(p) || !kwin_memory_owned_by(memory,p) ||
        !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *op=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12];
    if (!op || !kcrt_exact(p->vm,op->op) || !kwin_invoke_args(p->vm,r,op->argc,a)) return false;
    switch (op->op) {
    case KCT__Getdays:     return name_list(p,memory,crt,r,false,false);
    case KCT__Getmonths:   return name_list(p,memory,crt,r,true,false);
    case KCT__W_Getdays:   return name_list(p,memory,crt,r,false,true);
    case KCT__W_Getmonths: return name_list(p,memory,crt,r,true,true);
    case KCT__Gettnames: case KCT__W_Gettnames:
        return duplicate(p,memory,crt,r,&english,sizeof english);
    case KCT__Strftime: return format(p,memory,crt,r,a,1);
    case KCT__Wcsftime: return format(p,memory,crt,r,a,2);
    default: return false;
    }
}
