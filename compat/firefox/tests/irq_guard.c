/* Supervisor timer witness. No PE images are linked or run in these tests. */
#include "kwin_irq_guard.h"
extern int printf(const char *,...);
static unsigned tests;
#define CHECK(x) do { tests++; if (!(x)) {printf("IRQ guard test failed line %d\n",__LINE__);return 1;} } while(0)
int main(void) {
    const u64 cuts[]={0,1,6,0x20,0x23,0x28};
    const u64 cr3=0x456000,teb=0x70600000;
    for (unsigned i=0;i<6;i++) for(unsigned f=0;f<4;f++){
        u64 cut=cuts[i];
        struct regs before={.cs=0x23,.ss=0x1b,.vec=32,.rflags=0x202|
                ((f&1)?KIRQ_RF:0)|((f&2)?0x8d5:0),.rsp=0x6fffed20,.rip=KIRQ_CHECK+cut,
                .rax=0x181001234,.r11=0x34343434,.rcx=123,.rsi=456,.r10=790};
        if(cut==6)before.rax=0x410;
        if(cut==0x23)before.r11=before.rax;
        if(cut==0x28)before.rax=0x411;
        struct regs at=before;
        at.vec=128;at.rflags|=KIRQ_RF;
        if(cut==0)at.rsp-=8;
        if(cut==0x20)at.r11=at.rax;
        at.rip=KIRQ_CHECK+(i<3?8:42);
        at.rax=i<3?0x410:0x411;
        struct kwin_irq_guard g;
        kwin_irq_guard_observe(&g,&before,cr3,teb);
        CHECK(g.valid&&!memcmp(&at,&g.expected,sizeof at));
        struct regs out=at;
        CHECK(kwin_irq_guard_consume(&g,&out,cr3,teb)&&!g.valid);
        out.rflags|=KIRQ_RF;
        CHECK(!memcmp(&at,&out,sizeof out));
        CHECK(!kwin_irq_guard_consume(&g,&out,cr3,teb)&&!memcmp(&at,&out,sizeof out));
        for(unsigned j=0;j<sizeof at+3;j++){
            kwin_irq_guard_observe(&g,&before,cr3,teb);
            out=at;
            if(j<sizeof at)((u8*)&out)[j]^=0x40;
            if(j==sizeof at+2)out.rflags&=~KIRQ_RF;
            struct regs saved=out;
            CHECK(!kwin_irq_guard_consume(&g,&out,cr3+(j==sizeof at),teb+(j==sizeof at+1)));
            CHECK(!memcmp(&out,&saved,sizeof out)&&!g.valid);
            CHECK(!kwin_irq_guard_consume(&g,&at,cr3,teb));
        }
        for(unsigned j=0;j<11;j++){
            struct regs bad=before;
            switch(j){
              case 0: bad.vec=33; break;
              case 1: bad.rip=KIRQ_CHECK+2; break;
              case 2: bad.cs=8; break;
              case 3: bad.ss=0x10;break;
              case 4: bad.err=1;break;
              case 5: bad.rflags|=0x100;break;
              case 6: bad.rflags|=0x3000;break;
              case 7: bad.rflags&=~0x200;break;
              case 8: bad.rflags|=0x400;break;
            }
            kwin_irq_guard_observe(&g,&before,cr3,teb);
            kwin_irq_guard_observe(&g,&bad,j==9?0:cr3,j==10?0:teb);
            CHECK(!g.valid&&!kwin_irq_guard_consume(&g,&at,cr3,teb));
        }
        if(!cut || cut==6 || cut==0x23 || cut==0x28){
            if(!cut)before.rsp=7;else before.rax++;
            kwin_irq_guard_observe(&g,&before,cr3,teb);
            CHECK(!g.valid);
        }
    }
    printf("IRQ one-shot CFG witness: %u checks, 6 boundaries, every register byte and ownership validated\n",tests);
    return 0;
}
