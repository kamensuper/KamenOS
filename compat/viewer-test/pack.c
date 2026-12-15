/* Compile the two stock KamenOS wallpapers into deterministic 24-bit BGR
 * resources for a standalone Windows program. No SDK, codec or VM needed. */
#include <stdio.h>
#include <stdint.h>
static uint8_t input[54 + 1280 * 720 * 3];
static uint32_t le(int i) {
    return input[i] | ((uint32_t)input[i+1]<<8) |
        ((uint32_t)input[i+2]<<16) | ((uint32_t)input[i+3]<<24);
}
int main(int argc, char **argv) {
    if (argc != 3) return 1;
    FILE *f=fopen(argv[1],"rb");
    if (!f || fread(input,1,sizeof input,f)!=sizeof input || fgetc(f)!=EOF ||
        ferror(f) || fclose(f) || input[0]!='B' || input[1]!='M' ||
        le(10)!=54 || le(14)!=40 || le(18)!=1280 || le(22)!=720 ||
        le(26)!=(24U<<16|1U) || le(30)) {
        fprintf(stderr,"Expected a stock 1280x720 BI_RGB wallpaper: %s\n",argv[1]);
        return 2;
    }
    f=fopen(argv[2],"wb");
    if (!f) return 3;
    for (int y=0;y<288;++y) {
        const uint8_t *row=input+54+(719-y*720/288)*1280*3;
        for (int x=0;x<512;++x)
            if (fwrite(row+3*(x*1280/512),1,3,f)!=3) return 4;
    }
    return fclose(f)!=0;
}
