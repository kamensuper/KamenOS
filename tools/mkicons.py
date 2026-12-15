#!/usr/bin/env python3
# Draws the KamenOS icon set (64x64 RGBA, 4x supersampled) into a single atlas. Order must match the IC_* enum in gfx.h.
import sys, struct, math
from PIL import Image, ImageDraw, ImageFont
S, N = 256, 64
FB = "DejaVuSans-Bold.ttf"
FM = "DejaVuSansMono-Bold.ttf"
BLUE=(61,125,216); DBLUE=(36,84,160); GREEN=(126,170,72); DGREEN=(84,124,44); ORANGE=(236,150,48); RED=(214,70,62)
GRAY=(150,156,164); DGRAY=(74,80,90); LGRAY=(226,229,233); WHITE=(250,250,250); YEL=(244,200,72); DYEL=(206,152,40); INK=(44,50,60); TEAL=(48,160,160); PURPLE=(140,96,196)
def canvas(): im = Image.new("RGBA",(S,S),(0,0,0,0)); return im, ImageDraw.Draw(im)
def grad(im, box, r, c1, c2, outline=None, ow=6):
    x0,y0,x1,y1 = box; w,h = x1-x0, y1-y0
    g = Image.new("RGBA",(w,h)); gd = ImageDraw.Draw(g)
    for y in range(h):
        t = y/max(1,h-1); gd.line([(0,y),(w,y)], fill=tuple(int(c1[i]+(c2[i]-c1[i])*t) for i in range(3))+(255,))
    m = Image.new("L",(w,h),0); ImageDraw.Draw(m).rounded_rectangle((0,0,w-1,h-1), radius=r, fill=255)
    im.paste(g,(x0,y0),m)
    if outline: ImageDraw.Draw(im).rounded_rectangle(box, radius=r, outline=outline, width=ow)
def text(d, xy, s, size, fill, font=FB): d.text(xy, s, font=ImageFont.truetype(font,size), fill=fill, anchor="mm")
def page(im, d, fold=True):
    grad(im,(52,20,204,236),10,WHITE,LGRAY,GRAY)
    if fold: d.polygon([(156,20),(204,68),(156,68)], fill=GRAY); d.polygon([(160,20),(204,20),(204,64)], fill=(0,0,0,0))
def lines(d, ys, x0=76, x1=180, c=GRAY, w=10):
    for y in ys: d.line([(x0,y),(x1,y)], fill=c, width=w)
def lighten(c,k=40): return tuple(min(255,v+k) for v in c)
def darken(c,k=40): return tuple(max(0,v-k) for v in c)
ICONS = []
def icon(fn): ICONS.append(fn); return fn
@icon
def logo(im,d):
    grad(im,(16,16,240,240),56,(104,100,96),(66,62,60),(40,38,36))
    top=(128,40); ul=(58,92); ur=(198,92); ll=(74,196); lr=(182,196); bot=(128,222); c=(128,120)
    d.polygon([top,ul,c], fill=(224,220,214)); d.polygon([top,ur,c], fill=(190,184,176))
    d.polygon([ul,c,ll], fill=(158,152,146)); d.polygon([ur,c,lr], fill=(120,114,108))
    d.polygon([ll,c,lr,bot], fill=(86,82,78))
    d.line([top,ul,ll,bot,lr,ur,top], fill=(40,38,36), width=5); d.line([ul,c,ur], fill=(40,38,36), width=4); d.line([top,c,bot], fill=(40,38,36), width=4)
    d.ellipse((116,108,140,132), fill=(214,128,88))
@icon
def folder(im,d):
    d.rounded_rectangle((24,48,128,96), radius=14, fill=(224,155,51), outline=(157,96,34), width=5)
    grad(im,(20,72,236,216),16,(196,127,38),(242,177,59),(150,91,31))
    d.rounded_rectangle((36,82,220,142), radius=7, fill=(255,247,206))
    grad(im,(26,99,230,210),11,(255,220,119),(237,162,47))
    d.line([(35,101),(221,101)], fill=(255,238,166), width=5)
    d.line([(38,204),(218,204)], fill=(221,141,40), width=4)
@icon
def file(im,d): page(im,d)
@icon
def textf(im,d): page(im,d); lines(d,[100,128,156,184]); d.line([(76,212),(140,212)], fill=GRAY, width=10)
@icon
def image(im,d):
    grad(im,(24,44,232,212),12,WHITE,LGRAY,GRAY)
    grad(im,(40,60,216,196),4,(130,190,240),(190,225,250))
    d.polygon([(40,196),(100,120),(140,164),(170,136),(216,196)], fill=GREEN); d.ellipse((160,76,192,108), fill=YEL)
@icon
def term(im,d):
    grad(im,(20,36,236,220),18,(55,63,76),(21,24,30),(16,18,24))
    d.rectangle((26,42,230,66), fill=(116,124,137))
    d.line([(33,44),(223,44)], fill=(167,173,181), width=4)
    for x in (44,64,84): d.ellipse((x-5,50,x+5,60), fill=(221,225,228))
    d.line([(53,98),(100,134),(53,170)], fill=(130,243,162), width=17, joint="curve")
    d.rounded_rectangle((119,164,188,179), radius=3, fill=WHITE)
@icon
def settings(im,d):
    for i in range(8):
        a = i*math.pi/4
        d.polygon([(128+math.cos(a+da)*r, 128+math.sin(a+da)*r) for da,r in ((-.2,70),(-.13,106),(.13,106),(.2,70))], fill=DGRAY)
    d.ellipse((44,44,212,212), fill=DGRAY); d.ellipse((60,60,196,196), fill=GRAY); d.ellipse((96,96,160,160), fill=(0,0,0,0))
    d.ellipse((90,90,166,166), outline=DGRAY, width=8)
@icon
def editor(im,d):
    page(im,d,False); lines(d,[64,92,120],x1=150,c=(112,128,148),w=9)
    d.line([(76,148),(94,148)], fill=(112,128,148), width=9)
    d.polygon([(196,60),(224,88),(124,188),(88,196),(96,160)], fill=ORANGE); d.polygon([(88,196),(96,160),(124,188)], fill=(250,224,180)); d.polygon([(88,196),(92,180),(104,192)], fill=INK)
    d.polygon([(196,60),(204,68),(104,168),(96,160)], fill=(255,203,104))
    d.polygon([(216,80),(224,88),(124,188),(116,180)], fill=(186,90,33))
    d.polygon([(196,60),(224,88),(206,106),(178,78)], fill=(197,79,69))
    d.polygon([(178,78),(206,106),(198,114),(170,86)], fill=(102,115,130))
@icon
def monitor(im,d):
    grad(im,(20,36,236,220),16,(52,58,70),(26,30,38),(14,16,22))
    for x in range(52,236,36): d.line([(x,44),(x,212)], fill=(60,72,84), width=3)
    for y in range(72,220,36): d.line([(28,y),(228,y)], fill=(60,72,84), width=3)
    d.line([(28,170),(64,150),(92,176),(124,96),(152,140),(184,84),(228,118)], fill=(110,230,120), width=10, joint="curve")
@icon
def calc(im,d):
    grad(im,(48,16,208,240),18,(96,104,118),(60,66,78),(36,40,50)); d.rounded_rectangle((68,36,188,84), radius=6, fill=(196,224,196))
    for r in range(3):
        for c in range(3):
            x,y = 68+c*42, 104+r*42
            d.rounded_rectangle((x,y,x+34,y+30), radius=6, fill=ORANGE if c==2 else LGRAY)
@icon
def web(im,d):
    d.ellipse((20,20,236,236), fill=BLUE, outline=DBLUE, width=8)
    d.ellipse((84,24,172,232), outline=WHITE, width=7); d.line([(128,24),(128,232)], fill=WHITE, width=7)
    d.line([(26,128),(230,128)], fill=WHITE, width=7); d.arc((40,-60,216,84), 20,160, fill=WHITE, width=7); d.arc((40,172,216,316), 200,340, fill=WHITE, width=7)
@icon
def disk(im,d):
    grad(im,(28,60,228,196),20,(233,236,240),(136,145,158),DGRAY)
    d.line([(48,70),(208,70)], fill=WHITE, width=5)
    for y in (94,112): lines(d,[y],x0=56,x1=119,c=(108,120,133),w=6)
    d.rounded_rectangle((34,144,222,190),radius=12,fill=(59,66,77))
    d.ellipse((181,156,204,179), fill=(97,235,157)); lines(d,[168],x0=52,x1=130,c=(163,172,183),w=7)
@icon
def info(im,d):
    d.ellipse((20,20,236,236), fill=BLUE, outline=DBLUE, width=8); d.ellipse((112,56,144,88), fill=WHITE); d.rounded_rectangle((112,104,144,200), radius=8, fill=WHITE)
@icon
def computer(im,d):
    grad(im,(24,32,232,176),14,(90,98,112),(50,56,66),(30,34,42)); grad(im,(40,48,216,160),4,(92,160,236),(40,96,190))
    d.rectangle((108,176,148,204), fill=GRAY); d.rounded_rectangle((68,204,188,222), radius=8, fill=DGRAY)
@icon
def trash(im,d):
    d.rounded_rectangle((96,24,160,48), radius=8, outline=DGRAY, width=10); d.rounded_rectangle((40,44,216,68), radius=8, fill=DGRAY)
    grad(im,(56,76,200,232),14,(176,182,190),(120,126,136),DGRAY)
    for x in (92,128,164): d.line([(x,100),(x,208)], fill=DGRAY, width=10)
@icon
def home(im,d):
    d.polygon([(128,24),(240,128),(204,128),(204,224),(52,224),(52,128),(16,128)], fill=(226,206,170), outline=(140,110,70))
    d.polygon([(128,20),(244,130),(220,130),(128,52),(36,130),(12,130)], fill=RED); d.rectangle((108,152,148,224), fill=(140,96,56))
@icon
def power(im,d):
    d.ellipse((20,20,236,236), fill=RED, outline=(150,40,36), width=8); d.arc((68,72,188,192), -60,240, fill=WHITE, width=18); d.line([(128,52),(128,128)], fill=WHITE, width=18)
@icon
def net(im,d):
    for x,y in ((88,24),(24,160),(152,160)):
        grad(im,(x,y,x+80,y+60),8,(92,160,236),(40,96,190),(24,60,140))
    d.line([(128,84),(128,124)], fill=DGRAY, width=10); d.line([(64,124),(192,124)], fill=DGRAY, width=10)
    d.line([(64,124),(64,160)], fill=DGRAY, width=10); d.line([(192,124),(192,160)], fill=DGRAY, width=10)
@icon
def game(im,d):
    for i in range(8):
        a = i*math.pi/4; d.line([(128,128),(128+math.cos(a)*104,128+math.sin(a)*104)], fill=INK, width=16)
    d.ellipse((48,48,208,208), fill=INK); d.ellipse((84,80,124,120), fill=WHITE)
@icon
def palette(im,d):
    d.ellipse((20,36,236,220), fill=(232,206,160), outline=(150,118,76), width=8); d.ellipse((140,140,192,184), fill=(0,0,0,0))
    for (x,y),c in zip(((60,100),(104,64),(160,64),(196,104),(72,152)),(RED,ORANGE,GREEN,BLUE,PURPLE)): d.ellipse((x-18,y-18,x+18,y+18), fill=c)
@icon
def clock(im,d):
    d.ellipse((20,20,236,236), fill=WHITE, outline=DGRAY, width=14); d.line([(128,128),(128,64)], fill=INK, width=12); d.line([(128,128),(176,152)], fill=INK, width=12); d.ellipse((116,116,140,140), fill=RED)
@icon
def up(im,d): d.polygon([(128,36),(220,136),(160,136),(160,220),(96,220),(96,136),(36,136)], fill=GREEN, outline=DGREEN)
@icon
def refresh(im,d): d.arc((44,44,212,212), 30,300, fill=BLUE, width=30); d.polygon([(172,20),(236,84),(148,96)], fill=BLUE)
@icon
def newfolder(im,d): folder(im,d); d.ellipse((140,132,244,236), fill=GREEN, outline=WHITE, width=8); d.line([(164,184),(220,184)], fill=WHITE, width=16); d.line([(192,156),(192,212)], fill=WHITE, width=16)
@icon
def save(im,d):
    grad(im,(28,28,228,228),14,(92,150,226),(46,96,186),(30,66,140)); d.rectangle((72,28,184,96), fill=LGRAY); d.rectangle((148,40,168,84), fill=DGRAY); d.rounded_rectangle((60,128,196,228), radius=6, fill=WHITE); lines(d,[156,184],x0=80,x1=176)
@icon
def script(im,d): page(im,d); text(d,(128,150),">_",72,DGREEN,FM)
@icon
def warn(im,d): d.polygon([(128,20),(244,224),(12,224)], fill=YEL, outline=DYEL); d.rounded_rectangle((114,84,142,164), radius=8, fill=INK); d.ellipse((112,176,144,208), fill=INK)
@icon
def keyboard(im,d):
    grad(im,(12,68,244,188),14,(214,218,224),(160,166,176),DGRAY)
    for r in range(3):
        for c in range(7 if r<2 else 1):
            x,y = 30+c*29, 84+r*30; d.rounded_rectangle((x,y,x+(22 if r<2 else 196),y+22), radius=4, fill=DGRAY)
@icon
def mouse(im,d): grad(im,(68,20,188,236),60,(232,235,240),(170,176,186),DGRAY); d.line([(128,24),(128,104)], fill=DGRAY, width=8); d.line([(72,104),(184,104)], fill=DGRAY, width=8); d.rounded_rectangle((116,48,140,84), radius=10, fill=BLUE)
@icon
def display(im,d): computer(im,d); d.ellipse((150,60,200,110), fill=YEL)
@icon
def window(im,d):
    grad(im,(20,36,236,220),12,WHITE,LGRAY,DGRAY); grad(im,(20,36,236,84),12,(92,160,236),(40,96,190)); d.rectangle((20,72,236,84), fill=(40,96,190))
    for i,c in enumerate((RED,YEL,GREEN)): d.ellipse((184-i*34,48,208-i*34,72), fill=c)
@icon
def panel(im,d):
    grad(im,(20,36,236,220),12,(130,190,240),(190,225,250),DGRAY); d.rectangle((24,40,232,72), fill=DGRAY); d.rectangle((24,188,232,216), fill=DGRAY)
    d.rectangle((36,48,76,64), fill=GREEN); d.rectangle((180,48,220,64), fill=WHITE); d.rectangle((36,196,100,208), fill=LGRAY)
@icon
def user(im,d): d.ellipse((84,24,172,112), fill=BLUE, outline=DBLUE, width=6); d.pieslice((36,120,220,330), 180,360, fill=BLUE, outline=DBLUE, width=6)
@icon
def delete(im,d): d.ellipse((20,20,236,236), fill=RED, outline=(150,40,36), width=8); d.line([(84,84),(172,172)], fill=WHITE, width=24); d.line([(172,84),(84,172)], fill=WHITE, width=24)
@icon
def openf(im,d):
    d.rounded_rectangle((24,48,128,96), radius=14, fill=DYEL); d.rounded_rectangle((20,72,220,216), radius=16, fill=DYEL)
    d.polygon([(60,112),(248,112),(212,216),(24,216)], fill=(250,214,98), outline=(184,132,30))
@icon
def newfile(im,d): page(im,d); d.ellipse((140,132,244,236), fill=GREEN, outline=WHITE, width=8); d.line([(164,184),(220,184)], fill=WHITE, width=16); d.line([(192,156),(192,212)], fill=WHITE, width=16)
@icon
def back(im,d): d.polygon([(36,128),(136,36),(136,96),(220,96),(220,160),(136,160),(136,220)], fill=GREEN, outline=DGREEN)
@icon
def search(im,d): d.ellipse((28,28,172,172), fill=(210,232,250), outline=DGRAY, width=18); d.line([(160,160),(224,224)], fill=DGRAY, width=28)
@icon
def volume(im,d): d.polygon([(32,96),(88,96),(148,44),(148,212),(88,160),(32,160)], fill=DGRAY); d.arc((120,72,208,184), -50,50, fill=DGRAY, width=14); d.arc((104,40,244,216), -50,50, fill=DGRAY, width=14)
@icon
def desktop(im,d): grad(im,(20,36,236,220),12,(96,170,160),(40,110,120),DGRAY); [d.rounded_rectangle((40+i*48,56,72+i*48,88), radius=6, fill=WHITE) for i in range(3)]; d.rectangle((24,192,232,216), fill=DGRAY)
out = bytearray()
for fn in ICONS:
    im, d = canvas(); fn(im, d)
    out += im.resize((N,N), Image.LANCZOS).tobytes()
open(sys.argv[1],"wb").write(b"FICN"+struct.pack("<II",len(ICONS),N)+out)
print("icons:", len(ICONS), [f.__name__ for f in ICONS])
