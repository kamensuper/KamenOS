#!/usr/bin/env python3
# Generates the stock KamenOS wallpapers as 24-bit BMP files (skips files that already exist).
import sys, os, math, random
from PIL import Image, ImageDraw, ImageFilter
out = sys.argv[1]; os.makedirs(out, exist_ok=True); W, H = 1280, 720
def vgrad(stops):
    im = Image.new("RGB",(W,H)); d = ImageDraw.Draw(im)
    for y in range(H):
        t = y/(H-1)*(len(stops)-1); i = min(int(t), len(stops)-2); f = t-i
        d.line([(0,y),(W,y)], fill=tuple(int(stops[i][k]+(stops[i+1][k]-stops[i][k])*f) for k in range(3)))
    return im
def hills(name, sky, cols, seed, sun=None):
    random.seed(seed); im = vgrad(sky); d = ImageDraw.Draw(im)
    if sun: 
        glow = Image.new("RGB",(W,H),(0,0,0)); gd = ImageDraw.Draw(glow); gd.ellipse((sun[0]-130,sun[1]-130,sun[0]+130,sun[1]+130), fill=sun[2])
        im = Image.composite(im, im, Image.new("L",(W,H),255)); im = Image.blend(im, Image.eval(Image.merge("RGB",[a for a in glow.filter(ImageFilter.GaussianBlur(60)).split()]), lambda v: v), 0.0)
        from PIL import ImageChops; im = ImageChops.add(im, glow.filter(ImageFilter.GaussianBlur(70))); d = ImageDraw.Draw(im); d.ellipse((sun[0]-46,sun[1]-46,sun[0]+46,sun[1]+46), fill=sun[3])
    for i,c in enumerate(cols):
        base = H*(0.46+0.11*i); a1,a2 = random.uniform(30,70), random.uniform(10,30); p1,p2 = random.uniform(0,6), random.uniform(0,6); f1,f2 = random.uniform(.003,.006), random.uniform(.011,.02)
        d.polygon([(x, base+a1*math.sin(x*f1+p1)+a2*math.sin(x*f2+p2)) for x in range(0,W+8,8)]+[(W,H),(0,H)], fill=c)
    im.filter(ImageFilter.GaussianBlur(0.8)).save(os.path.join(out,name))
def strata(name):
    # sedimentary bands: wavy horizontal layers in sandstone and iron-red tones, fine grain on top
    random.seed(21); im = Image.new("RGB",(W,H)); d = ImageDraw.Draw(im)
    pal = [(196,150,98),(172,118,72),(214,176,124),(150,96,62),(186,134,86),(224,192,142),(138,88,58),(204,160,108)]
    y = -40; k = 0
    while y < H + 40:
        th = random.randint(26,78); c = pal[k % len(pal)]; k += 1
        a1, a2 = random.uniform(6,22), random.uniform(2,8); p1, p2 = random.uniform(0,6), random.uniform(0,6)
        d.polygon([(x, y+a1*math.sin(x*.004+p1)+a2*math.sin(x*.017+p2)) for x in range(-8,W+16,8)]+[(W+8,H+80),(-8,H+80)], fill=c)
        y += th
    for _ in range(26000):
        x,yy = random.randrange(W), random.randrange(H); r,g,b = im.getpixel((x,yy)); j = random.randint(-10,10)
        d.point((x,yy), fill=(max(0,min(255,r+j)),max(0,min(255,g+j)),max(0,min(255,b+j))))
    im.filter(ImageFilter.GaussianBlur(0.6)).save(os.path.join(out,name))
def basalt(name):
    # hexagonal columns seen from above, each its own shade of dark grey, lit from the top left
    random.seed(33); im = Image.new("RGB",(W,H),(14,15,16)); d = ImageDraw.Draw(im); R = 46; dx = R*math.sqrt(3); dy = R*1.5
    for row in range(-1, int(H/dy)+3):
        for col in range(-1, int(W/dx)+3):
            cx = col*dx + (dx/2 if row % 2 else 0); cy = row*dy
            v = random.randint(40,88) + int(26*(1-(cx/W+cy/H)/2)); tint = random.randint(-4,6)
            pts = [(cx+(R-3)*math.cos(math.radians(60*i+30)), cy+(R-3)*math.sin(math.radians(60*i+30))) for i in range(6)]
            d.polygon(pts, fill=(v, v+1, v+tint+2))
            d.line(pts[3:]+[pts[3]][:0] if False else [pts[3],pts[4],pts[5]], fill=(min(255,v+22),min(255,v+22),min(255,v+24)), width=2)
    im.filter(ImageFilter.GaussianBlur(0.7)).save(os.path.join(out,name))
def facets(name):
    random.seed(11); im = Image.new("RGB",(W,H)); d = ImageDraw.Draw(im); step = 160
    pts = [[(x*step+random.randint(-50,50), y*step+random.randint(-50,50)) for x in range(-1,W//step+3)] for y in range(-1,H//step+3)]
    for y in range(len(pts)-1):
        for x in range(len(pts[0])-1):
            for tri in ((pts[y][x],pts[y][x+1],pts[y+1][x]),(pts[y][x+1],pts[y+1][x+1],pts[y+1][x])):
                cx = sum(p[0] for p in tri)/3/W; cy = sum(p[1] for p in tri)/3/H; j = random.uniform(-.07,.07)
                v = max(0,min(1,.30+.26*(1-cx)*(1-cy)+.12*cy+j)); d.polygon(tri, fill=(int(255*v*1.04), int(255*v*0.98), int(255*v*0.94)))
    im.save(os.path.join(out,name))
jobs = {"canyon.bmp": lambda n: hills(n,[(250,214,160),(238,170,110),(204,112,76),(120,60,52)],[(166,92,64),(138,74,52),(108,58,44),(78,44,36),(48,30,28)],5,(360,330,(120,70,34),(255,236,190))),
        "strata.bmp": strata, "basalt.bmp": basalt, "facets.bmp": facets}
for n,fn in jobs.items():
    if not os.path.exists(os.path.join(out,n)): fn(n)
