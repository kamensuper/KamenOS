/** Generates tileable tissue, packed edges and kraft textures in the browser.
 * makeMaterials provides the shared materials used by all viewing modes. */
import { CanvasTexture, DoubleSide, MeshStandardMaterial, RepeatWrapping, SRGBColorSpace } from 'three';

function texture(width, height, pixel) {
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const context = canvas.getContext('2d');
  const image = context.createImageData(width, height);
  let seed = 1307;
  for (let row = 0; row < height; row++) {
    for (let column = 0; column < width; column++) {
      seed = (Math.imul(1664525, seed) + 1013904223) >>> 0;
      const color = pixel(column / width, row / height, seed / 2 ** 32 - 0.5);
      image.data.set(color, 4 * (row * width + column));
    }
  }
  context.putImageData(image, 0, 0);
  const map = new CanvasTexture(canvas);
  map.colorSpace = SRGBColorSpace;
  map.wrapS = map.wrapT = RepeatWrapping;
  map.anisotropy = 4;
  return map;
}

function tissue(across, along, noise) {
  const horizontal = across * 100, vertical = along * 80;
  const seam = Math.abs(vertical - Math.round(vertical / 80) * 80);
  const slot = Math.abs(across * 32 - Math.round(across * 32)) < 0.34;
  const diagonal = Math.min(...[-1, 1].map(sign => {
    const phase = (horizontal + sign * vertical) / 10;
    return Math.abs(phase - Math.round(phase));
  }));
  const dot = Math.hypot(horizontal / 2.5 - Math.round(horizontal / 2.5),
    vertical / 2.5 - Math.round(vertical / 2.5));
  const quilt = diagonal < .045 ? -15 : diagonal < .078 ? 9 : 0;
  const emboss = dot < .14 ? -18 : dot < .21 ? 8 : 0;
  const shade = 241 + 19 * noise + quilt + emboss - (slot && seam < .43 ? 88 : 0);
  return [shade + 3, shade + 2, shade, slot && seam < .22 ? 0 : 255];
}

function kraft(inside) {
  return texture(512, 512, (across, along, noise) => {
    const spiral = (2 * across + along) % 1;
    const light = inside ? .32 + .68 * Math.exp(-7 * Math.min(across, 1 - across)) : 1;
    const fleck = 34 * noise - (spiral < .006 ? 32 : 0);
    return [(189 + fleck) * light, (139 + fleck) * light, (92 + fleck) * light, 255];
  });
}

export function makeMaterials() {
  const sheet = texture(1024, 1024, tissue);
  const layers = texture(256, 512, (across, along, noise) => {
    const phase = 16 * across + .06 * Math.sin(40 * Math.PI * along);
    const shade = 242 + noise * 16 - 44 * Math.abs(Math.cos(Math.PI * phase)) ** 12
      + 2 * Math.sin(Math.PI * 2 * across);
    return [shade + 5, shade + 3, shade, 255];
  });
  const paper = {map: sheet, bumpMap: sheet, bumpScale: .23, roughness: 1};
  return {
    tissue: new MeshStandardMaterial(paper),
    web: new MeshStandardMaterial({...paper, side: DoubleSide, alphaTest: .35}),
    layers: new MeshStandardMaterial({map: layers, roughness: 1}),
    inner: new MeshStandardMaterial({map: kraft(true)}),
    kraft: new MeshStandardMaterial({map: kraft(false)}),
    rim: new MeshStandardMaterial({color: 0xcba37a})
  };
}
