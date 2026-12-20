/** Millimetre geometry for the roll viewer and GLB export. buildRoll creates
 * the tube, wound body, section faces and hanging web at a given fill. */
import { BufferGeometry, Float32BufferAttribute, Group, Mesh } from 'three';

export const dimensions = Object.freeze({ outer: 48, core: 16, bore: 14.6, width: 100,
  pitch: 80, gauge: 0.2, leader: 104 });
const { outer, core, bore, width, pitch, gauge, leader } = dimensions;
const turn = 2 * Math.PI;
const peel = 0.32;

export function radiusAt(fraction) {
  return Math.sqrt(core ** 2 + fraction * (outer ** 2 - core ** 2));
}

function surface(columns, rows, sample, reverse = false) {
  const positions = [], coords = [], indices = [];
  for (let row = 0; row <= rows; row++) {
    for (let column = 0; column <= columns; column++) {
      const [point, uv] = sample(column / columns, row / rows);
      positions.push(...point);
      coords.push(...uv);
      if (!row || !column) continue;
      const end = row * (columns + 1) + column;
      const start = end - columns - 2;
      indices.push(start, start + 1, end, start, end, end - 1);
    }
  }
  const geometry = new BufferGeometry();
  geometry.setAttribute('position', new Float32BufferAttribute(positions, 3));
  geometry.setAttribute('uv', new Float32BufferAttribute(coords, 2));
  geometry.setIndex(reverse ? indices.reverse() : indices);
  geometry.computeVertexNormals();
  return geometry;
}

function polar(axial, radius, angle) {
  return [axial, radius * Math.sin(angle), radius * Math.cos(angle)];
}

function hangingWeb(radius) {
  const rows = 128;
  const path = [[radius * Math.sin(peel), radius * Math.cos(peel)]];
  for (let index = 1; index <= rows; index++) {
    const fraction = (index - 0.5) / rows;
    const angle = peel + 0.94 * fraction ** 5 - 0.23 * Math.sin(Math.PI * fraction);
    const [height, depth] = path[index - 1];
    path.push([height - leader / rows * Math.cos(angle), depth + leader / rows * Math.sin(angle)]);
  }
  return surface(96, rows, (across, along) => {
    const [height, depth] = path[Math.round(along * rows)];
    const ripple = Math.cos(turn * across * 1.35) + 0.35 * Math.sin(turn * across * 3);
    const curl = along ** 3 * (3 * (2 * across - 1) ** 2 + ripple);
    return [[width * (across - 0.5), height + 1.5 * curl, depth + curl],
      [across, (leader * (1 - along)) / pitch]];
  }, true);
}

export function buildRoll(materials, fraction = 1, cut = false) {
  const model = new Group();
  model.name = cut ? 'Winding section' : 'Tissue roll';
  const radius = radiusAt(fraction);
  const first = cut ? peel + Math.PI / 2 : peel;
  const span = turn + peel - first;
  const add = (name, material, geometry) => {
    const mesh = new Mesh(geometry, material);
    mesh.name = name;
    model.add(mesh);
  };
  function tube(size, inside) {
    return surface(32, 144, (across, around) => [
      polar(width * (across - 0.5), size, turn * around), [across, around]
    ], inside);
  }
  add('Cardboard bore', materials.inner, tube(bore, true));
  add('Cardboard tube', materials.kraft, tube(core, false));
  for (const side of [-1, 1]) {
    const label = side > 0 ? 'Right' : 'Left';
    const axial = side * width / 2;
    add(`${label} core rim`, materials.rim, surface(1, 144, (across, around) => [
      polar(axial, bore + (core - bore) * across, turn * around), [across, around]
    ], side > 0));
    add(`${label} paper edge`, materials.layers, surface(4, 256, (across, around) => {
      const depth = (radius - core) * across;
      return [polar(axial, core + depth, first + around * span), [depth / (gauge * 16), around]];
    }, side > 0));
  }
  add('Wound paper', materials.tissue, surface(8, 256, (across, around) => {
    const angle = first + around * span;
    return [polar(width * (across - 0.5), radius, angle),
      [across, (leader + (angle - peel) * radius) / pitch]];
  }));
  if (cut) {
    for (const angle of [first, peel]) {
      add(angle === peel ? 'Lower section' : 'Upper section', materials.layers,
        surface(8, 4, (across, along) => {
          const depth = (radius - core) * along;
          return [polar(width * (across - 0.5), core + depth, angle), [depth / (gauge * 16), across]];
        }, angle === peel));
    }
  } else {
    add('Perforated leader', materials.web, hangingWeb(radius));
  }
  return model;
}
