/** Interactive viewer for the study's catalogue design. start sets up the
 * orbit camera and connects the fill, cutaway and metre-scale export controls. */
import { DirectionalLight, HemisphereLight, OrthographicCamera, Scene, Spherical, Vector3,
  WebGLRenderer } from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { GLTFExporter } from 'three/addons/exporters/GLTFExporter.js';
import { makeMaterials } from './materials.mjs';
import { buildRoll, radiusAt } from './model.mjs';

const element = id => document.getElementById(id);
const message = element('message');

async function download(model) {
  const copy = model.clone();
  copy.scale.setScalar(.001);
  const binary = await new GLTFExporter().parseAsync(copy, {binary: true});
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([binary], {type: 'model/gltf-binary'}));
  link.download = 'tissue-roll.glb';
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}

function start() {
  const canvas = element('model');
  const renderer = new WebGLRenderer({canvas, alpha: true, antialias: true});
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  const scene = new Scene();
  const camera = new OrthographicCamera(-1, 1, 1, -1, 1, 1200);
  const controls = new OrbitControls(camera, canvas);
  controls.enablePan = false;
  controls.minZoom = .7;
  controls.maxZoom = 4;
  controls.autoRotateSpeed = 2.5;
  const view = new Vector3(290, 160, 325);
  const key = new DirectionalLight(0xfff6e7, 2.0);
  key.position.set(-2, 4, 2);
  const rim = new DirectionalLight(0xfff9ee, 1.25);
  rim.position.set(3, 1, -3);
  scene.add(key, rim, new HemisphereLight(0xe9f4ff, 0xacbec9, 1.9));
  const materials = makeMaterials();
  let model;
  let cut = false;

  function draw() {
    renderer.render(scene, camera);
  }

  function resize() {
    const width = canvas.clientWidth, height = canvas.clientHeight;
    const scale = Math.max((cut ? 178 : 199) / width, (cut ? 172 : 220) / height);
    camera.left = -width * scale / 2;
    camera.right = -camera.left;
    camera.top = height * scale / 2;
    camera.bottom = -camera.top;
    camera.updateProjectionMatrix();
    renderer.setSize(width, height, false);
    draw();
  }

  function update() {
    const fraction = Number(element('fill').value) / 100;
    if (model) {
      scene.remove(model);
      model.children.forEach(mesh => mesh.geometry.dispose());
    }
    model = buildRoll(materials, fraction, cut);
    scene.add(model);
    element('diameter').textContent = `Ø ${(2 * radiusAt(fraction)).toFixed(1)} mm`;
    element('remaining').textContent = `${Math.round(100 * fraction)}%`;
    draw();
  }

  function home() {
    controls.target.set(0, cut ? 0 : -15, cut ? 0 : 17);
    camera.position.copy(controls.target).add(view);
    camera.zoom = 1;
    controls.update();
    resize();
  }

  function changeSection(enabled) {
    cut = enabled;
    element('section').setAttribute('aria-pressed', String(cut));
    update();
    home();
  }

  function spin(enabled) {
    controls.autoRotate = enabled;
    element('rotate').setAttribute('aria-pressed', String(enabled));
    let previous = performance.now();
    renderer.setAnimationLoop(enabled ? time => {
      controls.update(Math.min(.1, (time - previous) / 1000));
      previous = time;
    } : null);
  }

  function zoom(factor) {
    camera.zoom = Math.min(controls.maxZoom, Math.max(controls.minZoom, camera.zoom * factor));
    camera.updateProjectionMatrix();
    draw();
  }

  canvas.onkeydown = event => {
    const step = Math.PI / 24;
    const orbit = new Spherical().setFromVector3(camera.position.clone().sub(controls.target));
    switch (event.key) {
      case 'ArrowLeft': orbit.theta -= step; break;
      case 'ArrowRight': orbit.theta += step; break;
      case 'ArrowUp': orbit.phi -= step; break;
      case 'ArrowDown': orbit.phi += step; break;
      default: return;
    }
    event.preventDefault();
    orbit.makeSafe();
    camera.position.setFromSpherical(orbit).add(controls.target);
    controls.update();
  };
  element('plus').onclick = () => zoom(1.2);
  element('minus').onclick = () => zoom(1 / 1.2);
  element('fill').oninput = update;
  element('section').onclick = () => changeSection(!cut);
  element('rotate').onclick = () => spin(!controls.autoRotate);
  element('reset').onclick = () => {
    spin(false);
    element('fill').value = 100;
    changeSection(false);
    message.hidden = true;
  };
  element('save').onclick = async () => {
    try {
      await download(model);
      message.hidden = true;
    } catch {
      message.textContent = 'Export failed. Try Save GLB again or open the viewer in a separate window.';
      message.hidden = false;
    }
  };
  controls.addEventListener('change', draw);
  changeSection(false);
  new ResizeObserver(resize).observe(canvas);
  message.hidden = true;
}

try {
  start();
} catch (error) {
  message.textContent = 'This viewer needs WebGL 2. Open the model in a WebGL-enabled browser.';
  console.error(error);
}
