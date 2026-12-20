/** Bundle the viewer and Three.js license into one offline HTML document. */
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { build } from 'esbuild';

const bundle = await build({entryPoints: ['viewer.mjs'], bundle: true, minify: true,
  target: 'es2020', write: false, legalComments: 'inline'});
const page = await readFile('viewer.html', 'utf8');
const license = await readFile('node_modules/three/LICENSE', 'utf8');
const script = bundle.outputFiles[0].text.replaceAll('</script', '<\\/script');
await mkdir('out/public', {recursive: true});
await writeFile('out/public/model.html', page.replace('<!-- bundle -->',
  () => `<!-- ${license} -->\n<script>${script}</script>`));
