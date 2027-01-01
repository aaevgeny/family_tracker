import { cp, mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const out = resolve(root, 'dist');
await mkdir(out, { recursive: true });
for (const file of ['index.html', 'styles.css', 'app.js']) {
  await cp(resolve(root, file), resolve(out, file));
}
const apiBase = (process.env.VITE_API_BASE_URL || '').replace(/\\/g, '\\\\').replace(/'/g, "\\'");
await writeFile(resolve(out, 'app-config.js'), `window.UGOVORKA_API_BASE = '${apiBase}';\n`);
console.log(`Built ${out}; API base: ${apiBase || '(same origin)'}`);
