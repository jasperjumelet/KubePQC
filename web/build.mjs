import { build } from 'esbuild'
import { copyFile, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

const outdir = process.argv.includes('--preview') ? '.preview' : '../cmd/kubepqc/ui'
const bundle = await build({
  entryPoints: { console: 'src/main.jsx' },
  metafile: true,
  outdir, bundle: true, minify: true,
  jsx: 'automatic', target: 'es2022',
  loader: { '.woff2': 'file' },
  assetNames: '[name]', legalComments: 'inline',
})
await copyFile('../docs/assets/mark.svg', join(outdir, 'mark.svg'))
const licenses = await Promise.all(['react', 'react-dom', 'scheduler', 'lucide-react', '@fontsource-variable/geist']
  .map(async name => name + '\n' + await readFile('node_modules/' + name + '/LICENSE', 'utf8')))
await writeFile(join(outdir, 'licenses.txt'), licenses.join('\n\n'))
await writeFile(join(outdir, 'index.html'), `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>KubePQC · Cluster inventory</title>
  <link rel="icon" href="/mark.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/console.css">
  <script defer src="/console.js"></script>
</head>
<body>
  <div id="root"></div>
  <noscript>Enable JavaScript to view the cluster inventory or <a href="/api/report">open the JSON report</a>.</noscript>
</body>
</html>
`)

export const assets = [...Object.keys(bundle.metafile.outputs), join(outdir, 'index.html'), join(outdir, 'mark.svg')]
