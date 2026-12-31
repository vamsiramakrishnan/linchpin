// Loads two small TypeScript repositories with the real `npm` and `scip-typescript`, and asks who uses
// what. The Rust tests have stand-ins for both, so they can't tell if the script that plans a map
// (`src/ts_projects.mjs`) understands TypeScript's settings.
//
// usage: node ci/typescript.mjs [path of linchpin]
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const linchpin = path.resolve(process.argv[2] ?? 'target/release/linchpin')
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'linchpin-ts-'))
process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }))

const json = value => JSON.stringify(value)
const files = {
  // Neither the workspace nor the application has a name and a version.
  'package.json': json({ private: true, workspaces: ['packages/*'] }),
  'tsconfig.base.json': json({ compilerOptions: { strict: true, module: 'esnext' } }),
  // The library leads to files that only a build makes.
  'packages/lib/package.json': json({
    name: '@x/lib',
    version: '1.0.0',
    exports: { '.': { types: './dist/index.d.ts' }, './*': './dist/*.js' },
  }),
  // The project file is below `package.json`, and its settings are elsewhere.
  'packages/lib/src/tsconfig.json': json({ extends: '../../../tsconfig.base.json' }),
  'packages/lib/src/index.ts': 'export function calc() {}\nexport class Box {}\n',
  'packages/lib/src/extra/more.ts': 'export function more() {}\n',
  // An example with a copy of the library's name isn't the library.
  'packages/lib/examples/copy/package.json': json({ name: '@x/lib', version: '9.0.0' }),
  'packages/app/package.json': json({ name: 'app' }),
  'packages/app/tsconfig.json': json({
    extends: '../../tsconfig.base.json',
    compilerOptions: { moduleResolution: 'bundler', paths: { '~/*': ['./src/*'] } },
    include: ['src'],
  }),
  'packages/app/src/main.ts': [
    "import { calc } from '@x/lib'",
    "import { more } from '@x/lib/extra/more'",
    "import { help } from '~/help'",
    "import { readFileSync } from 'node:fs'",
    'calc()',
    'more()',
    'help()',
    'readFileSync',
  ].join('\n'),
  'packages/app/src/help.ts': 'export function help() {}\n',
  // No project has this one.
  'packages/app/test/main.test.ts': "import { calc } from '@x/lib'\ncalc()\n",
  // This one has a setting that doesn't exist.
  'packages/odd/package.json': json({ name: 'odd', version: '1.0.0' }),
  'packages/odd/tsconfig.json': json({ extends: './nowhere.json', compilerOptions: { odd: 1 } }),
  'packages/odd/a.ts': "import { gone } from './made-by-a-build'\nexport const x = gone()\n",
  'packages/odd/b.ts': "import { x } from './a'\nimport { calc, Nope } from '@x/lib'\nx.calc()\n",
  'packages/odd/c.ts': "import { calc } from '@x/lib'\ncalc()\n",
}
const write = (folder, files) => {
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(folder, file)), { recursive: true })
    fs.writeFileSync(path.join(folder, file), text)
  }
}
const commit = repo => {
  const who = ['-c', 'user.name=t', '-c', 'user.email=t@example.org']
  const git = (...args) => execFileSync('git', [...who, ...args], { cwd: repo })
  git('init', '-q')
  git('add', '-A')
  git('commit', '-qm', 'x')
}
write(path.join(dir, 'a', 'web'), files)
commit(path.join(dir, 'a', 'web'))

// Another repository uses the library as it is published: compiled, and in one file.
const shop = path.join(dir, 'a', 'shop')
const published = path.join(dir, 'published')
write(published, {
  'package.json': files['packages/lib/package.json'],
  'dist/index.d.ts': 'export declare function calc(): void;\nexport declare class Box {}\n',
  'dist/extra/more.d.ts': 'export declare function more(): void;\n',
  'dist/extra/more.js': '',
})
write(shop, {
  'package.json': json({ name: 'shop', dependencies: { '@x/lib': 'file:x-lib-1.0.0.tgz' } }),
  'tsconfig.json': json({ compilerOptions: { module: 'esnext', moduleResolution: 'bundler' } }),
  'cart.ts': "import { calc } from '@x/lib'\nimport { more } from '@x/lib/extra/more'\ncalc()\nmore()\n",
})
execFileSync('npm', ['pack', '--silent', '--pack-destination', shop], { cwd: published })
commit(shop)

const ask = (...args) => {
  const env = { ...process.env, LINCHPIN_DB: path.join(dir, 'db.sqlite') }
  const { stdout, stderr } = spawnSync(linchpin, args, { cwd: dir, env, encoding: 'utf8' })
  assert.notEqual(stdout, '', stderr)
  return JSON.parse(stdout)
}
const report = ask('load', './a/web', './a/shop')
assert.deepEqual(report.unindexed, [], json(report))
assert.deepEqual(report.text_only, [], json(report))
assert.deepEqual(report.unknown_versions, [], json(report))
const [hole] = report.partly_loaded
assert.equal(hole.files, 2, json(report))
assert.equal(hole.reason, "packages/odd/a.ts imports ./made-by-a-build, which isn't there")

const users = (file, line, column) => {
  const at = ['--file', file, '--line', `${line}`, '--column', `${column}`]
  const answer = ask('refs', '--view', 'main', '--repo', 'a/web', ...at)
  const place = r => (r.repo === 'a/shop' ? 'shop/' : '') + r.file.replace('packages/', '')
  const places = answer.results.map(r => `${place(r)}:${r.line}`).sort()
  const doubts = answer.gaps.map(gap => `${gap.code} ${gap.target.split('//packages/')[1]}`)
  return [places, doubts]
}
const calc = ['app/src/main.ts:1', 'app/src/main.ts:5']
calc.push('app/test/main.test.ts:1', 'app/test/main.test.ts:2')
calc.push('odd/b.ts:2', 'odd/c.ts:1', 'odd/c.ts:2', 'shop/cart.ts:1', 'shop/cart.ts:3')
// `x.calc()` may be this function, because nobody can tell what `x` is.
const doubt = ['SKIPPED_FILE_MATCH odd/b.ts']
assert.deepEqual(users('packages/lib/src/index.ts', 1, 17), [calc, doubt])
assert.deepEqual(users('packages/lib/src/index.ts', 2, 14), [[], []])
const main = line => `app/src/main.ts:${line}`
assert.deepEqual(users('packages/lib/src/extra/more.ts', 1, 17), [
  [main(2), main(6), 'shop/cart.ts:2', 'shop/cart.ts:4'],
  [],
])
assert.deepEqual(users('packages/app/src/help.ts', 1, 17), [[main(3), main(7)], []])
console.log('ci/typescript.mjs: PASS')
