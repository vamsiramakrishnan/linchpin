// Plans a TypeScript map. `linchpin load` runs it with Node.js in a copy of the repository, before
// `scip-typescript`, which skips what it can't work out and doesn't say so.
//
// It prints JSON: the project files to map, in order, the source files that miss something they
// import, directly or through other files, one example, and the packages with their folders. Where the repository's own settings
// don't do, it writes a project file of its own, and it names packages that have no name.
import fs from 'node:fs'
import { createRequire, isBuiltin } from 'node:module'
import path from 'node:path'

const [program, root, repo] = process.argv.slice(2)
const places = process.env.PATH.split(path.delimiter).map(dir => path.join(dir, program))
const indexer = program.includes(path.sep) ? program : places.find(place => fs.existsSync(place))
// Read the code with the TypeScript that `scip-typescript` uses.
const ts = createRequire(fs.realpathSync(indexer))('typescript')

const OURS = 'tsconfig.linchpin'
const SKIP = new Set(['.git', 'node_modules', 'vendor', 'testdata', 'dist', 'build', 'target'])
const isConfig = name => /^[tj]sconfig(\..+)?\.json$/.test(name) && !name.startsWith(OURS)
const isSource = name => /\.[mc]?tsx?$/.test(name) && !/\.d\.([^/]+\.)?[mc]?ts$/.test(name)

const sources = []
const configs = []
const packages = new Map() // name -> { dir, json }, or null if two folders have it
const homes = new Set() // the folders of these packages
const walk = dir => {
  const entries = fs.readdirSync(dir, { withFileTypes: true })
  entries.sort((a, b) => (a.name < b.name ? -1 : 1))
  for (const entry of entries) {
    const file = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      if (!SKIP.has(entry.name)) walk(file)
    } else if (!entry.isFile()) {
      continue
    } else if (entry.name === 'package.json') {
      const json = named(file, dir === root ? repo : undefined)
      if (json) homes.add(dir)
      if (json) addPackage(dir, json)
    } else if (isConfig(entry.name)) {
      configs.push(file)
    } else if (isSource(entry.name)) {
      sources.push(file)
    }
  }
}
// A map tells apart what two packages define by the package's name and version. An application
// often has neither, so give it some. Returns nothing for a folder that is only a part of a package.
const named = (file, name) => {
  let json
  try {
    json = JSON.parse(fs.readFileSync(file, 'utf8'))
  } catch {}
  if (json === null || typeof json !== 'object') json = {}
  const known = typeof json.name === 'string' && json.name !== ''
  if (!known && !name) return undefined
  if (!known || typeof json.version !== 'string') {
    json = { ...json, name: known ? json.name : name }
    if (typeof json.version !== 'string') json.version = '0.0.0'
    fs.writeFileSync(file, JSON.stringify(json))
  }
  return json
}
// A copy of a package, for example in test data, is usually deeper down.
const addPackage = (dir, json) => {
  const other = packages.get(json.name)
  if (other === undefined || (other && depth(dir) < depth(other.dir))) {
    packages.set(json.name, { dir, json })
  } else if (other && depth(dir) === depth(other.dir)) {
    packages.set(json.name, null)
  }
}
const depth = file => file.split(path.sep).length
const top = path.join(root, 'package.json')
if (!fs.existsSync(top)) fs.writeFileSync(top, '{}')
walk(root)

// The nearest settings count, as in an editor, and `tsconfig.json` before others next to it.
const plain = file => (path.basename(file) === 'tsconfig.json' ? 0 : 1)
configs.sort((a, b) => depth(b) - depth(a) || plain(a) - plain(b) || (a < b ? -1 : 1))

const host = { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => {} }
const parse = file => ts.getParsedCommandLineOfConfigFile(file, {}, host)

const projects = []
const left = new Set(sources)
for (const config of configs) {
  const parsed = parse(config)
  const files = parsed?.fileNames.filter(file => left.has(file)) ?? []
  if (files.length > 0) {
    const ours = parsed.errors.length > 0 || !homes.has(path.dirname(config))
    projects.push({ config, options: parsed.options, files, ours })
    files.forEach(file => left.delete(file))
  }
}

// Files that no project lists, often tests and settings, still use the rest.
const DEFAULTS = {
  allowSyntheticDefaultImports: true,
  jsx: ts.JsxEmit.Preserve,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  skipLibCheck: true,
  strict: true,
  target: ts.ScriptTarget.ESNext,
}
const byConfig = new Map()
for (const file of left) {
  let dir = path.dirname(file)
  while (dir !== root && !fs.existsSync(path.join(dir, 'tsconfig.json'))) dir = path.dirname(dir)
  byConfig.set(dir, [...(byConfig.get(dir) ?? []), file])
}
for (const [dir, files] of byConfig) {
  const config = path.join(dir, 'tsconfig.json')
  const options = fs.existsSync(config) ? parse(config)?.options : undefined
  const given = options ?? { ...DEFAULTS, configFilePath: config }
  projects.push({ config, options: given, files, ours: true })
}

// A package of this repository often leads to files that only a build makes. Lead to its code.
const sourceOf = (target, { dir }) => {
  const plainPath = target.replace(/^\.\//, '')
  const stem = plainPath.replace(/(\.d)?\.[mc]?[jt]sx?$/, '')
  // `dist/esm/a/b.js` may come from `src/a/b.ts`, `a/b.ts` and so on.
  const parts = stem.split('/')
  const stems = parts.flatMap((_, at) => {
    const rest = parts.slice(at).join('/')
    return at === 0 ? [rest, `src/${rest}`] : [`src/${rest}`, rest]
  })
  for (const stem of stems) {
    for (const end of ['.ts', '.tsx', '.mts', '.cts', '/index.ts', '/index.tsx']) {
      const file = path.join(dir, stem + end)
      if (isSource(file) && fs.existsSync(file)) return file
    }
  }
  return undefined
}
const targets = value =>
  typeof value === 'string'
    ? [value]
    : value && typeof value === 'object'
      ? Object.values(value).flatMap(targets)
      : []
const ownSource = name => {
  const [, base, , rest] = name.match(/^((@[^/]+\/)?[^/]+)(?:\/(.+))?$/) ?? []
  const own = packages.get(base)
  if (!own) return undefined
  const { json } = own
  const key = rest ? `./${rest}` : '.'
  const found = []
  const exports = json.exports
  if (exports !== undefined) {
    const keyed = typeof exports === 'object' && Object.keys(exports).some(k => k.startsWith('.'))
    for (const [pattern, value] of Object.entries(keyed ? exports : { '.': exports })) {
      const [before, after] = pattern.split('*')
      if (pattern === key) {
        found.push(...targets(value))
      } else if (after !== undefined && key.startsWith(before) && key.endsWith(after)) {
        const star = key.slice(before.length, key.length - after.length)
        found.push(...targets(value).map(t => t.replaceAll('*', star)))
      }
    }
  }
  if (rest) {
    found.push(rest)
  } else {
    found.push(...[json.source, json.types, json.typings, json.module, json.main].filter(Boolean), 'src/index')
    found.push('index')
  }
  for (const target of found) {
    const file = sourceOf(target, own)
    if (file) return file
  }
  return undefined
}

const cache = new Map()
const compile = ({ options, files }) => {
  const own = ts.createCompilerHost(options)
  const read = own.getSourceFile
  own.getSourceFile = (file, version, ...rest) => {
    const key = `${file} ${version.languageVersion ?? version} ${version.impliedNodeFormat}`
    if (!cache.has(key)) cache.set(key, read(file, version, ...rest))
    return cache.get(key)
  }
  return ts.createProgram(files, options, own)
}
// The names of modules that a file imports, and the names it takes from them.
const imports = file => {
  const modules = []
  const names = []
  const visit = node => {
    const from = ts.isImportDeclaration(node) || ts.isExportDeclaration(node)
    if (from && node.moduleSpecifier) modules.push(node.moduleSpecifier)
    if (ts.isExternalModuleReference(node)) modules.push(node.expression)
    if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) {
      modules.push(node.argument.literal)
    }
    if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      modules.push(...node.arguments.slice(0, 1))
    }
    if (ts.isImportSpecifier(node) || (ts.isExportSpecifier(node) && node.parent.parent.moduleSpecifier)) {
      names.push([node.name, node.parent.parent.moduleSpecifier ?? node.parent.parent.parent.moduleSpecifier])
    }
    ts.forEachChild(node, visit)
  }
  visit(file)
  return { modules: modules.filter(ts.isStringLiteralLike), names }
}
const importers = new Map() // file -> the files that import it
// What these files import and can't be found: file -> names.
const unresolved = project => {
  const made = compile(project)
  const checker = made.getTypeChecker()
  const missing = new Map()
  const add = (file, name) => missing.set(file, [...(missing.get(file) ?? []), name])
  for (const name of project.files) {
    const file = made.getSourceFile(name)
    if (!file) continue
    const { modules, names } = imports(file)
    const untyped = new Set()
    for (const node of modules) {
      const found = checker.getSymbolAtLocation(node)
      for (const { fileName } of found?.declarations?.map(d => d.getSourceFile()) ?? []) {
        importers.set(fileName, (importers.get(fileName) ?? new Set()).add(name))
      }
      if (found) continue
      untyped.add(node.text)
      // A script, or code without types. Nothing is known about it, and an editor has no more.
      const modes = [ts.ModuleKind.ESNext, ts.ModuleKind.CommonJS]
      const resolve = mode =>
        ts.resolveModuleName(node.text, name, project.options, ts.sys, undefined, undefined, mode)
      if (!isBuiltin(node.text) && !modes.some(mode => resolve(mode).resolvedModule)) {
        add(name, node.text)
      }
    }
    // The module can be there without the name, because an install script would have made it.
    for (const [node, from] of names) {
      const symbol = checker.getSymbolAtLocation(node)
      if (untyped.has(from.text) || !symbol || !(symbol.flags & ts.SymbolFlags.Alias)) continue
      const target = checker.getAliasedSymbol(symbol)
      if (target.escapedName === 'unknown' && !target.declarations) {
        add(name, `${node.parent.propertyName?.text ?? node.text} from ${from.text}`)
      }
    }
  }
  return missing
}

const relative = file => path.relative(root, file).split(path.sep).join('/')
const partial = new Map()
const order = []
for (const [at, project] of projects.entries()) {
  let missing = unresolved(project)
  const paths = {}
  for (const name of new Set([...missing.values()].flat())) {
    const file = ownSource(name)
    if (file) paths[name] = [file]
  }
  if (Object.keys(paths).length > 0) {
    const { baseUrl, pathsBasePath, paths: theirs = {} } = project.options
    const from = baseUrl ?? pathsBasePath ?? path.dirname(project.config)
    const old = Object.entries(theirs).map(([k, v]) => [k, v.map(t => path.resolve(from, t))])
    project.options.paths = { ...Object.fromEntries(old), ...paths }
    project.ours = true
    missing = unresolved(project)
  }
  if (project.ours) {
    // The names in the map start at the package only if the project file is there or further up.
    let home = path.dirname(project.config)
    while (!homes.has(home)) home = path.dirname(home)
    const file = path.join(home, `${OURS}.${at}.json`)
    const typeRoots = ts.getEffectiveTypeRoots(project.options, ts.sys)
    const whole = { options: { ...project.options, typeRoots }, fileNames: project.files, errors: [] }
    const { compilerOptions } = ts.convertToTSConfig(whole, file, host)
    fs.writeFileSync(file, JSON.stringify({ compilerOptions, files: project.files }))
    order.push(relative(file))
  } else {
    order.push(relative(project.config))
  }
  for (const [file, names] of missing) partial.set(file, names)
}
const [example] = partial
// What a file misses is also missing for the files that use it.
const all = new Set(partial.keys())
for (const file of all) importers.get(file)?.forEach(user => all.add(user))
const example_text = example && `${relative(example[0])} imports ${example[1][0]}, which isn't there`
console.log(
  JSON.stringify({
    projects: order,
    partial: [...all].map(relative).sort(),
    missing: partial.size,
    problem: example_text ?? null,
    packages: Object.fromEntries(
      [...packages]
        .filter(([, own]) => own)
        .map(([name, { dir, json }]) => [name, { folder: relative(dir), version: json.version }]),
    ),
  }),
)
