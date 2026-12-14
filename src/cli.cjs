#!/usr/bin/env node
'use strict'

// dsh-workspace-audit-cli
// Standalone Windows x86-64 CLI (also runs under plain Node).
// Reads DSH session logs, lists conversations and files no stored
// conversation ever used, then lets the user delete a selection.

const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const zlib = require('node:zlib')
const readline = require('node:readline')

const VERSION = '0.1.0'
const AUTHOR = 'user-miao-jy'
const MAKER = 'DeepSeek Harness (deepseek-flash)'
const AI_NOTE = 'AI 生成，人工审阅'
const ZSTD_MAGIC = 0xfd2fb528

function bannerText() {
  return '作者: ' + AUTHOR + '  ·  制作工具: ' + MAKER + '  ·  ' + AI_NOTE
}

function printBanner(jsonMode) {
  // JSON consumers need stdout to stay parseable; send the banner to stderr.
  if (jsonMode) console.error(bannerText())
  else console.log(bannerText())
}

// Set when the exe is launched with no arguments from a console (double-click):
// the console window would otherwise close as soon as the program finishes.
let pauseAtExit = false

async function maybePause() {
  if (!pauseAtExit || !process.stdin.isTTY) return
  pauseAtExit = false
  process.stdout.write('\n按回车键退出...')
  await new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout })
    let settled = false
    const done = () => {
      if (settled) return
      settled = true
      rl.close()
      resolve()
    }
    rl.once('line', done)
    rl.once('close', done)
  })
}
const SKIP_MAGIC_MIN = 0x184d2a50
const SKIP_MAGIC_MAX = 0x184d2a5f
const SESSION_FILE_RE = /^session(?:\.v(\d+))?\.jsonl(?:\.zstd)?$/
const BOUNDARY_RE = /[a-z0-9_.-]/
const DEFAULT_EXCLUDE = ['.git', 'node_modules', '.svn', '.hg', '.dsh-audit-trash']

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

function dshHome() {
  return process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
}

function normalizePath(value) {
  const resolved = path.resolve(value)
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved
}

function isInside(base, target) {
  const b = normalizePath(base)
  const t = normalizePath(target)
  return t === b || t.startsWith(b + path.sep)
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B'
  if (bytes >= 1024 ** 3) return (bytes / 1024 ** 3).toFixed(2) + ' GB'
  if (bytes >= 1024 ** 2) return (bytes / 1024 ** 2).toFixed(1) + ' MB'
  if (bytes >= 1024) return Math.round(bytes / 1024) + ' KB'
  return bytes + ' B'
}

function formatDate(ms) {
  if (!ms) return '-'
  try {
    return new Date(ms).toLocaleString('sv-SE', { hour12: false }).slice(0, 16)
  } catch {
    return new Date(ms).toISOString().slice(0, 16).replace('T', ' ')
  }
}

function padEnd(value, width) {
  const text = String(value)
  // good enough for mixed CJK/Latin terminal widths
  let display = 0
  for (const char of text) display += char.charCodeAt(0) > 0x2e7f ? 2 : 1
  return text + ' '.repeat(Math.max(0, width - display))
}

function padStart(value, width) {
  const text = String(value)
  let display = 0
  for (const char of text) display += char.charCodeAt(0) > 0x2e7f ? 2 : 1
  return ' '.repeat(Math.max(0, width - display)) + text
}

// ---------------------------------------------------------------------------
// Zstandard session logs
// ---------------------------------------------------------------------------

function frameEnd(buffer, start) {
  if (start + 4 > buffer.length) return -1
  const magic = buffer.readUInt32LE(start)
  if (magic >= SKIP_MAGIC_MIN && magic <= SKIP_MAGIC_MAX) {
    if (start + 8 > buffer.length) return -1
    return start + 8 + buffer.readUInt32LE(start + 4)
  }
  if (magic !== ZSTD_MAGIC) return -1
  let p = start + 4
  if (p >= buffer.length) return -1
  const descriptor = buffer[p++]
  const fcsFlag = descriptor >> 6
  const singleSegment = (descriptor >> 5) & 1
  const hasChecksum = (descriptor >> 2) & 1
  const dictionaryFlag = descriptor & 3
  if (!singleSegment) p += 1
  p += [0, 1, 2, 4][dictionaryFlag]
  p += [singleSegment ? 1 : 0, 2, 4, 8][fcsFlag]
  for (;;) {
    if (p + 3 > buffer.length) return -1
    const header = buffer[p] | (buffer[p + 1] << 8) | (buffer[p + 2] << 16)
    p += 3
    const last = header & 1
    const type = (header >> 1) & 3
    const size = header >>> 3
    p += type === 1 ? 1 : size
    if (p > buffer.length) return -1
    if (last) break
  }
  if (hasChecksum) p += 4
  return p <= buffer.length ? p : -1
}

function decompressFrames(buffer, maxFrames) {
  const chunks = []
  let p = 0
  let frames = 0
  while (p + 4 <= buffer.length) {
    if (maxFrames !== undefined && frames >= maxFrames) break
    const end = frameEnd(buffer, p)
    if (end <= p) break
    const magic = buffer.readUInt32LE(p)
    if (magic === ZSTD_MAGIC) {
      try {
        chunks.push(zlib.zstdDecompressSync(buffer.subarray(p, end)))
        frames += 1
      } catch {
        break
      }
    }
    p = end
  }
  return Buffer.concat(chunks)
}

function readLogText(file) {
  const buffer = fs.readFileSync(file)
  if (!file.endsWith('.zstd')) return buffer.toString('utf8')
  if (typeof zlib.zstdDecompressSync !== 'function') {
    throw new Error('this runtime has no Zstandard support; cannot read compressed session logs')
  }
  return decompressFrames(buffer).toString('utf8')
}

function readSessionHeader(file) {
  try {
    const stat = fs.statSync(file)
    const length = Math.min(stat.size, 1 << 20)
    const fd = fs.openSync(file, 'r')
    const buffer = Buffer.alloc(length)
    try {
      fs.readSync(fd, buffer, 0, length, 0)
    } finally {
      fs.closeSync(fd)
    }
    let text
    if (file.endsWith('.zstd')) text = decompressFrames(buffer, 1).toString('utf8')
    else text = buffer.toString('utf8')
    const line = text.split('\n').find((value) => value.trim().length > 0)
    if (!line) return null
    const record = JSON.parse(line)
    return record && typeof record === 'object' ? record : null
  } catch {
    return null
  }
}

function sessionLogFile(dir) {
  let names
  try {
    names = fs.readdirSync(dir)
  } catch {
    return null
  }
  let best = null
  for (const name of names) {
    const match = SESSION_FILE_RE.exec(name)
    if (!match) continue
    const version = match[1] === undefined ? 0 : Number(match[1])
    const compressed = name.endsWith('.zstd')
    if (!best || version > best.version || (version === best.version && compressed && !best.compressed)) {
      best = { name, version, compressed }
    }
  }
  return best ? path.join(dir, best.name) : null
}

function listAllWorkspaces(home, registry) {
  const map = new Map()
  for (const workspace of listWorkspaces(registry)) {
    map.set(normalizePath(workspace.path), { ...workspace, registered: true, sessionCount: 0 })
  }
  for (const session of listStoredSessions(home)) {
    const header = readSessionHeader(session.file)
    const cwd = (header && typeof header.cwd === 'string' && header.cwd) ||
      (registryWorkspaceForSession(registry, session.id) || {}).path
    if (!cwd) continue
    const key = normalizePath(cwd)
    let entry = map.get(key)
    if (!entry) {
      entry = { id: null, path: cwd, title: path.basename(cwd) || cwd, sessionIds: [], registered: false, sessionCount: 0 }
      map.set(key, entry)
    }
    entry.sessionCount += 1
  }
  return [...map.values()]
}

function printWorkspaces(workspaces) {
  console.log('发现 ' + workspaces.length + ' 个 DSH 工作区：')
  workspaces.forEach((workspace, index) => {
    const marker = workspace.registered ? '' : ' [未在 workspace.json 登记]'
    const exists = fs.existsSync(workspace.path) ? '' : ' [目录不存在]'
    console.log('  ' + (index + 1) + '. ' + workspace.title + marker + exists)
    console.log('     ' + workspace.path + '  ·  ' + (workspace.sessionCount || 0) + ' 个对话')
  })
}

function isDirectory(pathValue) {
  try {
    return fs.statSync(pathValue).isDirectory()
  } catch {
    return false
  }
}

function listStoredSessions(home) {
  const root = path.join(home, 'sessions')
  const sessions = []
  let projects
  try {
    projects = fs.readdirSync(root, { withFileTypes: true })
  } catch {
    return sessions
  }
  for (const project of projects) {
    if (!project.isDirectory()) continue
    const projectDir = path.join(root, project.name)
    let entries
    try {
      entries = fs.readdirSync(projectDir, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      if (!entry.isDirectory() || !entry.name.startsWith('session-')) continue
      const dir = path.join(projectDir, entry.name)
      const file = sessionLogFile(dir)
      if (!file) continue
      sessions.push({ id: entry.name, dir, file })
    }
  }
  return sessions
}

// ---------------------------------------------------------------------------
// workspace registry
// ---------------------------------------------------------------------------

function readWorkspaceRegistry(home) {
  const file = path.join(home, 'storages', 'workspace.json')
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'))
    return parsed && typeof parsed === 'object' ? parsed : null
  } catch {
    return null
  }
}

function sessionIdVariants(id) {
  const raw = String(id).replace(/^session-/, '')
  return new Set([raw, 'session-' + raw])
}

function registryWorkspaceForSession(registry, sessionId) {
  const workspaces = registry && registry.tables && registry.tables.workspaces
  if (!workspaces || typeof workspaces !== 'object') return null
  const wanted = sessionIdVariants(sessionId)
  for (const workspace of Object.values(workspaces)) {
    if (!workspace || !Array.isArray(workspace.sessionIds)) continue
    if (workspace.sessionIds.some((id) => wanted.has(String(id).replace(/^session-/, '')) || wanted.has(String(id)))) {
      return workspace
    }
  }
  return null
}

function listWorkspaces(registry) {
  const workspaces = registry && registry.tables && registry.tables.workspaces
  if (!workspaces || typeof workspaces !== 'object') return []
  return Object.entries(workspaces)
    .filter(([, value]) => value && typeof value.path === 'string')
    .map(([id, value]) => ({
      id,
      path: value.path,
      title: typeof value.title === 'string' && value.title.length > 0 ? value.title : value.path,
      sessionIds: Array.isArray(value.sessionIds) ? value.sessionIds : [],
    }))
}

// ---------------------------------------------------------------------------
// session content
// ---------------------------------------------------------------------------

function collectStrings(value, out) {
  if (typeof value === 'string') out.push(value)
  else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out)
  } else if (value && typeof value === 'object') {
    for (const key of Object.keys(value)) collectStrings(value[key], out)
  }
}

function loadSession(session, home) {
  const info = {
    id: session.id,
    file: session.file,
    title: '',
    cwd: '',
    createdAt: 0,
    lastTime: 0,
    userMessages: 0,
    toolCalls: 0,
    strong: '',
    weak: '',
    rawStrong: '',
    unreadable: false,
  }

  // Projection cache carries the final title; log events carry the fallback.
  try {
    const cacheFile = path.join(home, 'storages', 'session_projcache', 'sessions', session.id + '.json')
    const cache = JSON.parse(fs.readFileSync(cacheFile, 'utf8'))
    const value = cache && cache.record && cache.record.rows && cache.record.rows.title && cache.record.rows.title.val
    if (typeof value === 'string') info.title = value
  } catch {
    // ignore
  }

  let text = ''
  try {
    text = readLogText(session.file)
  } catch {
    info.unreadable = true
    return info
  }

  const userParts = []
  const callParts = []
  const assistantParts = []
  const resultParts = []
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    let record
    try {
      record = JSON.parse(line)
    } catch {
      continue
    }
    const data = record.data || {}
    if (record.time) {
      if (!info.createdAt || record.time < info.createdAt) info.createdAt = record.time
      if (record.time > info.lastTime) info.lastTime = record.time
    }
    if (record.type === 'session') {
      if (typeof record.cwd === 'string') info.cwd = record.cwd
      if (record.createdAt && !info.createdAt) info.createdAt = record.createdAt
    } else if (record.type === 'session/title') {
      if (data.title && typeof data.title === 'string') info.title = data.title
    } else if (record.type === 'user/message') {
      info.userMessages += 1
      const out = []
      collectStrings(data.content, out)
      userParts.push(out.join('\n'))
    } else if (record.type === 'tool/call') {
      info.toolCalls += 1
      const out = [String(data.name || '')]
      if (typeof data.arguments === 'string') {
        try {
          collectStrings(JSON.parse(data.arguments), out)
        } catch {
          out.push(data.arguments)
        }
      } else {
        collectStrings(data.arguments, out)
      }
      callParts.push(out.join('\n'))
    } else if (record.type === 'assistant/message') {
      const out = []
      collectStrings(data.message && data.message.content ? data.message.content : data.content, out)
      assistantParts.push(out.join('\n'))
    } else if (record.type === 'tool/result') {
      const out = []
      collectStrings(data.message && data.message.content ? data.message.content : data, out)
      resultParts.push(out.join('\n'))
    }
  }

  info.rawStrong = userParts.concat(callParts).join('\n')
  info.strong = (userParts.join('\n\u0000\n') + '\n\u0000\n' + callParts.join('\n\u0000\n')).toLowerCase()
  info.weak = (assistantParts.join('\n\u0000\n') + '\n\u0000\n' + resultParts.join('\n\u0000\n')).toLowerCase()
  return info
}

function sessionsForWorkspace({ home, workspace, registry, excludeSessionId }) {
  const target = normalizePath(workspace)
  const excluded = excludeSessionId ? sessionIdVariants(excludeSessionId) : null
  const selected = []
  for (const session of listStoredSessions(home)) {
    if (excluded) {
      const raw = session.id.replace(/^session-/, '')
      if (excluded.has(raw) || excluded.has(session.id)) continue
    }
    const header = readSessionHeader(session.file)
    const cwd = (header && typeof header.cwd === 'string' && header.cwd) ||
      (registryWorkspaceForSession(registry, session.id) || {}).path
    if (!cwd || normalizePath(cwd) !== target) continue
    selected.push(session)
  }
  return selected
}

// ---------------------------------------------------------------------------
// filesystem inventory
// ---------------------------------------------------------------------------

function walkFiles(root, { exclude, skipDirs }) {
  const files = []
  const dirs = []
  const excluded = new Set(exclude.map((name) => String(name).toLowerCase()))
  const skip = new Set((skipDirs || []).map(normalizePath))
  let walkErrors = 0

  const walk = (dirAbs, relDir) => {
    let entries
    try {
      entries = fs.readdirSync(dirAbs, { withFileTypes: true })
    } catch {
      walkErrors += 1
      return
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      if (excluded.has(entry.name.toLowerCase())) continue
      const abs = path.join(dirAbs, entry.name)
      if (skip.has(normalizePath(abs))) continue
      const rel = relDir ? relDir + '\\' + entry.name : entry.name
      if (entry.isDirectory()) {
        let stat
        try {
          stat = fs.statSync(abs)
        } catch {
          continue
        }
        const before = files.length
        const index = dirs.length
        dirs.push({ rel, name: entry.name, mtime: stat.mtimeMs, files: 0, size: 0 })
        walk(abs, rel)
        dirs[index].files = files.length - before
      } else if (entry.isFile()) {
        let stat
        try {
          stat = fs.statSync(abs)
        } catch {
          continue
        }
        files.push({ rel, base: entry.name, size: stat.size, mtime: stat.mtimeMs, dir: relDir })
      }
    }
  }

  walk(root, '')

  for (const file of files) {
    file.relLower = file.rel.toLowerCase()
    file.baseLower = file.base.toLowerCase()
    file.dirLower = file.dir ? file.dir.toLowerCase() : ''
  }
  for (const dir of dirs) {
    dir.relLower = dir.rel.toLowerCase()
    dir.nameLower = dir.name.toLowerCase()
  }

  const topDirs = dirs.filter((dir) => !dir.rel.includes('\\'))
  for (const dir of topDirs) {
    let size = 0
    for (const file of files) {
      if (file.dir === dir.rel || file.rel.startsWith(dir.rel + '\\')) size += file.size
    }
    dir.size = size
  }
  return { files, dirs: topDirs, walkErrors }
}

// ---------------------------------------------------------------------------
// matcher
// ---------------------------------------------------------------------------

function buildAutomaton(patterns) {
  const next = [new Map()]
  const fail = [0]
  const out = [[]]
  for (let index = 0; index < patterns.length; index++) {
    const text = patterns[index].text
    let node = 0
    for (const char of text) {
      let child = next[node].get(char)
      if (child === undefined) {
        child = next.length
        next.push(new Map())
        fail.push(0)
        out.push([])
        next[node].set(char, child)
      }
      node = child
    }
    out[node].push(index)
  }
  const queue = []
  for (const child of next[0].values()) queue.push(child)
  for (let cursor = 0; cursor < queue.length; cursor++) {
    const node = queue[cursor]
    for (const [char, child] of next[node]) {
      let fallback = fail[node]
      while (fallback && !next[fallback].has(char)) fallback = fail[fallback]
      const target = next[fallback].get(char)
      fail[child] = target !== undefined && target !== child ? target : 0
      for (const pattern of out[fail[child]]) out[child].push(pattern)
      queue.push(child)
    }
  }
  return { next, fail, out }
}

function scanText(text, automaton, patterns, onHit) {
  if (!text) return
  let node = 0
  for (let index = 0; index < text.length; index++) {
    const char = text[index]
    while (node && !automaton.next[node].has(char)) node = automaton.fail[node]
    const child = automaton.next[node].get(char)
    node = child === undefined ? 0 : child
    const hits = automaton.out[node]
    if (hits.length === 0) continue
    for (const patternIndex of hits) {
      const pattern = patterns[patternIndex]
      const start = index - pattern.text.length + 1
      if (start < 0) continue
      const previous = start > 0 ? text[start - 1] : ''
      const nextChar = text[index + 1] || ''
      if (previous && BOUNDARY_RE.test(previous)) continue
      if (nextChar && BOUNDARY_RE.test(nextChar)) continue
      onHit(pattern, start, index, text)
    }
  }
}

function globToRegExp(glob) {
  let out = ''
  for (let index = 0; index < glob.length; index++) {
    const char = glob[index]
    if (char === '*') out += '[^\\\\]*'
    else if (char === '?') out += '[^\\\\]'
    else if ('\\^$.|+()[]{}'.includes(char)) out += '\\' + char
    else out += char
  }
  return new RegExp('^' + out + '$', 'i')
}

function looksLikeGlob(token) {
  if (!/[*?]/.test(token) || token.length < 4) return false
  if (/^\*\.[A-Za-z0-9]{1,6}$/.test(token)) return false
  if (/^\*\*/.test(token)) return false
  if (/[=<>\[\]{}%!&+^~@#]/.test(token)) return false
  if (/\$/.test(token)) return false
  if (/^[\\/]/.test(token)) return false
  const hasExtension = /\.[A-Za-z0-9]{1,6}$/.test(token)
  const hasSeparator = /[\\/]/.test(token)
  return hasExtension || hasSeparator
}

function collectGlobPatterns(strongText, workspace) {
  const patterns = new Map()
  const workspaceLower = workspace.toLowerCase()
  for (const token of strongText.split(/[\s'"`<>|,;()[\]{}]+/)) {
    if (!looksLikeGlob(token)) continue
    if (patterns.has(token)) continue
    let normalized = token.replace(/\//g, '\\')
    let scope = 'rel'
    if (normalized.toLowerCase().startsWith(workspaceLower)) {
      normalized = normalized.slice(workspace.length).replace(/^\\+/, '')
    } else if (/^[A-Za-z]:/.test(normalized)) {
      continue
    } else if (!normalized.includes('\\')) {
      scope = 'root'
    }
    patterns.set(token, { raw: token, scope, regex: globToRegExp(normalized) })
  }
  return [...patterns.values()]
}

function isRootReference(text, start, workspaceName) {
  const index = start - 1
  const char = index >= 0 ? text[index] : ''
  if (char !== '\\' && char !== '/') return true
  let cursor = index - 1
  while (cursor >= 0 && !/[\\/\s"'`<>|,;()]/.test(text[cursor])) cursor--
  const segment = text.slice(cursor + 1, index).toLowerCase()
  if (segment === workspaceName) return true
  return /^\$(\{[a-z_][a-z0-9_]*\}|env:[a-z_][a-z0-9_]*|[a-z_][a-z0-9_]*)$/.test(segment)
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function countDirMentions(texts, dirName, workspacePath) {
  const name = escapeRegExp(dirName.toLowerCase())
  const relative = new RegExp('(^|[\\s"\'`(=])' + name + '\\\\', 'g')
  const absolute = new RegExp(escapeRegExp((workspacePath + '\\' + dirName).toLowerCase()) + '[\\\\/]', 'g')
  let count = 0
  for (const text of texts) {
    count += (text.value.match(relative) || []).length
    count += (text.value.match(absolute) || []).length
  }
  return count
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

function auditWorkspace({ home, workspace, exclude = [], skipDirs = [], excludeSessionId = null }) {
  const startedAt = Date.now()
  const root = path.resolve(workspace)
  const registry = readWorkspaceRegistry(home)
  const sessionEntries = sessionsForWorkspace({ home, workspace: root, registry, excludeSessionId })
  const sessions = sessionEntries.map((session) => loadSession(session, home))

  const filesAndDirs = walkFiles(root, {
    exclude: DEFAULT_EXCLUDE.concat(exclude),
    skipDirs,
  })
  const files = filesAndDirs.files
  const dirs = filesAndDirs.dirs

  const usage = new Map()
  for (const file of files) {
    usage.set(file.rel, { path: 0, glob: 0, listMentions: 0, sessions: new Set() })
  }

  const byBase = new Map()
  for (const file of files) {
    if (!byBase.has(file.baseLower)) byBase.set(file.baseLower, [])
    byBase.get(file.baseLower).push(file)
  }
  const patterns = [...byBase.keys()].map((baseLower) => ({ text: baseLower, files: byBase.get(baseLower) }))
  const automaton = patterns.length > 0 ? buildAutomaton(patterns) : null
  const workspaceName = path.basename(root).toLowerCase()

  const checkFileHit = (file, start, end, text) => {
    if (!file.dirLower) return isRootReference(text, start, workspaceName)
    const windowStart = Math.max(0, start - 320)
    const window = text.slice(windowStart, end + 40).replace(/\//g, '\\')
    const index = window.lastIndexOf(file.baseLower)
    return index > 0 && window.slice(0, index).includes(file.dirLower)
  }

  if (automaton) {
    for (const session of sessions) {
      if (!session.strong) continue
      scanText(session.strong, automaton, patterns, (pattern, start, end, text) => {
        for (const file of pattern.files) {
          if (checkFileHit(file, start, end, text)) {
            const entry = usage.get(file.rel)
            entry.path += 1
            entry.sessions.add(session.id)
          }
        }
      })
    }
    for (const session of sessions) {
      if (!session.weak) continue
      scanText(session.weak, automaton, patterns, (pattern, start, end, text) => {
        for (const file of pattern.files) {
          if (checkFileHit(file, start, end, text)) {
            usage.get(file.rel).listMentions += 1
          }
        }
      })
    }
  }

  for (const session of sessions) {
    for (const pattern of collectGlobPatterns(session.rawStrong, root)) {
      for (const file of files) {
        const target = pattern.scope === 'root' ? (!file.dir ? file.baseLower : null) : file.relLower
        if (target === null || !pattern.regex.test(target)) continue
        const entry = usage.get(file.rel)
        entry.glob += 1
        entry.sessions.add(session.id)
      }
    }
  }

  const results = files.map((file) => {
    const entry = usage.get(file.rel)
    const status = entry.path > 0 || entry.glob > 0 ? 'used' : entry.listMentions > 0 ? 'listed' : 'none'
    return {
      rel: file.rel,
      size: file.size,
      mtime: file.mtime,
      dir: file.dir,
      status,
      pathHits: entry.path,
      globHits: entry.glob,
      listMentions: entry.listMentions,
      sessions: [...entry.sessions],
    }
  })

  const sessionInfos = sessions
    .map((session) => ({ id: session.id, title: session.title || '(无标题)', lastTime: session.lastTime, userMessages: session.userMessages, toolCalls: session.toolCalls, unreadable: session.unreadable }))
    .sort((left, right) => right.lastTime - left.lastTime)

  const dirSummaries = dirs.map((dir) => {
    const inside = results.filter((result) => result.rel.startsWith(dir.rel + '\\'))
    const used = inside.filter((result) => result.status === 'used').length
    return {
      rel: dir.rel,
      name: dir.name,
      files: dir.files,
      size: dir.size,
      used,
      mentioned: countDirMentions(sessions.map((session) => ({ value: session.strong })), dir.name, root) > 0,
      mtime: dir.mtime,
    }
  })

  return {
    workspace: root,
    home,
    excludedSessionId: excludeSessionId,
    sessions: sessionInfos,
    files: results,
    dirs: dirSummaries,
    walkErrors: filesAndDirs.walkErrors,
    elapsedMs: Date.now() - startedAt,
  }
}

// ---------------------------------------------------------------------------
// output
// ---------------------------------------------------------------------------

function buildCandidates(result, deep = false) {
  const files = result.files
    .filter((file) => file.status !== 'used' && (deep || !file.dir))
    .sort((left, right) => deep ? right.size - left.size : right.mtime - left.mtime)
    .map((file) => ({
      type: 'file',
      rel: file.rel,
      size: file.size,
      mtime: file.mtime,
      status: file.status,
      sessions: file.sessions,
    }))
  const dirs = result.dirs
    .filter((dir) => dir.files > 0 && dir.used === 0 && !dir.mentioned)
    .sort((left, right) => right.size - left.size)
    .map((dir) => ({
      type: 'dir',
      rel: dir.rel,
      size: dir.size,
      files: dir.files,
      mtime: dir.mtime,
    }))
  return files.concat(dirs)
}

function printReport(result, candidates, { showAll = true } = {}) {
  const unusedBytes = candidates.reduce((sum, item) => sum + item.size, 0)
  console.log('')
  console.log('DSH 工作区审计  v' + VERSION)
  console.log('DSH_HOME   ' + result.home)
  console.log('工作区     ' + result.workspace)
  console.log('扫描       ' + result.sessions.length + ' 个对话 · ' + result.files.length + ' 个文件 · ' + result.elapsedMs + ' ms' + (result.walkErrors > 0 ? ' · ' + result.walkErrors + ' 个目录无法读取' : ''))
  if (result.excludedSessionId) {
    console.log('排除会话   ' + String(result.excludedSessionId).replace(/^session-/, '').slice(0, 8) + '（触发本命令的对话，避免自指）')
  }
  console.log('')

  console.log('存活对话（' + result.sessions.length + '）')
  if (result.sessions.length === 0) {
    console.log('  （没有找到该工作区的会话日志）')
  } else {
    result.sessions.forEach((session, index) => {
      const id = session.id.replace(/^session-/, '').slice(0, 8)
      console.log('  ' + padStart(index + 1, 3) + '. ' + padEnd(session.title, 34) + '  ' + id + '  ' + formatDate(session.lastTime) + '  消息 ' + session.userMessages + ' · 工具 ' + session.toolCalls + (session.unreadable ? ' · 日志无法读取' : ''))
    })
  }
  console.log('')

  console.log('未使用候选（' + candidates.length + ' 项，约 ' + formatBytes(unusedBytes) + '）')
  if (candidates.length === 0) {
    console.log('  没有发现未被任何对话使用的文件或目录。')
  } else {
    const limit = showAll ? candidates.length : Math.min(candidates.length, 60)
    for (let index = 0; index < limit; index++) {
      const item = candidates[index]
      const number = padStart(index + 1, 3)
      if (item.type === 'file') {
        console.log('  ' + number + '. ' + formatDate(item.mtime) + '  ' + padStart(formatBytes(item.size), 9) + '  ' + item.rel + (item.status === 'listed' ? '  [仅出现在列表/输出中]' : '  [无痕迹]'))
      } else {
        console.log('  ' + number + '. [目录] ' + padEnd(item.rel, 28) + '  ' + padStart(String(item.files), 5) + ' 文件  ' + padStart(formatBytes(item.size), 9))
      }
    }
    if (limit < candidates.length) console.log('  … 还有 ' + (candidates.length - limit) + ' 项未显示，可用 --json 查看完整列表')
  }
  console.log('')
}

// ---------------------------------------------------------------------------
// user input
// ---------------------------------------------------------------------------

function makeInput() {
  let completerFn = null
  const terminal = Boolean(process.stdin.isTTY && process.stdout.isTTY)
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    terminal,
    completer(line) {
      if (!completerFn) return [[], line]
      try {
        return completerFn(line)
      } catch {
        return [[], line]
      }
    },
  })
  const queue = []
  let pending = null
  let closed = false
  rl.on('line', (line) => {
    if (pending) {
      const resolve = pending
      pending = null
      resolve(line)
    } else {
      queue.push(line)
    }
  })
  rl.on('close', () => {
    closed = true
    if (pending) {
      const resolve = pending
      pending = null
      resolve('')
    }
  })
  return {
    async line(prompt) {
      if (prompt) {
        if (terminal) {
          rl.setPrompt(prompt)
          rl.prompt()
        } else {
          process.stdout.write(prompt)
        }
      }
      if (queue.length > 0) return queue.shift()
      if (closed) return ''
      return await new Promise((resolve) => { pending = resolve })
    },
    setCompleter(fn) {
      completerFn = fn
    },
    close() {
      try {
        rl.close()
      } catch {
        // ignore
      }
    },
  }
}

function parseSelection(input, count) {
  const text = String(input || '').trim()
  if (!text) return null
  if (/^(all|全部)$/i.test(text)) return Array.from({ length: count }, (_, index) => index)
  if (/^(q|quit|exit|退出)$/i.test(text)) return null
  const selected = new Set()
  for (const token of text.split(/[\s,，;；]+/)) {
    if (!token) continue
    let match = /^(\d+)$/.exec(token)
    if (match) {
      const number = Number(match[1])
      if (number < 1 || number > count) throw new Error('编号超出范围: ' + number)
      selected.add(number - 1)
      continue
    }
    match = /^(\d+)\s*[-~—]\s*(\d+)$/.exec(token)
    if (match) {
      const from = Number(match[1])
      const to = Number(match[2])
      if (from < 1 || to > count || from > to) throw new Error('范围无效: ' + token)
      for (let number = from; number <= to; number++) selected.add(number - 1)
      continue
    }
    throw new Error('无法识别的输入: ' + token)
  }
  return [...selected].sort((left, right) => left - right)
}

// ---------------------------------------------------------------------------
// trash
// ---------------------------------------------------------------------------

function trashRoot(home) {
  return path.join(home, 'workspace-audit-trash')
}function timestamp() {
  const now = new Date()
  const pad = (value) => String(value).padStart(2, '0')
  return now.getFullYear() + pad(now.getMonth() + 1) + pad(now.getDate()) + '-' + pad(now.getHours()) + pad(now.getMinutes()) + pad(now.getSeconds())
}

function writeJsonAtomic(file, value) {
  const temp = file + '.tmp'
  fs.writeFileSync(temp, JSON.stringify(value, null, 2), 'utf8')
  fs.renameSync(temp, file)
}

function movePath(from, to) {
  fs.mkdirSync(path.dirname(to), { recursive: true })
  try {
    fs.renameSync(from, to)
  } catch (error) {
    if (error && error.code === 'EXDEV') {
      fs.cpSync(from, to, { recursive: true })
      fs.rmSync(from, { recursive: true, force: true })
    } else {
      throw error
    }
  }
}

function moveSelection({ home, workspace, candidates, selected, permanent }) {
  const batchId = timestamp()
  let batchDir = null
  if (!permanent) {
    for (const root of [trashRoot(home), path.join(workspace, '.dsh-audit-trash')]) {
      const dir = path.join(root, batchId)
      try {
        fs.mkdirSync(path.join(dir, 'files'), { recursive: true })
        batchDir = dir
        break
      } catch {
        // try the next location
      }
    }
    if (!batchDir) throw new Error('无法创建回收站目录：DSH_HOME 与工作区都不可写')
  }
  const manifest = {
    version: 1,
    batchId,
    workspace,
    createdAt: new Date().toISOString(),
    permanent: Boolean(permanent),
    items: [],
  }
  let moved = 0
  let bytes = 0
  for (const index of selected) {
    const item = candidates[index]
    if (!item) continue
    const source = path.resolve(workspace, item.rel)
    if (!isInside(workspace, source)) {
      console.log('  ! 跳过（不在工作区内）: ' + item.rel)
      continue
    }
    if (!fs.existsSync(source)) {
      console.log('  ! 跳过（已不存在）: ' + item.rel)
      continue
    }
    try {
      if (permanent) {
        fs.rmSync(source, { recursive: true, force: true })
      } else {
        const target = path.join(batchDir, 'files', item.rel)
        movePath(source, target)
      }
      manifest.items.push({ rel: item.rel, type: item.type, size: item.size, at: new Date().toISOString() })
      moved += 1
      bytes += item.size
    } catch (error) {
      console.log('  ! 失败: ' + item.rel + ' — ' + (error && error.message ? error.message : String(error)))
    }
  }

  if (!permanent) {
    if (manifest.items.length > 0) {
      writeJsonAtomic(path.join(batchDir, 'manifest.json'), manifest)
    }
    if (moved === 0) {
      return { batchId, moved, bytes, batchDir }
    }
  }
  return { batchId, moved, bytes, batchDir, permanent }
}

function listBatches(home, extraRoots = []) {
  const roots = [trashRoot(home)].concat(extraRoots.filter(Boolean))
  const batches = []
  const seen = new Set()
  for (const root of roots) {
    if (seen.has(normalizePath(root))) continue
    seen.add(normalizePath(root))
    let entries
    try {
      entries = fs.readdirSync(root, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) continue
      const dir = path.join(root, entry.name)
      try {
        const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'))
        if (!manifest || !Array.isArray(manifest.items) || manifest.items.length === 0) continue
        batches.push({
          batchId: entry.name,
          dir,
          workspace: manifest.workspace,
          createdAt: manifest.createdAt,
          items: manifest.items,
          size: manifest.items.reduce((sum, item) => sum + (item.size || 0), 0),
          kind: manifest.kind === 'sessions' ? 'sessions' : 'files',
          manifest,
        })
      } catch {
        // not a batch
      }
    }
  }
  return batches.sort((left, right) => right.batchId.localeCompare(left.batchId))
}

function restoreBatch(batch) {
  let restored = 0
  const remaining = []
  for (const item of batch.items) {
    const target = path.resolve(batch.workspace, item.rel)
    if (!isInside(batch.workspace, target)) {
      remaining.push(item)
      continue
    }
    const source = path.join(batch.dir, 'files', item.rel)
    if (!fs.existsSync(source)) {
      remaining.push(item)
      continue
    }
    if (fs.existsSync(target)) {
      console.log('  ! 已存在，跳过: ' + item.rel)
      remaining.push(item)
      continue
    }
    try {
      movePath(source, target)
      restored += 1
    } catch (error) {
      console.log('  ! 恢复失败: ' + item.rel + ' — ' + (error && error.message ? error.message : String(error)))
      remaining.push(item)
    }
  }
  const manifestFile = path.join(batch.dir, 'manifest.json')
  if (remaining.length === 0) {
    try {
      fs.rmSync(batch.dir, { recursive: true, force: true })
    } catch {
      // leave it
    }
  } else {
    const manifest = {
      version: 1,
      batchId: batch.batchId,
      workspace: batch.workspace,
      createdAt: batch.createdAt,
      items: remaining,
    }
    writeJsonAtomic(manifestFile, manifest)
  }
  return { restored, remaining: remaining.length }
}

// ---------------------------------------------------------------------------
// workspace detection
// ---------------------------------------------------------------------------

async function detectWorkspace({ home, cwd, registry, input, explicit, quiet = false }) {
  const workspaces = listAllWorkspaces(home, registry).filter((workspace) => isDirectory(workspace.path))
  if (explicit) {
    if (!fs.existsSync(explicit)) throw new Error('工作区不存在: ' + explicit)
    return path.resolve(explicit)
  }
  const normalizedCwd = normalizePath(cwd)
  const byCwd = workspaces.find((workspace) => {
    const normalized = normalizePath(workspace.path)
    return normalizedCwd === normalized || normalizedCwd.startsWith(normalized + path.sep)
  })
  if (byCwd) {
    if (!quiet) console.log('自动检测到当前工作区: ' + byCwd.path)
    return byCwd.path
  }
  if (workspaces.length === 1) {
    if (!quiet) console.log('自动检测到唯一工作区: ' + workspaces[0].path)
    return workspaces[0].path
  }
  if (workspaces.length === 0) {
    throw new Error('没有在 ' + path.join(home, 'storages', 'workspace.json') + ' 中找到 DSH 工作区，请用 --workspace 指定目录')
  }
  if (quiet) {
    throw new Error('发现多个工作区，请用 --workspace 指定其中一个（例如 ' + workspaces[0].path + '）')
  }
  console.log('发现 ' + workspaces.length + ' 个 DSH 工作区：')
  workspaces.forEach((workspace, index) => {
    console.log('  ' + (index + 1) + '. ' + workspace.title + (workspace.registered ? '' : ' [未登记]') + '  ' + workspace.path + '  ·  ' + (workspace.sessionCount || 0) + ' 个对话')
  })
  for (;;) {
    const answer = await input.line('请选择工作区编号（直接回车取消）: ')
    if (!answer.trim()) return null
    const index = Number(answer.trim())
    if (Number.isInteger(index) && index >= 1 && index <= workspaces.length) return workspaces[index - 1].path
    console.log('请输入 1-' + workspaces.length + ' 之间的数字')
  }
}

// ---------------------------------------------------------------------------
// conversation management
// ---------------------------------------------------------------------------

function projectionDir(home) {
  return path.join(home, 'storages', 'session_projcache', 'sessions')
}

function projectionFilesFor(home, sessionId) {
  const variants = [...sessionIdVariants(sessionId)]
  let names = []
  try {
    names = fs.readdirSync(projectionDir(home))
  } catch {
    return []
  }
  return names.filter((name) => variants.some((variant) => name === variant + '.json' || name.startsWith(variant + '.json.bak.')))
}

function recursiveSize(target) {
  let total = 0
  try {
    const stat = fs.statSync(target)
    if (stat.isFile()) return stat.size
    for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
      total += recursiveSize(path.join(target, entry.name))
    }
  } catch {
    return total
  }
  return total
}

function workspaceRecordForPath(registry, workspacePath) {
  const workspaces = registry && registry.tables && registry.tables.workspaces
  if (!workspaces || typeof workspaces !== 'object') return null
  const target = normalizePath(workspacePath)
  for (const [id, record] of Object.entries(workspaces)) {
    if (record && typeof record.path === 'string' && normalizePath(record.path) === target) {
      return { workspaceId: id, record }
    }
  }
  return null
}

function deleteSessions({ home, workspace, sessions, registry }) {
  const batchId = timestamp()
  let batchDir = null
  for (const root of [trashRoot(home), path.join(workspace, '.dsh-audit-trash')]) {
    const dir = path.join(root, batchId)
    try {
      fs.mkdirSync(dir, { recursive: true })
      batchDir = dir
      break
    } catch {
      // try next
    }
  }
  if (!batchDir) throw new Error('无法创建回收站目录：DSH_HOME 与工作区都不可写')

  const manifest = {
    version: 1,
    kind: 'sessions',
    batchId,
    workspace,
    createdAt: new Date().toISOString(),
    items: [],
    sessions: [],
  }

  const registryFile = path.join(home, 'storages', 'workspace.json')
  try {
    fs.copyFileSync(registryFile, path.join(batchDir, 'workspace.json.before'))
  } catch {
    // optional backup
  }

  const current = readWorkspaceRegistry(home)
  const moved = []
  for (const session of sessions) {
    const variants = [...sessionIdVariants(session.id)]
    if (!isDirectory(session.dir)) {
      console.log('  ! 跳过（日志目录不存在）: ' + session.id)
      continue
    }
    const projectName = path.basename(path.dirname(session.dir))
    const targetDir = path.join(batchDir, 'sessions', projectName, session.id)
    const size = recursiveSize(session.dir)
    let member = null
    const workspaces = current && current.tables && current.tables.workspaces
    if (workspaces) {
      for (const [workspaceId, record] of Object.entries(workspaces)) {
        if (!record || !Array.isArray(record.sessionIds)) continue
        const index = record.sessionIds.findIndex((id) => variants.includes(String(id)))
        if (index >= 0) {
          member = { workspaceId, index }
          break
        }
      }
    }
    const global = current && current.global
    const archived = Boolean(global && Array.isArray(global.archivedSessionIds) && global.archivedSessionIds.some((id) => variants.includes(String(id))))
    const pinned = Boolean(global && Array.isArray(global.pinnedSessionIds) && global.pinnedSessionIds.some((id) => variants.includes(String(id))))

    try {
      movePath(session.dir, targetDir)
      const projection = []
      for (const name of projectionFilesFor(home, session.id)) {
        const from = path.join(projectionDir(home), name)
        const to = path.join(batchDir, 'projection', name)
        try {
          movePath(from, to)
          projection.push({ from, to })
        } catch {
          // leave projection file in place
        }
      }
      manifest.sessions.push({
        id: session.id,
        title: session.title,
        project: projectName,
        size,
        sessionDir: { from: session.dir, to: targetDir },
        projection,
        workspaceId: member ? member.workspaceId : null,
        memberIndex: member ? member.index : -1,
        archived,
        pinned,
      })
      manifest.items.push({ rel: session.id, type: 'session', size })
      moved.push(session.id)
    } catch (error) {
      console.log('  ! 删除失败: ' + session.id + ' — ' + (error && error.message ? error.message : String(error)))
    }
  }

  if (moved.length > 0) {
    if (current) {
      const variantsOfMoved = new Set()
      for (const id of moved) for (const variant of sessionIdVariants(id)) variantsOfMoved.add(variant)
      const workspaces = current.tables && current.tables.workspaces
      if (workspaces) {
        for (const [workspaceId, record] of Object.entries(workspaces)) {
          if (!record || !Array.isArray(record.sessionIds)) continue
          const kept = record.sessionIds.filter((id) => !variantsOfMoved.has(String(id)))
          if (kept.length === record.sessionIds.length) continue
          record.sessionIds = kept
          record.updatedAt = new Date().toISOString()
        }
      }
      if (current.global) {
        if (Array.isArray(current.global.archivedSessionIds)) {
          current.global.archivedSessionIds = current.global.archivedSessionIds.filter((id) => !variantsOfMoved.has(String(id)))
        }
        if (Array.isArray(current.global.pinnedSessionIds)) {
          current.global.pinnedSessionIds = current.global.pinnedSessionIds.filter((id) => !variantsOfMoved.has(String(id)))
        }
      }
      try {
        writeJsonAtomic(registryFile, current)
      } catch (error) {
        console.log('  ! 更新 workspace.json 失败（对话文件已移入回收站）: ' + (error && error.message ? error.message : String(error)))
      }
    }
    writeJsonAtomic(path.join(batchDir, 'manifest.json'), manifest)
  } else {
    try {
      fs.rmSync(batchDir, { recursive: true, force: true })
    } catch {
      // ignore
    }
  }

  return { batchId, moved: moved.length, batchDir, sessions: moved }
}

function restoreSessionBatch(batch) {
  const manifest = batch.manifest
  const home = batch.home
  const registryFile = path.join(home, 'storages', 'workspace.json')
  const registry = readWorkspaceRegistry(home)
  let restored = 0
  const remaining = []
  const remainingItems = []

  for (const session of manifest.sessions || []) {
    let ok = false
    try {
      const dir = session.sessionDir
      if (!dir || !dir.from || !dir.to) throw new Error('manifest 缺少 sessionDir')
      if (fs.existsSync(dir.from)) throw new Error('目标目录已存在')
      if (!fs.existsSync(dir.to)) throw new Error('回收站中的会话目录不存在')
      movePath(dir.to, dir.from)
      for (const projection of session.projection || []) {
        try {
          if (!fs.existsSync(projection.from)) movePath(projection.to, projection.from)
        } catch {
          // best effort
        }
      }
      if (registry && session.workspaceId) {
        const workspaces = registry.tables && registry.tables.workspaces
        const record = workspaces && workspaces[session.workspaceId]
        if (record && Array.isArray(record.sessionIds)) {
          if (!record.sessionIds.includes(session.id)) {
            if (session.memberIndex >= 0 && session.memberIndex <= record.sessionIds.length) {
              record.sessionIds.splice(session.memberIndex, 0, session.id)
            } else {
              record.sessionIds.push(session.id)
            }
          }
        }
        if (registry.global) {
          if (session.archived && Array.isArray(registry.global.archivedSessionIds) && !registry.global.archivedSessionIds.includes(session.id)) {
            registry.global.archivedSessionIds.push(session.id)
          }
          if (session.pinned && Array.isArray(registry.global.pinnedSessionIds) && !registry.global.pinnedSessionIds.includes(session.id)) {
            registry.global.pinnedSessionIds.push(session.id)
          }
        }
      }
      ok = true
      restored += 1
    } catch (error) {
      console.log('  ! 对话恢复失败: ' + session.id + ' — ' + (error && error.message ? error.message : String(error)))
    }
    if (!ok) {
      remaining.push(session)
      remainingItems.push({ rel: session.id, type: 'session', size: session.size || 0 })
    }
  }

  if (registry && restored > 0) {
    try {
      writeJsonAtomic(registryFile, registry)
    } catch {
      // ignore
    }
  }

  const manifestFile = path.join(batch.dir, 'manifest.json')
  if (remaining.length === 0) {
    try {
      fs.rmSync(batch.dir, { recursive: true, force: true })
    } catch {
      // ignore
    }
  } else {
    manifest.sessions = remaining
    manifest.items = remainingItems
    writeJsonAtomic(manifestFile, manifest)
  }
  return { restored, remaining: remaining.length }
}

function collectSessionsForWorkspace(home, workspace) {
  const registry = readWorkspaceRegistry(home)
  const sessionEntries = sessionsForWorkspace({ home, workspace, registry, excludeSessionId: null })
  const sessions = []
  for (const entry of sessionEntries) {
    const info = loadSession(entry, home)
    sessions.push({ ...info, dir: entry.dir, file: entry.file })
  }
  sessions.sort((left, right) => right.lastTime - left.lastTime)
  return { sessions, registry }
}

function isCallerSession(session, callerId) {
  if (!callerId) return false
  const variants = sessionIdVariants(callerId)
  const raw = session.id.replace(/^session-/, '')
  return variants.has(raw) || variants.has(session.id)
}

async function runSessionDeleteFlow({ home, workspace, args, input, callerId, showList = false }) {
  const { sessions, registry } = collectSessionsForWorkspace(home, workspace)
  if (callerId) {
    console.log('提示：删除对话前建议先关闭 DSH；运行中的 DSH 可能用内存里的旧列表覆盖 workspace.json。')
  }
  if (sessions.length === 0) {
    console.log('该工作区没有对话。')
    return
  }
  if (showList) {
    sessions.forEach((session, index) => {
      const id = session.id.replace(/^session-/, '').slice(0, 8)
      console.log('  ' + padStart(index + 1, 3) + '. ' + padEnd(session.title || '(无标题)', 34) + '  ' + id + '  ' + formatDate(session.lastTime) + '  消息 ' + session.userMessages + ' · 工具 ' + session.toolCalls + (isCallerSession(session, callerId) ? '  [当前会话，不可删除]' : ''))
    })
    console.log('')
  }

  let selected = null
  if (args.select !== null && args.select !== undefined) {
    try {
      selected = parseSelection(args.select, sessions.length)
    } catch (error) {
      console.error(String(error && error.message ? error.message : error))
      process.exitCode = 1
      return
    }
    if (selected === null) selected = []
  } else if (args.all) {
    selected = Array.from({ length: sessions.length }, (_, index) => index)
  } else {
    for (;;) {
      const answer = await input.line('输入要删除的对话编号（例：2,4-5；q 退出）: ')
      try {
        const parsed = parseSelection(answer, sessions.length)
        if (parsed === null) {
          console.log('已取消')
          return
        }
        if (parsed.length === 0) {
          console.log('没有选择任何对话')
          continue
        }
        selected = parsed
        break
      } catch (error) {
        console.log(String(error && error.message ? error.message : error))
      }
    }
  }

  if (!selected || selected.length === 0) {
    console.log('没有选择任何对话')
    return
  }
  const callerSelected = selected.filter((index) => sessions[index] && isCallerSession(sessions[index], callerId))
  if (callerSelected.length > 0) {
    console.log('不能删除当前正在运行的会话，已跳过：' + callerSelected.map((index) => sessions[index].id).join(', '))
    selected = selected.filter((index) => !callerSelected.includes(index))
  }
  if (selected.length === 0) return

  console.log('')
  console.log('将删除 ' + selected.length + ' 个对话：')
  for (const index of selected) console.log('  - ' + sessions[index].id + '  ' + (sessions[index].title || '(无标题)'))
  if (!args.yes) {
    const confirm = await input.line('输入 DELETE 确认删除（其他内容取消）: ')
    if (!/^(delete|删除)$/i.test(confirm.trim())) {
      console.log('已取消')
      return
    }
  }

  const outcome = deleteSessions({
    home,
    workspace,
    sessions: selected.map((index) => sessions[index]),
    registry,
  })
  console.log('')
  if (outcome.moved > 0) {
    console.log('已删除 ' + outcome.moved + ' 个对话，移入回收站')
    console.log('回收站: ' + outcome.batchDir)
    console.log('恢复: dsh-audit.exe --restore ' + outcome.batchId)
  } else {
    console.log('没有对话被删除')
  }
}

// ---------------------------------------------------------------------------
// interactive shell and shared flows
// ---------------------------------------------------------------------------

function printShellHelp() {
  console.log('可用命令：')
  console.log('  scan / rescan / list   重新扫描当前工作区并显示报告')
  console.log('  delete -d <编号>       删除“未使用候选”（编号来自上面的未使用候选列表，可写 1,3-5 或 ALL）')
  console.log('  delete -s <编号>       删除“存活对话”（编号来自上面的存活对话列表，可写 1,3-5 或 ALL）')
  console.log('  delete -d             不跟编号，交互选择未使用候选')
  console.log('  delete -s             不跟编号，交互选择存活对话')
  console.log('  workspaces             列出所有 DSH 工作区')
  console.log('  use <编号|目录>        切换当前工作区并重新扫描')
  console.log('  restore [批次号]       从回收站恢复（文件或对话）')
  console.log('  help                   显示本帮助')
  console.log('  quit / exit            退出')
}

function computeProgramDirs(workspace) {
  const programDirs = []
  try {
    const execDir = path.dirname(process.execPath)
    if (isInside(workspace, execDir)) programDirs.push(execDir)
    if (typeof __dirname === 'string') {
      const sourceRoot = path.resolve(__dirname, '..')
      if (isInside(workspace, sourceRoot)) programDirs.push(sourceRoot)
    }
    const projectDir = path.resolve(path.dirname(process.execPath), '..')
    if (isInside(workspace, projectDir)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(path.join(projectDir, 'package.json'), 'utf8'))
        if (pkg && pkg.name === 'dsh-workspace-audit-cli') programDirs.push(projectDir)
      } catch {
        // ignore
      }
    }
  } catch {
    // ignore
  }
  return programDirs
}

async function scanAndReport({ home, workspace, args, callerId }) {
  const result = auditWorkspace({
    home,
    workspace,
    exclude: args.exclude,
    skipDirs: computeProgramDirs(workspace),
    excludeSessionId: args.includeCaller ? null : callerId,
  })
  const candidates = buildCandidates(result, args.deep)
  printReport(result, candidates)
  return { result, candidates }
}

async function runFileDeleteFlow({ home, workspace, candidates, args, input }) {
  if (!candidates || candidates.length === 0) {
    console.log('没有可删除的项目')
    return
  }
  let selected = null
  if (args.select !== null) {
    try {
      selected = parseSelection(args.select, candidates.length)
    } catch (error) {
      console.error(String(error && error.message ? error.message : error))
      process.exitCode = 1
      return
    }
    if (selected === null) selected = []
  } else if (args.all) {
    selected = Array.from({ length: candidates.length }, (_, index) => index)
  } else {
    for (;;) {
      const answer = await input.line('输入编号选择要删除的项目（例：1,3-5；ALL 全选；q 退出）: ')
      try {
        const parsed = parseSelection(answer, candidates.length)
        if (parsed === null) {
          console.log('已取消')
          return
        }
        if (parsed.length === 0) {
          console.log('没有选择任何项目')
          continue
        }
        selected = parsed
        break
      } catch (error) {
        console.log(String(error && error.message ? error.message : error))
      }
    }
  }

  if (!selected || selected.length === 0) {
    console.log('没有选择任何项目')
    return
  }

  const selectedBytes = selected.reduce((sum, index) => sum + (candidates[index] ? candidates[index].size : 0), 0)
  console.log('')
  console.log('将删除 ' + selected.length + ' 项，约 ' + formatBytes(selectedBytes) + '：')
  for (const index of selected) {
    const item = candidates[index]
    if (item) console.log('  - ' + item.rel)
  }
  if (!args.yes) {
    const confirm = await input.line(args.permanent
      ? '永久删除不可恢复；输入 DELETE 确认: '
      : '输入 DELETE 确认移入回收站（其他内容取消）: ')
    if (!/^(delete|删除)$/i.test(confirm.trim())) {
      console.log('已取消')
      return
    }
  }

  const outcome = moveSelection({
    home,
    workspace,
    candidates,
    selected,
    permanent: args.permanent,
  })
  console.log('')
  if (outcome.permanent) {
    console.log('已永久删除 ' + outcome.moved + ' 项，约 ' + formatBytes(outcome.bytes))
  } else if (outcome.moved > 0) {
    console.log('已移入回收站 ' + outcome.moved + ' 项，约 ' + formatBytes(outcome.bytes))
    console.log('回收站: ' + outcome.batchDir)
    console.log('恢复: dsh-audit.exe --restore ' + outcome.batchId)
  } else {
    console.log('没有项目被移动')
  }
}

const SHELL_COMMANDS = ['help', 'scan', 'rescan', 'list', 'delete', 'workspaces', 'use', 'restore', 'quit', 'exit']

function shellCompletions({ line, home, workspace }) {
  const text = String(line || '')
  if (!/\s/.test(text)) {
    const prefix = text.toLowerCase()
    return [SHELL_COMMANDS.filter((command) => command.startsWith(prefix)), text]
  }
  if (/^delete\s+$/.test(text)) {
    return [['-d', '-s'], '']
  }
  const deleteMode = /^delete\s+-(d|s)\s+(\S*)$/.exec(text)
  if (deleteMode) {
    return [['ALL'], deleteMode[2]]
  }
  const match = /^(\S+)\s+(.*)$/.exec(text)
  if (!match) return [[], text]
  const command = match[1].toLowerCase()
  const argument = match[2]
  if (command === 'use') {
    const workspaces = listAllWorkspaces(home, readWorkspaceRegistry(home))
    const hits = []
    workspaces.forEach((entry, index) => {
      if (String(index + 1).startsWith(argument)) hits.push(String(index + 1))
    })
    return [hits, argument]
  }
  if (command === 'restore') {
    const extraRoots = [path.join(process.cwd(), '.dsh-audit-trash'), path.join(workspace, '.dsh-audit-trash')]
    const batches = listBatches(home, extraRoots)
    return [batches.map((batch) => batch.batchId).filter((id) => id.startsWith(argument)), argument]
  }
  return [[], argument]
}

async function shell({ home, workspace: initialWorkspace, args, input, callerId }) {
  let current = initialWorkspace
  let state = null
  const refresh = async () => {
    state = await scanAndReport({ home, workspace: current, args, callerId })
  }
  const showMenu = () => {
    console.log('可用命令: scan | delete -d <编号> | delete -s <编号> | workspaces | use <编号|路径> | restore | help | quit')
    console.log('提示: 输入命令时可按 Tab 补全')
  }

  input.setCompleter((line) => shellCompletions({ line, home, workspace: current }))
  await refresh()
  showMenu()
  for (;;) {
    console.log('')
    const line = (await input.line('> ')).trim()
    if (!line) continue
    const parts = line.split(/\s+/)
    const cmd = parts[0].toLowerCase()
    const rest = parts.slice(1).join(' ')
    if (cmd === 'quit' || cmd === 'exit' || cmd === 'q') return
    if (cmd === 'help' || cmd === 'h' || cmd === '?') {
      printShellHelp()
    } else if (cmd === 'scan' || cmd === 'rescan' || cmd === 'list') {
      await refresh()
      showMenu()
    } else if (cmd === 'delete') {
      if (!state) await refresh()
      const match = /^-(d|s)(?:\s+(.*))?$/.exec(rest.trim())
      if (!match) {
        console.log('用法: delete -d <编号>（未使用文件/目录）或 delete -s <编号>（存活对话）；编号可写 1,3-5 或 ALL')
        continue
      }
      const mode = match[1]
      const indexText = (match[2] || '').trim()
      if (mode === 'd') {
        await runFileDeleteFlow({
          home,
          workspace: current,
          candidates: state ? state.candidates : [],
          args: { ...args, select: indexText || null, all: false, yes: false },
          input,
        })
      } else {
        await runSessionDeleteFlow({
          home,
          workspace: current,
          args: { ...args, select: indexText || null, all: false, yes: false },
          input,
          callerId,
          showList: false,
        })
      }
      await refresh()
      showMenu()
    } else if (cmd === 'workspaces') {
      printWorkspaces(listAllWorkspaces(home, readWorkspaceRegistry(home)))
      showMenu()
    } else if (cmd === 'use') {
      if (!rest) {
        console.log('用法: use <工作区编号|目录>')
        continue
      }
      let chosen = null
      if (/^\d+$/.test(rest)) {
        const workspaces = listAllWorkspaces(home, readWorkspaceRegistry(home))
        const entry = workspaces[Number(rest) - 1]
        if (!entry) {
          console.log('编号无效')
          continue
        }
        chosen = entry.path
      } else if (isDirectory(rest)) {
        chosen = path.resolve(rest)
      } else {
        console.log('目录不存在: ' + rest)
        continue
      }
      if (!isDirectory(chosen)) {
        console.log('目录不存在: ' + chosen)
        continue
      }
      current = chosen
      await refresh()
      showMenu()
    } else if (cmd === 'restore') {
      await restoreFlow({ home, args: { ...args, restoreId: rest || null, workspace: current }, input })
      showMenu()
    } else {
      console.log('未知命令: ' + line + '（输入 help 查看可用命令）')
    }
  }
}

// ---------------------------------------------------------------------------
// cli
// ---------------------------------------------------------------------------

function helpText() {
  return [
    'dsh-workspace-audit-cli v' + VERSION,
    '独立命令行工具：自动检测 DSH 工作区，列出仍存在的对话与未被任何对话使用的文件，',
    '再按编号选择删除（默认移入本工具自己的回收站，可恢复）。',
    '',
    '用法:',
    '  dsh-audit.exe [--workspace <目录>] [--all] [--select <编号>] [--yes] [--permanent]',
    '  dsh-audit.exe --list|<--json>',
    '  dsh-audit.exe --list-workspaces                             列出所有 DSH 工作区',
    '  dsh-audit.exe --restore [批次号]',
    '  dsh-audit.exe --help',
    '',
    '选项:',
    '  --workspace <目录>   指定工作区；不指定时按当前目录 / workspace.json 自动检测',
    '  --list               只列出对话与候选，不进入删除流程',
    '  --json               输出 JSON（包含完整候选列表），不进入交互',
    '  --select <编号>      预先选定编号，如 "1,3-5" 或 ALL；仍会要求确认',
    '  --all                选中全部候选',
    '  --yes                跳过 DELETE 确认（与 --all 或 --select 一起用）',
    '  --permanent          直接永久删除，不使用回收站（谨慎）',
    '  --include-caller     把触发本命令的会话也算作证据（默认自动排除 DSH_SESSION_ID）',
    '  --deep               连子目录里单个未使用文件也列出（默认只列根目录文件 + 整目录）',
    '  --no-pause           无参数双击运行时，结束后不等待“按回车键退出”',
    '  --list-workspaces    列出所有 DSH 工作区（含未登记在 workspace.json 的）并退出',
    '  --shell              强制进入交互命令提示符（无参数双击时会自动进入）',
    '  --exclude <名称,...> 额外跳过目录/文件名',
    '  --restore [批次号]   恢复回收站里的某一批；不给批次号时交互选择',
    '  --help               显示本帮助',
    '  --version            显示版本号',
    '',
    '删除流程:',
    '  先输入编号（如 1,3-5）选择项目，或输入 ALL 全选；确认时输入 DELETE',
    '  （或“删除”）。默认移入 %DSH_HOME%\\workspace-audit-trash\\<批次>，可恢复。',
    '',
    '交互模式（无参数双击或直接运行）：扫描后停在命令提示符，输入 help 可查看：',
    '  scan / delete -d <编号> / delete -s <编号> / workspaces / use <编号|目录> / restore / help / quit',
    '  delete -d = 删除未使用文件/目录，delete -s = 删除存活对话（编号来自报告列表，可写 1,3-5 或 ALL）',
    '  支持 Tab 补全：命令名、delete 后的 -s/-d、use 后的工作区编号、restore 后的批次号。',
  ].join('\n')
}

function parseArgs(argv) {
  const args = {
    workspace: null,
    list: false,
    json: false,
    all: false,
    select: null,
    yes: false,
    permanent: false,
    includeCaller: false,
    deep: false,
    noPause: false,
    listWorkspaces: false,
    shell: false,
    exclude: [],
    restore: false,
    restoreId: null,
    help: false,
    version: false,
  }
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index]
    if (arg === '--help' || arg === '-h') args.help = true
    else if (arg === '--version' || arg === '-v') args.version = true
    else if (arg === '--list') args.list = true
    else if (arg === '--json') args.json = true
    else if (arg === '--all' || arg === '-a') args.all = true
    else if (arg === '--yes' || arg === '-y') args.yes = true
    else if (arg === '--permanent') args.permanent = true
    else if (arg === '--include-caller') args.includeCaller = true
    else if (arg === '--deep') args.deep = true
    else if (arg === '--no-pause') args.noPause = true
    else if (arg === '--list-workspaces') args.listWorkspaces = true
    else if (arg === '--shell') args.shell = true
    else if (arg === '--workspace') args.workspace = argv[++index]
    else if (arg.startsWith('--workspace=')) args.workspace = arg.slice('--workspace='.length)
    else if (arg === '--select') args.select = argv[++index]
    else if (arg.startsWith('--select=')) args.select = arg.slice('--select='.length)
    else if (arg === '--exclude') args.exclude = args.exclude.concat(String(argv[++index] || '').split(',').filter(Boolean))
    else if (arg.startsWith('--exclude=')) args.exclude = args.exclude.concat(arg.slice('--exclude='.length).split(',').filter(Boolean))
    else if (arg === '--restore') {
      args.restore = true
      const next = argv[index + 1]
      if (next && !next.startsWith('-')) {
        args.restoreId = next
        index += 1
      }
    } else if (arg.startsWith('--restore=')) {
      args.restore = true
      args.restoreId = arg.slice('--restore='.length)
    } else if (!arg.startsWith('-')) {
      args.workspace = arg
    } else {
      throw new Error('未知参数: ' + arg)
    }
  }
  return args
}

async function restoreFlow({ home, args, input }) {
  const extraRoots = [path.join(process.cwd(), '.dsh-audit-trash')]
  if (args.workspace) extraRoots.push(path.join(args.workspace, '.dsh-audit-trash'))
  const batches = listBatches(home, extraRoots)
  if (batches.length === 0) {
    console.log('回收站为空: ' + trashRoot(home))
    return
  }
  let batch
  if (args.restoreId) {
    batch = batches.find((entry) => entry.batchId === args.restoreId)
    if (!batch) throw new Error('找不到批次: ' + args.restoreId)
  } else {
    console.log('回收站批次：')
    batches.forEach((entry, index) => {
      const kind = entry.kind === 'sessions' ? '对话' : '文件'
      console.log('  ' + (index + 1) + '. ' + entry.batchId + '  ' + formatDate(Date.parse(entry.createdAt)) + '  [' + kind + '] ' + entry.items.length + ' 项  ' + formatBytes(entry.size) + '  ' + entry.workspace)
    })
    for (;;) {
      const answer = await input.line('选择要恢复的批次编号（直接回车取消）: ')
      if (!answer.trim()) return
      const index = Number(answer.trim())
      if (Number.isInteger(index) && index >= 1 && index <= batches.length) {
        batch = batches[index - 1]
        break
      }
      console.log('请输入 1-' + batches.length + ' 之间的数字')
    }
  }
  const confirm = await input.line('输入 RESTORE 确认恢复 ' + batch.items.length + ' 项: ')
  if (!/^restore$/i.test(confirm.trim())) {
    console.log('已取消')
    return
  }
  const outcome = batch.kind === 'sessions'
    ? restoreSessionBatch({ ...batch, home })
    : restoreBatch(batch)
  console.log('已恢复 ' + outcome.restored + ' 项' + (outcome.remaining > 0 ? '，仍有 ' + outcome.remaining + ' 项未恢复' : ''))
}

async function main() {
  process.title = 'DSH 工作区审计'
  let args
  try {
    args = parseArgs(process.argv.slice(2))
  } catch (error) {
    console.error(String(error && error.message ? error.message : error))
    process.exitCode = 1
    return
  }
  printBanner(args.json)
  if (args.help) {
    console.log(helpText())
    return
  }
  if (args.version) {
    console.log('dsh-audit ' + VERSION)
    console.log('作者: ' + AUTHOR)
    console.log('制作工具: ' + MAKER)
    console.log(AI_NOTE)
    return
  }

  pauseAtExit = process.argv.slice(2).length === 0 && process.stdin.isTTY === true && !args.noPause

  const home = dshHome()
  if (!fs.existsSync(home)) {
    console.error('找不到 DSH 主目录: ' + home + '（可通过 DSH_HOME 环境变量指定）')
    process.exitCode = 1
    await maybePause()
    return
  }

  const input = makeInput()
  try {
    if (args.restore) {
      await restoreFlow({ home, args, input })
      return
    }
    if (args.listWorkspaces) {
      printWorkspaces(listAllWorkspaces(home, readWorkspaceRegistry(home)))
      return
    }

    const registry = readWorkspaceRegistry(home)
    const workspace = await detectWorkspace({
      home,
      cwd: process.cwd(),
      registry,
      input,
      explicit: args.workspace,
      quiet: args.json,
    })
    if (!workspace) return

    if (args.shell || (process.argv.slice(2).length === 0 && process.stdin.isTTY === true)) {
      await shell({
        home,
        workspace,
        args,
        input,
        callerId: process.env.DSH_SESSION_ID || null,
      })
      return
    }

    const result = auditWorkspace({
      home,
      workspace,
      exclude: args.exclude,
      skipDirs: computeProgramDirs(workspace),
      excludeSessionId: args.includeCaller ? null : (process.env.DSH_SESSION_ID || null),
    })
    const candidates = buildCandidates(result, args.deep)

    if (args.json) {
      console.log(JSON.stringify({
        version: VERSION,
        workspace: result.workspace,
        home: result.home,
        deep: args.deep,
        excludedSessionId: result.excludedSessionId,
        sessions: result.sessions,
        candidates: candidates.map((item, index) => ({ index: index + 1, ...item })),
        usedFiles: result.files.filter((file) => file.status === 'used').length,
        totalFiles: result.files.length,
        elapsedMs: result.elapsedMs,
      }, null, 2))
      return
    }

    printReport(result, candidates)

    if (args.list) return
    await runFileDeleteFlow({ home, workspace: result.workspace, candidates, args, input })
  } finally {
    input.close()
    await maybePause()
  }
}

main().catch(async (error) => {
  console.error('错误: ' + (error && error.message ? error.message : String(error)))
  process.exitCode = 1
  await maybePause()
})
