/**
 * DSH Mobile Remote — Zero-Knowledge E2EE iOS PWA (v2)
 * - Incremental DOM updates (never destroys textarea or resets scroll while typing)
 * - Clipboard image paste (supports iOS "Copy and Delete" screenshots via paste & 1-tap button)
 * - Auto-growing textarea & visualViewport keyboard handling
 * - Collapsed intermediate tool steps & stripped system reminders for a crisp chat view
 * - Preserves #r=&k= in Safari so iOS "Add to Home Screen" auto-pairs standalone PWA
 */

import { SESSION_SWIPE_WIDTH, swipeAxis, swipeOffset, swipeRevealed } from './session-swipe.js?v=32'
import { composerActions } from './composer-actions.js?v=32'
import { addHistoryRange, applySessionOpenHistory, cachedHistoryTail, historyRange, historySections, mergeItemsBySeq } from './session-history.js?v=33'
import { formatSessionUsage } from './session-usage.js?v=33'
import { copyCodeText, renderCodeBlock } from './code-copy.js?v=34'

const STORAGE_KEY = 'dsh_mobile_remote_pairing_v1'
const HKDF_SALT = new TextEncoder().encode('dsh-mobile-remote-v1')
const INFO_H2M = new TextEncoder().encode('host->mobile')
const INFO_M2H = new TextEncoder().encode('mobile->host')

// ---------------------------------------------------------------------------
// Base64URL & WebCrypto E2EE
// ---------------------------------------------------------------------------
function bytesToBase64Url(bytes) {
  let bin = ''
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function base64UrlToBytes(str) {
  const padded = String(str || '').replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((String(str || '').length + 3) % 4)
  const bin = atob(padded)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

async function deriveChannelId(roomId) {
  const data = new TextEncoder().encode(`dsh-mobile-channel:${roomId}`)
  const digest = await crypto.subtle.digest('SHA-256', data)
  return bytesToBase64Url(new Uint8Array(digest))
}

class MobileE2EECipher {
  static async create(roomId, masterKeyB64Url) {
    const rawKey = base64UrlToBytes(masterKeyB64Url)
    if (rawKey.length !== 32) throw new Error('Invalid E2EE key length')
    const baseKey = await crypto.subtle.importKey('raw', rawKey, 'HKDF', false, ['deriveKey'])
    const [recvKey, sendKey] = await Promise.all([
      crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: INFO_H2M },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt'],
      ),
      crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: INFO_M2H },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt'],
      ),
    ])
    const sidBytes = crypto.getRandomValues(new Uint8Array(4))
    const sid = Array.from(sidBytes).map((b) => b.toString(16).padStart(2, '0')).join('')
    return new MobileE2EECipher(roomId, sendKey, recvKey, sid)
  }

  constructor(roomId, sendKey, recvKey, sid) {
    this.roomId = roomId
    this.sendKey = sendKey
    this.recvKey = recvKey
    this.sid = sid
    this.sendSeq = 0
    this.seenSeqBySid = new Map()
  }

  async encrypt(payload) {
    this.sendSeq += 1
    const seq = this.sendSeq
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const aad = new TextEncoder().encode(`v1|m2h|${this.roomId}|${this.sid}|${seq}`)
    const pt = new TextEncoder().encode(JSON.stringify(payload))
    const ctBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, this.sendKey, pt)
    return {
      v: 1,
      dir: 'm2h',
      sid: this.sid,
      seq,
      iv: bytesToBase64Url(iv),
      ct: bytesToBase64Url(new Uint8Array(ctBuf)),
    }
  }

  async decrypt(envelope) {
    if (!envelope || envelope.v !== 1 || envelope.dir !== 'h2m') throw new Error('Invalid envelope')
    const prev = this.seenSeqBySid.get(envelope.sid) ?? 0
    if (!Number.isInteger(envelope.seq) || envelope.seq <= prev) throw new Error('Replay detected')
    const iv = base64UrlToBytes(envelope.iv)
    const ct = base64UrlToBytes(envelope.ct)
    const aad = new TextEncoder().encode(`v1|h2m|${this.roomId}|${envelope.sid}|${envelope.seq}`)
    const ptBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, this.recvKey, ct)
    this.seenSeqBySid.set(envelope.sid, envelope.seq)
    return JSON.parse(new TextDecoder().decode(ptBuf))
  }
}

// ---------------------------------------------------------------------------
// Pairing persistence (keeps hash in Safari for Add-to-Home-Screen!)
// ---------------------------------------------------------------------------
function isStandalonePwa() {
  return Boolean(window.navigator.standalone || window.matchMedia?.('(display-mode: standalone)')?.matches)
}

function parsePairingInput(rawUrlOrHash) {
  const str = String(rawUrlOrHash || '').trim()
  let hashStr = str
  if (str.includes('#')) hashStr = str.slice(str.indexOf('#') + 1)
  else if (str.startsWith('?')) hashStr = str.slice(1)
  const params = new URLSearchParams(hashStr)
  const r = params.get('r')
  const k = params.get('k')
  const w = params.get('w') || ''
  if (!r || !k) return null
  return { roomId: r, masterKey: k, relayUrl: w }
}

function loadPairing() {
  if (location.hash && location.hash.length > 1) {
    const parsed = parsePairingInput(location.hash)
    if (parsed) {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(parsed))
      // Only strip hash inside standalone PWA; keep in Safari so Add-to-Home-Screen saves it!
      if (isStandalonePwa()) {
        try { history.replaceState(null, '', location.pathname + location.search) } catch {}
      }
      return parsed
    }
  }
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || 'null')
    if (saved && saved.roomId && saved.masterKey) return saved
  } catch {}
  return null
}

// ---------------------------------------------------------------------------
// Helpers: Markdown, Redaction/Cleanup, Image Compression
// ---------------------------------------------------------------------------
function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function cleanUserText(text) {
  return String(text || '').replace(/<system-reminder>[\s\S]*?<\/system-reminder>/g, '').trim()
}

const mermaidSourceById = new Map()
const mermaidSvgCache = new Map()
let mermaidLoadPromise = null
let mermaidSeq = 0

function isLightTheme() {
  return Boolean(window.matchMedia?.('(prefers-color-scheme: light)')?.matches)
}

function configureMermaidTheme(mm) {
  const light = isLightTheme()
  mm.initialize({
    startOnLoad: false,
    theme: light ? 'default' : 'dark',
    securityLevel: 'loose',
    fontFamily: '-apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif',
    themeVariables: light ? {
      background: '#ffffff',
      primaryColor: '#eff6ff',
      primaryTextColor: '#0f172a',
      primaryBorderColor: '#3b82f6',
      lineColor: '#475569',
      secondaryColor: '#f1f5f9',
      tertiaryColor: '#f8fafc',
      clusterBkg: '#f8fafc',
      clusterBorder: '#cbd5e1',
      actorBkg: '#eff6ff',
      actorBorder: '#3b82f6',
      actorTextColor: '#0f172a',
      noteBkgColor: '#fef3c7',
      noteTextColor: '#78350f',
      noteBorderColor: '#f59e0b',
    } : {
      background: '#0b1018',
      primaryColor: '#1e293b',
      primaryTextColor: '#f1f5f9',
      primaryBorderColor: '#60a5fa',
      lineColor: '#94a3b8',
      secondaryColor: '#172033',
      tertiaryColor: '#0f172a',
      clusterBkg: '#0f172a',
      clusterBorder: '#334155',
      actorBkg: '#1e293b',
      actorBorder: '#60a5fa',
      actorTextColor: '#f1f5f9',
      noteBkgColor: '#292524',
      noteTextColor: '#fde68a',
      noteBorderColor: '#d97706',
    },
  })
}

function loadMermaid() {
  if (window.mermaid) return Promise.resolve(window.mermaid)
  if (!mermaidLoadPromise) {
    mermaidLoadPromise = new Promise((resolve, reject) => {
      const sc = document.createElement('script')
      sc.src = './vendor/mermaid.min.js'
      sc.onload = () => {
        if (window.mermaid) {
          configureMermaidTheme(window.mermaid)
          resolve(window.mermaid)
        } else reject(new Error('Mermaid failed to load'))
      }
      sc.onerror = () => reject(new Error('Failed to fetch mermaid.min.js'))
      document.head.appendChild(sc)
    })
  }
  return mermaidLoadPromise
}

function openZoomLightbox({ kind, content }) {
  const el = document.createElement('div')
  el.className = 'lightbox'
  el.innerHTML = `
    <div class="lb-bar">
      <div class="lb-zoom-group">
        <button type="button" class="lb-btn" id="lb-out">−</button>
        <button type="button" class="lb-btn" id="lb-reset">100%</button>
        <button type="button" class="lb-btn" id="lb-in">+</button>
      </div>
      <button type="button" class="lb-close" id="lb-close">关闭 ×</button>
    </div>
    <div class="lb-stage" id="lb-stage">
      <div class="lb-content" id="lb-content"></div>
    </div>
  `
  document.body.appendChild(el)

  const stage = el.querySelector('#lb-stage')
  const box = el.querySelector('#lb-content')
  const resetBtn = el.querySelector('#lb-reset')

  let baseW = 360
  let baseH = 360
  let scale = 1

  const applyScale = (next) => {
    scale = Math.max(0.5, Math.min(5, Math.round(next * 100) / 100))
    const target = box.firstElementChild
    if (target) {
      target.style.width = `${Math.round(baseW * scale)}px`
      target.style.height = `${Math.round(baseH * scale)}px`
    }
    resetBtn.textContent = `${Math.round(scale * 100)}%`
  }

  if (kind === 'svg') {
    box.innerHTML = content
    const svg = box.querySelector('svg')
    if (svg) {
      svg.removeAttribute('width')
      svg.removeAttribute('height')
      svg.style.maxWidth = 'none'
      const vb = (svg.getAttribute('viewBox') || '').trim().split(/[\s,]+/).map(Number)
      if (vb.length === 4 && vb[2] > 0 && vb[3] > 0) {
        baseW = vb[2]
        baseH = vb[3]
      } else {
        baseW = 900
        baseH = 500
      }
      // Start at a crisp readable scale on mobile (at least ~900px wide for wide flowcharts)
      const initScale = baseW > 600 ? Math.max(1, 900 / baseW) : Math.max(1.2, (window.innerWidth - 32) / baseW)
      applyScale(initScale)
    }
  } else {
    const img = document.createElement('img')
    img.src = content
    box.appendChild(img)
    img.onload = () => {
      const fitW = window.innerWidth - 32
      baseW = fitW
      baseH = Math.round(fitW * (img.naturalHeight / Math.max(1, img.naturalWidth)))
      applyScale(1)
    }
  }

  el.querySelector('#lb-close').addEventListener('click', () => {
    el.remove()
    scheduleReadAcknowledgement()
  })
  el.querySelector('#lb-in').addEventListener('click', () => applyScale(scale * 1.35))
  el.querySelector('#lb-out').addEventListener('click', () => applyScale(scale / 1.35))
  resetBtn.addEventListener('click', () => applyScale(kind === 'svg' && baseW > 600 ? 1 : 1))

  // Two-finger pinch-to-zoom & double-tap zoom
  let pinchDist0 = 0
  let pinchScale0 = 1
  let lastTapTs = 0

  stage.addEventListener('touchstart', (e) => {
    if (e.touches.length === 2) {
      const dx = e.touches[0].clientX - e.touches[1].clientX
      const dy = e.touches[0].clientY - e.touches[1].clientY
      pinchDist0 = Math.hypot(dx, dy)
      pinchScale0 = scale
    } else if (e.touches.length === 1) {
      const now = Date.now()
      if (now - lastTapTs < 300) {
        applyScale(scale > 1.6 ? 1 : 2.2)
      }
      lastTapTs = now
    }
  }, { passive: true })

  stage.addEventListener('touchmove', (e) => {
    if (e.touches.length === 2 && pinchDist0 > 10) {
      e.preventDefault()
      const dx = e.touches[0].clientX - e.touches[1].clientX
      const dy = e.touches[0].clientY - e.touches[1].clientY
      const dist = Math.hypot(dx, dy)
      applyScale(pinchScale0 * (dist / pinchDist0))
    }
  }, { passive: false })
}

function openSvgLightbox(svgHtml) {
  openZoomLightbox({ kind: 'svg', content: svgHtml })
}

function adaptMermaidSourceForTheme(src, light) {
  return String(src || '').replace(/\brect\s+rgb\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)/gi, (m, rs, gs, bs) => {
    const r = Number(rs), g = Number(gs), b = Number(bs)
    const lum = 0.299 * r + 0.587 * g + 0.114 * b
    if (light && lum < 120) {
      return `rect rgba(${Math.min(255, r + 90)}, ${Math.min(255, g + 90)}, ${Math.min(255, b + 90)}, 0.22)`
    }
    if (!light && lum > 170) {
      return `rect rgba(${Math.max(0, r - 90)}, ${Math.max(0, g - 90)}, ${Math.max(0, b - 90)}, 0.22)`
    }
    return m
  })
}

async function hydrateMermaidDiagrams(container) {
  if (!container) return
  const cards = Array.from(container.querySelectorAll('.mermaid-card[data-m-id]'))
  if (cards.length === 0) return

  let mm
  try { mm = await loadMermaid() } catch { return }

  for (const card of cards) {
    if (card.dataset.mDone === '1') continue
    const id = card.dataset.mId
    const src = mermaidSourceById.get(id)
    if (!src) continue
    const target = card.querySelector('.mermaid-render')
    if (!target) continue

    try {
      const cacheKey = `${isLightTheme() ? "light" : "dark"}:${src}`
      let svg = mermaidSvgCache.get(cacheKey)
      if (!svg) {
        const themedSrc = adaptMermaidSourceForTheme(src, isLightTheme())
        const res = await mm.render(`mmd_${++mermaidSeq}`, themedSrc)
        svg = res.svg
        mermaidSvgCache.set(cacheKey, svg)
        if (mermaidSvgCache.size > 40) {
          const oldest = mermaidSvgCache.keys().next().value
          if (oldest) mermaidSvgCache.delete(oldest)
        }
      }
      target.innerHTML = svg
      const svgEl = target.querySelector('svg')
      if (svgEl) {
        const vb = (svgEl.getAttribute('viewBox') || '').trim().split(/[\s,]+/).map(Number)
        if (vb.length === 4 && vb[2] > 0 && vb[3] > 0) {
          const fitW = Math.max(280, Math.min(vb[2], (target.clientWidth || 340) - 20))
          const fitH = Math.max(120, Math.round(fitW * (vb[3] / vb[2])))
          svgEl.removeAttribute('width')
          svgEl.removeAttribute('height')
          svgEl.style.width = `${fitW}px`
          svgEl.style.height = `${fitH}px`
          svgEl.style.maxWidth = 'none'
        }
      }
      card.dataset.mDone = '1'
      card.addEventListener('click', () => openSvgLightbox(svg))
    } catch (err) {
      target.innerHTML = `<pre style="margin:0;width:100%"><code>${esc(src)}</code></pre>`
      card.dataset.mDone = '1'
    }
  }
}

function renderInline(text) {
  const codeSlots = []
  let s = String(text || '').replace(/`([^`\n]+)`/g, (_, c) => {
    const idx = codeSlots.length
    codeSlots.push(`<code>${esc(c)}</code>`)
    return `\u0001CODE${idx}\u0001`
  })
  // Markdown links [label](<dest>) or [label](dest)
  const linkSlots = []
  s = s.replace(/\[([^\]]+)\]\((?:<([^>]+)>|([^)\s]+))\)/g, (_, label, d1, d2) => {
    const dest = d1 || d2 || ''
    const idx = linkSlots.length
    if (/^https?:\/\//i.test(dest)) {
      linkSlots.push(`<a href="${esc(dest)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`)
    } else {
      linkSlots.push(`<code>${esc(label)}</code>`)
    }
    return `\u0001LINK${idx}\u0001`
  })
  s = esc(s)
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
  s = s.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, '$1<em>$2</em>')
  s = s.replace(/\u0001LINK(\d+)\u0001/g, (_, i) => linkSlots[Number(i)])
  s = s.replace(/\u0001CODE(\d+)\u0001/g, (_, i) => codeSlots[Number(i)])
  return s
}

function splitTableRow(line) {
  return line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim())
}

function isTableSep(line) {
  const cells = splitTableRow(line)
  return cells.length >= 2 && cells.every((c) => /^:?-{2,}:?$/.test(c))
}

function renderMarkdown(text, { copyFences = false } = {}) {
  const raw = String(text || '').replace(/\r\n/g, '\n')
  const fences = []
  const withPlaceholders = raw.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_, lang, code) => {
    const idx = fences.length
    const cleanCode = code.replace(/\n$/, '')
    if (String(lang || '').toLowerCase() === 'mermaid') {
      const mId = `m_${++mermaidSeq}`
      mermaidSourceById.set(mId, cleanCode)
      const cached = mermaidSvgCache.get(`${isLightTheme() ? "light" : "dark"}:${cleanCode}`)
      fences.push(`<div class="mermaid-card" data-m-id="${mId}"><div class="mermaid-head"><span>📊 Mermaid 图表</span><span>点击放大查看 ⤢</span></div><div class="mermaid-render">${cached || '<span style="color:var(--text-2);font-size:12px">图表渲染中...</span>'}</div></div>`)
    } else {
      fences.push(renderCodeBlock(esc(cleanCode), { copy: copyFences }))
    }
    return `\n\u0000FENCE${idx}\u0000\n`
  })

  const lines = withPlaceholders.split('\n')
  const html = []
  let i = 0

  while (i < lines.length) {
    const line = lines[i]
    const trimmed = line.trim()

    if (!trimmed) { i++; continue }

    // Fenced block placeholder
    const fm = /^\u0000FENCE(\d+)\u0000$/.exec(trimmed)
    if (fm) { html.push(fences[Number(fm[1])]); i++; continue }

    // Horizontal rule
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) { html.push('<hr/>'); i++; continue }

    // Headings
    const hm = /^(#{1,4})\s+(.+)$/.exec(trimmed)
    if (hm) {
      const lvl = hm[1].length
      html.push(`<h${lvl}>${renderInline(hm[2])}</h${lvl}>`)
      i++
      continue
    }

    // Markdown table
    if (trimmed.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const headers = splitTableRow(lines[i])
      i += 2
      const rows = []
      while (i < lines.length && lines[i].trim() && lines[i].includes('|')) {
        rows.push(splitTableRow(lines[i]))
        i++
      }
      const thead = `<thead><tr>${headers.map((h) => `<th>${renderInline(h)}</th>`).join('')}</tr></thead>`
      const tbody = `<tbody>${rows.map((r) => `<tr>${headers.map((_, ci) => `<td>${renderInline(r[ci] || '')}</td>`).join('')}</tr>`).join('')}</tbody>`
      html.push(`<div class="md-table-wrap"><table class="md-table">${thead}${tbody}</table></div>`)
      continue
    }

    // Blockquote
    if (trimmed.startsWith('>')) {
      const qLines = []
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        qLines.push(lines[i].trim().replace(/^>\s?/, ''))
        i++
      }
      html.push(`<blockquote>${qLines.map(renderInline).join('<br/>')}</blockquote>`)
      continue
    }

    // Unordered list
    if (/^[-*+]\s+/.test(trimmed)) {
      const items = []
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(`<li>${renderInline(lines[i].replace(/^\s*[-*+]\s+/, ''))}</li>`)
        i++
      }
      html.push(`<ul>${items.join('')}</ul>`)
      continue
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items = []
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(`<li>${renderInline(lines[i].replace(/^\s*\d+\.\s+/, ''))}</li>`)
        i++
      }
      html.push(`<ol>${items.join('')}</ol>`)
      continue
    }

    // Paragraph (collect consecutive plain lines)
    const pLines = []
    while (i < lines.length) {
      const t = lines[i].trim()
      if (!t || /^\u0000FENCE\d+\u0000$/.test(t) || /^#{1,4}\s+/.test(t) || /^(-{3,}|\*{3,}|_{3,})$/.test(t) || t.startsWith('>') || /^[-*+]\s+/.test(t) || /^\d+\.\s+/.test(t)) break
      if (t.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) break
      pLines.push(renderInline(lines[i]))
      i++
    }
    if (pLines.length > 0) html.push(`<p>${pLines.join('<br/>')}</p>`)
  }

  return html.join('')
}

function relTime(ts) {
  if (!ts) return ''
  const sec = Math.max(0, Math.floor((Date.now() - ts) / 1000))
  if (sec < 60) return '刚刚'
  const min = Math.floor(sec / 60)
  if (min < 60) return `${min} 分钟前`
  const hr = Math.floor(min / 60)
  if (hr < 24) return `${hr} 小时前`
  return `${Math.floor(hr / 24)} 天前`
}

async function compressImageBlob(blob, name = 'screenshot.jpg') {
  const maxSide = 1280
  if (typeof createImageBitmap === 'function') {
    try {
      const bmp = await createImageBitmap(blob)
      let { width, height } = bmp
      if (width > maxSide || height > maxSide) {
        const scale = maxSide / Math.max(width, height)
        width = Math.round(width * scale)
        height = Math.round(height * scale)
      }
      const canvas = document.createElement('canvas')
      canvas.width = width
      canvas.height = height
      canvas.getContext('2d').drawImage(bmp, 0, 0, width, height)
      bmp.close?.()
      const dataUrl = canvas.toDataURL('image/jpeg', 0.84)
      return { name, mediaType: 'image/jpeg', dataBase64: dataUrl.split(',')[1], previewUrl: dataUrl }
    } catch {}
  }
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(blob)
    const img = new Image()
    img.onerror = () => { URL.revokeObjectURL(url); reject(new Error('图片解码失败')) }
    img.onload = () => {
      let { width, height } = img
      if (width > maxSide || height > maxSide) {
        const scale = maxSide / Math.max(width, height)
        width = Math.round(width * scale)
        height = Math.round(height * scale)
      }
      const canvas = document.createElement('canvas')
      canvas.width = width
      canvas.height = height
      canvas.getContext('2d').drawImage(img, 0, 0, width, height)
      URL.revokeObjectURL(url)
      const dataUrl = canvas.toDataURL('image/jpeg', 0.84)
      resolve({ name, mediaType: 'image/jpeg', dataBase64: dataUrl.split(',')[1], previewUrl: dataUrl })
    }
    img.src = url
  })
}

// ---------------------------------------------------------------------------
// App State & Relay Transport
// ---------------------------------------------------------------------------
const state = {
  pairing: loadPairing(),
  wsState: 'disconnected',
  hostOnline: false,
  safeMode: false,
  view: 'overview', // pair | overview | session
  mountedView: null,
  workspaces: [],
  sessions: [],
  pendingApprovals: [],
  pendingQuestions: [],
  activeSessionId: null,
  activeSessionTitle: '',
  activeSessionRunning: false,
  activeSessionCursor: 0,
  activeSessionReady: false,
  historyRanges: [],
  historyUnsupported: false,
  historyError: null,
  historyRequest: null,
  browsingHistory: false,
  activeUsage: null,
  overviewNotice: '',
  activeQueue: [],
  canUnqueue: false,
  activeReading: null,
  renderedThroughTurn: 0,
  activeModel: null,
  activePreset: null,
  activePresetLocked: false,
  modelCatalog: null,
  presets: [],
  overviewHash: '',
  items: [],
  streamText: '',
  streamReasoning: '',
  activeTools: [],
  pendingImages: [],
  sheet: null,
  questionSelections: {},
  errorBanner: '',
  pushEnabled: false,
  showAllSessions: false,
  searchQuery: '',
  expandedWorkspaces: new Set(),
}

let cipher = null
let ws = null
let reconnectTimer = null
let heartbeatTimer = null
let pongTimeoutTimer = null
let pendingProbeRefresh = false
const WS_HEARTBEAT_MS = 15000
const WS_PONG_TIMEOUT_MS = 6000
const WS_RESUME_PROBE_MS = 3000
const rpcPending = new Map()
let rpcCounter = 0
let rpcSend = Promise.resolve()
let modelCatalogPromise = null
let modelCatalogFresh = false
let presetsPromise = null
let presetsFresh = false
let sessionViewGeneration = 0
let sessionOpenRequest = 0
let readingChange = 0
let queueChange = 0
let readAck = null
let readFrame = null
let refreshOverviewList = null
let overviewRequest = 0
const archiveRequests = new Set()
const sendingSessions = new Set()
const pendingDraftWrites = new Map()

const ASTRA_BUDGET_PRESET_ID = 'astra-budget'
const ASTRA_HIGH_SELECTION = {
  provider: 'dsh-proxy',
  model: 'gpt-6.3-astra',
  reasoningEffort: 'high',
}

// ---------------------------------------------------------------------------
// Local-First IndexedDB Cache (Overview, Sessions, Model Catalog, Drafts)
// ---------------------------------------------------------------------------
const CACHE_DB_NAME = 'dsh-mobile-remote-cache-v1'
const MAX_CACHED_SESSIONS = 30
let cacheDbPromise = null

function openCacheDb() {
  if (typeof indexedDB === 'undefined') return Promise.resolve(null)
  if (cacheDbPromise) return cacheDbPromise
  cacheDbPromise = new Promise((resolve) => {
    try {
      const req = indexedDB.open(CACHE_DB_NAME, 1)
      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta', { keyPath: 'key' })
        if (!db.objectStoreNames.contains('sessions')) db.createObjectStore('sessions', { keyPath: 'sessionId' })
        if (!db.objectStoreNames.contains('drafts')) db.createObjectStore('drafts', { keyPath: 'sessionId' })
      }
      req.onsuccess = () => resolve(req.result)
      req.onerror = () => resolve(null)
    } catch {
      resolve(null)
    }
  })
  return cacheDbPromise
}

async function cacheGet(storeName, key) {
  const db = await openCacheDb()
  if (!db) return null
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(storeName, 'readonly')
      const req = tx.objectStore(storeName).get(key)
      req.onsuccess = () => resolve(req.result || null)
      req.onerror = () => resolve(null)
    } catch {
      resolve(null)
    }
  })
}

async function cachePut(storeName, value) {
  const db = await openCacheDb()
  if (!db) return
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(storeName, 'readwrite')
      tx.objectStore(storeName).put(value)
      tx.oncomplete = () => resolve()
      tx.onerror = () => resolve()
    } catch {
      resolve()
    }
  })
}

async function cacheDelete(storeName, key) {
  const db = await openCacheDb()
  if (!db) return
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(storeName, 'readwrite')
      tx.objectStore(storeName).delete(key)
      tx.oncomplete = () => resolve()
      tx.onerror = () => resolve()
    } catch {
      resolve()
    }
  })
}

async function cachePruneSessions() {
  const db = await openCacheDb()
  if (!db) return
  return new Promise((resolve) => {
    try {
      const tx = db.transaction('sessions', 'readwrite')
      const store = tx.objectStore('sessions')
      const req = store.getAll()
      req.onsuccess = () => {
        const rows = req.result || []
        if (rows.length > MAX_CACHED_SESSIONS) {
          rows.sort((a, b) => (a.updatedAt || 0) - (b.updatedAt || 0))
          for (const old of rows.slice(0, rows.length - MAX_CACHED_SESSIONS)) {
            store.delete(old.sessionId)
          }
        }
      }
      tx.oncomplete = () => resolve()
      tx.onerror = () => resolve()
    } catch {
      resolve()
    }
  })
}

async function cacheClearAll() {
  const db = await openCacheDb()
  if (!db) return
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(['meta', 'sessions', 'drafts'], 'readwrite')
      tx.objectStore('meta').clear()
      tx.objectStore('sessions').clear()
      tx.objectStore('drafts').clear()
      tx.oncomplete = () => resolve()
      tx.onerror = () => resolve()
    } catch {
      resolve()
    }
  })
}

function persistActiveSessionCache() {
  if (!state.activeSessionId) return
  const { items, range } = cachedHistoryTail(state.items, state.historyRanges, 120)
  cachePut('sessions', {
    sessionId: state.activeSessionId,
    title: state.activeSessionTitle,
    cursor: state.activeSessionCursor,
    items,
    historyRange: range,
    activeModel: state.activeModel,
    activePreset: state.activePreset,
    activePresetLocked: state.activePresetLocked,
    updatedAt: Date.now(),
  }).then(() => cachePruneSessions())
}

function normalizeModelRef(ref) {
  if (!ref) return null
  if (typeof ref === 'string') return { provider: '', model: ref, reasoningEffort: '' }
  if (typeof ref === 'object' && ref.model) {
    return {
      provider: ref.provider || '',
      model: String(ref.model),
      reasoningEffort: ref.reasoningEffort ? String(ref.reasoningEffort) : '',
    }
  }
  return null
}

function resolveActiveModelInfo() {
  let provider = state.activeModel?.provider || ''
  let modelId = state.activeModel?.model || ''
  let reasoningEffort = state.activeModel?.reasoningEffort || ''
  if (!modelId) {
    for (let i = state.items.length - 1; i >= 0; i--) {
      if (state.items[i]?.model) {
        modelId = String(state.items[i].model)
        if (!provider && state.items[i]?.provider) provider = String(state.items[i].provider)
        if (!reasoningEffort && state.items[i]?.reasoningEffort) reasoningEffort = String(state.items[i].reasoningEffort)
        break
      }
    }
  }
  if (!modelId && state.modelCatalog?.default?.model) {
    provider = state.modelCatalog.default.provider || ''
    modelId = String(state.modelCatalog.default.model)
    if (!reasoningEffort && state.modelCatalog.default.reasoningEffort) {
      reasoningEffort = String(state.modelCatalog.default.reasoningEffort)
    }
  }
  let modelObj = null
  const groups = state.modelCatalog?.groups || state.modelCatalog?.providers || []
  for (const g of groups) {
    const gid = g.id || g.provider || ''
    if (provider && gid && gid !== provider) continue
    for (const m of g.models || []) {
      const mid = typeof m === 'string' ? m : m.id
      if (mid === modelId) {
        modelObj = typeof m === 'string' ? { id: m, name: m } : m
        if (!provider && gid) provider = gid
        break
      }
    }
    if (modelObj) break
  }
  const modelLabel = modelObj ? (modelObj.name || modelObj.label || modelObj.id) : (modelId || '模型')
  const efforts = Array.isArray(modelObj?.reasoning?.efforts) ? modelObj.reasoning.efforts : []
  let effectiveEffort = reasoningEffort
  if (efforts.length > 0) {
    if (!effectiveEffort || !efforts.some((e) => e.id === effectiveEffort)) {
      const def = state.modelCatalog?.default
      if (def?.model === modelId && def?.reasoningEffort && efforts.some((e) => e.id === def.reasoningEffort)) {
        effectiveEffort = def.reasoningEffort
      } else if (modelObj?.reasoning?.defaultEffort && efforts.some((e) => e.id === modelObj.reasoning.defaultEffort)) {
        effectiveEffort = modelObj.reasoning.defaultEffort
      } else {
        effectiveEffort = ''
      }
    }
  }
  const effortObj = efforts.find((e) => e.id === effectiveEffort) || null
  const effortLabel = effortObj ? (effortObj.name || effortObj.id) : (effectiveEffort || '默认')
  return {
    provider,
    modelId,
    modelLabel,
    reasoningEffort: effectiveEffort,
    effortLabel,
    efforts,
  }
}

function ensureModelCatalog() {
  if ((state.modelCatalog && modelCatalogFresh) || modelCatalogPromise || !state.hostOnline) return
  modelCatalogPromise = sendRpc('rpc/models')
    .then((data) => {
      state.modelCatalog = data
      modelCatalogFresh = true
      cachePut('meta', { key: 'modelCatalog', data, updatedAt: Date.now() })
      updateSessionTopbarAndSendBtn()
    })
    .catch(() => {})
    .finally(() => {
      modelCatalogPromise = null
    })
}

function hasAstraBudgetPreset() {
  return Array.isArray(state.presets) && state.presets.some((p) => p && p.id === ASTRA_BUDGET_PRESET_ID && !p.broken)
}

function resolveActivePresetInfo() {
  const list = Array.isArray(state.presets) ? state.presets : []
  const id = state.activePreset || ''
  const found = id ? list.find((p) => p.id === id) : list.find((p) => p.isDefault)
  const label = found ? (found.name || found.id) : (id || '默认')
  return {
    id: id || found?.id || '',
    label,
    locked: Boolean(state.activePresetLocked),
    presets: list.filter((p) => !p.broken),
  }
}

function ensurePresets() {
  if ((state.presets.length > 0 && presetsFresh) || presetsPromise || !state.hostOnline) return
  presetsPromise = sendRpc('rpc/presets')
    .then((data) => {
      const list = Array.isArray(data?.presets) ? data.presets : []
      state.presets = list
      presetsFresh = true
      cachePut('meta', { key: 'presets', data: list, updatedAt: Date.now() })
      if (state.view === 'overview') renderOverviewView()
      else if (state.view === 'session') updateSessionTopbarAndSendBtn()
    })
    .catch(() => {})
    .finally(() => {
      presetsPromise = null
    })
}

function defaultRelayUrl() {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:'
  return `${proto}//${location.host}/ws`
}

function sendRpc(type, payload = {}, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    if (!ws || ws.readyState !== 1 || !cipher) {
      reject(new Error('未连接到电脑端 DSH'))
      return
    }
    const socket = ws
    const activeCipher = cipher
    const reqId = globalThis.crypto?.randomUUID?.() || `r${++rpcCounter}_${Date.now()}`
    const timer = setTimeout(() => {
      rpcPending.delete(reqId)
      reject(Object.assign(new Error('请求超时'), { unconfirmed: true }))
    }, timeoutMs)
    rpcPending.set(reqId, { resolve, reject, timer })
    rpcSend = rpcSend.then(async () => {
      if (ws !== socket || !rpcPending.has(reqId)) return
      const envelope = await activeCipher.encrypt({ type, reqId, ...payload })
      if (ws !== socket || !rpcPending.has(reqId)) return
      socket.send(JSON.stringify({ kind: 'e2ee', envelope }))
    }).catch((err) => {
      clearTimeout(timer)
      rpcPending.delete(reqId)
      reject(err)
    })
  })
}

function clearPongTimer() {
  if (pongTimeoutTimer) { clearTimeout(pongTimeoutTimer); pongTimeoutTimer = null }
}

function rejectAllPendingRpc(message) {
  for (const [reqId, entry] of rpcPending.entries()) {
    clearTimeout(entry.timer)
    rpcPending.delete(reqId)
    entry.reject(Object.assign(new Error(message), { unconfirmed: true }))
  }
}

function forceReconnect(sock) {
  if (ws !== sock) return
  clearPongTimer()
  pendingProbeRefresh = false
  if (heartbeatTimer) { clearInterval(heartbeatTimer); heartbeatTimer = null }
  ws = null
  try { sock.close() } catch {}
  state.wsState = 'disconnected'
  state.hostOnline = false
  rejectAllPendingRpc('连接已断开，正在重连...')
  updateUi('status')
  connectRelay()
}

function sendPingProbe(timeoutMs = WS_PONG_TIMEOUT_MS, refreshOnPong = false) {
  if (!state.pairing) return
  if (!ws || ws.readyState !== 1) {
    connectRelay()
    return
  }
  const sock = ws
  if (refreshOnPong) pendingProbeRefresh = true
  if (!pongTimeoutTimer) {
    pongTimeoutTimer = setTimeout(() => {
      pongTimeoutTimer = null
      forceReconnect(sock)
    }, timeoutMs)
  }
  try {
    sock.send(JSON.stringify({ kind: 'ping', ts: Date.now() }))
  } catch {
    forceReconnect(sock)
  }
}

async function connectRelay() {
  if (!state.pairing) return
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null }
  if (heartbeatTimer) { clearInterval(heartbeatTimer); heartbeatTimer = null }
  clearPongTimer()
  pendingProbeRefresh = false
  if (ws) { try { ws.close() } catch {}; ws = null }

  state.wsState = 'connecting'
  state.errorBanner = ''
  updateUi('status')

  try {
    const activeCipher = await MobileE2EECipher.create(state.pairing.roomId, state.pairing.masterKey)
    cipher = activeCipher
    const chId = await deriveChannelId(state.pairing.roomId)
    const base = new URL(state.pairing.relayUrl || defaultRelayUrl())
    base.searchParams.set('ch', chId)
    base.searchParams.set('role', 'mobile')

    const sock = new WebSocket(base.toString())
    ws = sock
    rpcSend = Promise.resolve()
    let inbound = Promise.resolve()

    sock.addEventListener('open', () => {
      if (ws !== sock) return
      state.wsState = 'connected'
      state.errorBanner = ''
      heartbeatTimer = setInterval(() => {
        sendPingProbe(WS_PONG_TIMEOUT_MS, false)
      }, WS_HEARTBEAT_MS)
      syncExistingPushSubscription()
      updateUi('status')
    })

    sock.addEventListener('message', async (ev) => {
      if (ws !== sock) return
      clearPongTimer()
      if (pendingProbeRefresh) {
        pendingProbeRefresh = false
        if (state.hostOnline) refreshCurrentView()
      }
      let frame
      try { frame = JSON.parse(ev.data) } catch { return }
      if (frame.kind === 'pong') return
      if (frame.kind === 'presence') {
        const wasOnline = state.hostOnline
        state.hostOnline = Boolean(frame.hostOnline)
        updateUi('status')
        if (state.hostOnline && !wasOnline) refreshCurrentView()
        return
      }
      if (frame.kind === 'e2ee' && frame.envelope) {
        // Keep state snapshots and their subsequent updates in wire order.
        inbound = inbound.then(async () => {
          if (ws !== sock) return
          const message = await activeCipher.decrypt(frame.envelope)
          if (ws !== sock) return
          handleHostMessage(message)
        }).catch((err) => console.warn('Host message handling failed', err))
      }
    })

    sock.addEventListener('close', () => {
      if (ws !== sock) return
      ws = null
      state.wsState = 'disconnected'
      state.hostOnline = false
      clearPongTimer()
      pendingProbeRefresh = false
      if (heartbeatTimer) { clearInterval(heartbeatTimer); heartbeatTimer = null }
      rejectAllPendingRpc('连接已断开，正在重连...')
      updateUi('status')
      reconnectTimer = setTimeout(connectRelay, 2500)
    })
  } catch (err) {
    state.wsState = 'disconnected'
    state.errorBanner = err?.message || '连接失败'
    updateUi('status')
  }
}


let activeToastEl = null
let activeToastTimer = null

function showInAppToast(text, onClick) {
  if (activeToastEl) { activeToastEl.remove(); activeToastEl = null }
  if (activeToastTimer) { clearTimeout(activeToastTimer); activeToastTimer = null }
  const el = document.createElement('div')
  el.className = 'toast-bar'
  el.innerHTML = `<span>${esc(text)}</span><span style="color:var(--accent);font-weight:600;flex:none">查看 →</span>`
  el.addEventListener('click', () => {
    el.remove()
    activeToastEl = null
    if (onClick) onClick()
  })
  document.body.appendChild(el)
  activeToastEl = el
  activeToastTimer = setTimeout(() => {
    if (activeToastEl === el) { el.remove(); activeToastEl = null }
  }, 8000)
}

function handleHostMessage(msg) {
  if (!msg || typeof msg !== 'object') return

  if (msg.type === 'rpc/res' && msg.reqId) {
    const p = rpcPending.get(msg.reqId)
    if (p) {
      rpcPending.delete(msg.reqId)
      clearTimeout(p.timer)
      if (msg.ok) p.resolve(msg.data)
      else p.reject(new Error(msg.error || 'RPC failed'))
    }
    return
  }

  if (msg.type === 'event/turn-done' && msg.sessionId) {
    const sess = state.sessions.find((x) => x.sessionId === msg.sessionId)
    const label = sess?.title || msg.sessionId.slice(0, 10)
    if (state.view !== 'session' || state.activeSessionId !== msg.sessionId) {
      showInAppToast(`✅ 会话「${label}」已完成`, () => openSession(msg.sessionId, label))
    }
    return
  }

  if (msg.type === 'event/session-reading') {
    readingChange++
    const sess = state.sessions.find((s) => s.sessionId === msg.sessionId)
    if (sess) sess.reading = msg.reading
    if (state.view === 'overview' && sess) {
      const card = [...document.querySelectorAll('[data-open-session]')].find((el) => el.dataset.openSession === msg.sessionId)
      if (card) card.querySelector('.badge-unread').hidden = !isUnread(msg.reading)
      else if (isUnread(msg.reading)) refreshOverviewList?.()
    }
    if (state.activeSessionId === msg.sessionId) {
      state.activeReading = msg.reading
      scheduleReadAcknowledgement()
    }
    return
  }

  if (msg.type === 'event/session-completed' && msg.sessionId === state.activeSessionId) {
    state.renderedThroughTurn = Math.max(state.renderedThroughTurn, Number(msg.throughTurn) || 0)
    scheduleReadAcknowledgement()
    return
  }

  if (msg.type === 'event/session-queue' && msg.sessionId === state.activeSessionId) {
    queueChange++
    state.activeQueue = msg.queue || []
    updateSessionQueue()
    return
  }

  if (msg.type === 'event/session-usage' && msg.sessionId === state.activeSessionId) {
    applySessionUsage(msg.usage)
    return
  }

  if (msg.type === 'event/tool-activity' && msg.sessionId === state.activeSessionId) {
    if (msg.status === 'running') {
      const idx = state.activeTools.findIndex((t) => (msg.callId && t.callId === msg.callId) || (!msg.callId && t.toolName === msg.toolName))
      const entry = { callId: msg.callId || null, toolName: msg.toolName || 'tool', detail: msg.detail || '' }
      if (idx >= 0) state.activeTools[idx] = { ...state.activeTools[idx], ...entry, detail: entry.detail || state.activeTools[idx].detail }
      else state.activeTools.push(entry)
    } else if (msg.status === 'done') {
      if (msg.callId) state.activeTools = state.activeTools.filter((t) => t.callId !== msg.callId)
      else state.activeTools.shift()
    }
    updateSessionToolBar()
    return
  }

  if (msg.type === 'event/session-status') {
    const s = state.sessions.find((x) => x.sessionId === msg.sessionId)
    if (s) s.running = Boolean(msg.running)
    if (state.activeSessionId === msg.sessionId) {
      state.activeSessionRunning = Boolean(msg.running)
      if (!msg.running && state.activeTools.length > 0) {
        state.activeTools = []
        updateSessionToolBar()
      }
      updateSessionTopbarAndSendBtn()
    } else if (state.view === 'overview') {
      renderOverviewView()
    }
    return
  }

  if (msg.type === 'event/stream-start' && msg.sessionId === state.activeSessionId) {
    const followTail = isChatAtTail()
    state.streamText = ''
    state.streamReasoning = ''
    state.activeSessionRunning = true
    updateSessionTopbarAndSendBtn()
    updateSessionStream()
    if (followTail) scrollChatBottom(true)
    return
  }

  if (msg.type === 'event/stream-delta' && msg.sessionId === state.activeSessionId) {
    const followTail = isChatAtTail()
    if (msg.textDelta) state.streamText += msg.textDelta
    if (msg.reasoningDelta) state.streamReasoning += msg.reasoningDelta
    updateSessionStream()
    if (followTail) scrollChatBottom(true)
    else updateLatestButton()
    return
  }

  if (msg.type === 'event/stream-end' && msg.sessionId === state.activeSessionId) {
    state.streamText = ''
    state.streamReasoning = ''
    updateSessionStream()
    return
  }

  if (msg.type === 'event/session-model' && msg.sessionId === state.activeSessionId && msg.model) {
    state.activeModel = normalizeModelRef(msg.model)
    persistActiveSessionCache()
    updateSessionTopbarAndSendBtn()
    return
  }

  if (msg.type === 'event/session-preset' && msg.sessionId === state.activeSessionId) {
    state.activePreset = msg.agentPreset || null
    if (typeof msg.locked === 'boolean') state.activePresetLocked = msg.locked
    persistActiveSessionCache()
    updateSessionTopbarAndSendBtn()
    return
  }

  if (msg.type === 'event/session-item' && msg.sessionId === state.activeSessionId && msg.item) {
    const exists = state.items.some((it) => it.seq === msg.item.seq && it.kind === msg.item.kind)
    if (!exists) {
      const followTail = !state.browsingHistory && isChatAtTail()
      const anchor = followTail ? null : captureChatAnchor()
      state.items = mergeItemsBySeq(state.items, [msg.item])
      if (msg.item.seq && msg.item.seq > state.activeSessionCursor) {
        state.activeSessionCursor = msg.item.seq
      }
      if (msg.item.kind === 'assistant') {
        state.streamText = ''
        state.streamReasoning = ''
      }
      persistActiveSessionCache()
      updateSessionMessages()
      updateSessionStream()
      if (followTail) scrollChatBottom(true)
      else {
        restoreChatAnchor(anchor)
        updateLatestButton()
      }
    }
    return
  }

  if (msg.type === 'event/approval-pending' && msg.approval) {
    if (!state.pendingApprovals.some((a) => a.id === msg.approval.id)) {
      state.pendingApprovals.push(msg.approval)
    }
    if (state.view === 'session') updateSessionActionDock()
    else renderOverviewView()
    return
  }

  if (msg.type === 'event/approval-resolved') {
    state.pendingApprovals = state.pendingApprovals.filter((a) => a.id !== msg.id)
    if (state.view === 'session') updateSessionActionDock()
    else renderOverviewView()
    return
  }

  if (msg.type === 'event/question-pending' && msg.question) {
    if (!state.pendingQuestions.some((q) => q.id === msg.question.id)) {
      state.pendingQuestions.push(msg.question)
    }
    if (state.view === 'session') updateSessionActionDock()
    else renderOverviewView()
    return
  }

  if (msg.type === 'event/question-resolved') {
    state.pendingQuestions = state.pendingQuestions.filter((q) => q.id !== msg.id)
    if (state.view === 'session') updateSessionActionDock()
    else renderOverviewView()
    return
  }
}

async function refreshOverview() {
  const request = ++overviewRequest
  try {
    const data = await sendRpc('rpc/overview', { sinceHash: state.overviewHash || undefined })
    if (request !== overviewRequest) return
    ensurePresets()
    if (data.unchanged) {
      state.errorBanner = ''
      return
    }
    state.overviewHash = data.hash || ''
    state.workspaces = data.workspaces || []
    state.sessions = data.sessions || []
    state.pendingApprovals = data.pendingApprovals || []
    state.pendingQuestions = data.pendingQuestions || []
    state.safeMode = Boolean(data.safeMode)
    state.errorBanner = ''
    cachePut('meta', {
      key: 'overview',
      hash: state.overviewHash,
      workspaces: state.workspaces,
      sessions: state.sessions,
      safeMode: state.safeMode,
      updatedAt: Date.now(),
    })
    if (state.view === 'overview') renderOverviewView()
  } catch (err) {
    if (request !== overviewRequest) return
    state.errorBanner = err?.message || '拉取状态失败'
    if (state.view === 'overview') renderOverviewView()
  }
}

async function openSession(sessionId, title = '') {
  const switching = state.view !== 'session' || state.activeSessionId !== sessionId
  const request = ++sessionOpenRequest
  state.view = 'session'
  state.activeSessionId = sessionId
  const found = state.sessions.find((s) => s.sessionId === sessionId)
  state.activeSessionTitle = title || found?.title || sessionId.slice(0, 12)
  if (switching) {
    sessionViewGeneration++
    state.overviewNotice = ''
    state.items = []
    state.historyRanges = []
    state.historyUnsupported = false
    state.historyError = null
    state.historyRequest = null
    state.browsingHistory = false
    state.pendingImages = []
    state.activeSessionRunning = Boolean(found?.running)
    state.activeSessionReady = false
    state.activeUsage = null
    state.activeQueue = []
    state.canUnqueue = false
    state.activeReading = null
    state.renderedThroughTurn = 0
    state.activeSessionCursor = 0
    state.streamText = ''
    state.streamReasoning = ''
    state.activeTools = []
    state.activeModel = null
    state.activePreset = null
    state.activePresetLocked = false
    state.sheet = null
    mountSessionScreen()

    const generation = sessionViewGeneration
    // 0ms Local-First render from IndexedDB cache + restore draft
    const [cached, draft] = await Promise.all([
      cacheGet('sessions', sessionId),
      cacheGet('drafts', sessionId),
    ])
    if (state.activeSessionId !== sessionId || sessionViewGeneration !== generation) return
    if (cached && request === sessionOpenRequest) {
      state.items = Array.isArray(cached.items) ? cached.items : []
      state.activeSessionCursor = Number(cached.cursor) || 0
      state.historyRanges = addHistoryRange([], cached.historyRange?.from, cached.historyRange?.to)
      if (cached.activeModel) state.activeModel = normalizeModelRef(cached.activeModel)
      if (cached.activePreset !== undefined) state.activePreset = cached.activePreset || null
      if (typeof cached.activePresetLocked === 'boolean') state.activePresetLocked = cached.activePresetLocked
      updateSessionTopbarAndSendBtn()
      updateSessionMessages()
      updateHistoryControls()
      scrollChatBottom(true)
    }
    const savedDraft = pendingDraftWrites.get(sessionId) ?? draft
    if (savedDraft?.text) {
      const ta = document.getElementById('prompt-input')
      if (ta && !ta.value && ta.dataset.edited !== 'true') {
        ta.value = savedDraft.text
        resizePromptInput(ta)
      }
    }
  }
  if (request !== sessionOpenRequest) return
  const generation = sessionViewGeneration
  const queueVersion = queueChange
  const readingVersion = readingChange
  const usageBeforeOpen = state.activeUsage
  ensureModelCatalog()
  ensurePresets()

  try {
    // A live item may have arrived during reconnect before we recovered the
    // missed events. Use the last *covered* cut, not the highest live item.
    const sinceSeq = state.historyRanges.at(-1)?.to ?? (state.historyUnsupported ? state.activeSessionCursor : 0)
    const data = await sendRpc('rpc/session-open', {
      sessionId,
      maxMessages: 80,
      sinceSeq,
      sessionControls: true,
    })
    if (request !== sessionOpenRequest || state.activeSessionId !== sessionId || sessionViewGeneration !== generation) return
    const followTail = !state.browsingHistory && (switching || isChatAtTail())
    const anchor = followTail ? null : captureChatAnchor()
    const history = applySessionOpenHistory(data, sinceSeq, state.items, state.historyRanges)
    state.items = history.items
    state.historyRanges = history.ranges
    state.historyUnsupported = data.hasMore === true && !historyRange(data.historyStartSeq, data.cursor)
    state.activeSessionCursor = data.cursor < sinceSeq ? Math.max(0, data.cursor) : Math.max(state.activeSessionCursor, Number(data.cursor) || 0)
    state.errorBanner = ''
    state.activeSessionRunning = Boolean(data.state?.running)
    state.activeSessionReady = true
    // A fresh host snapshot may no longer expose usage, or the log may have
    // been replaced. Don't keep stale data, but don't erase a newer live frame.
    if (state.activeUsage === usageBeforeOpen && (!data.usage || data.cursor < sinceSeq)) state.activeUsage = null
    applySessionUsage(data.usage)
    if (queueVersion === queueChange) state.activeQueue = data.queue || []
    state.canUnqueue = data.canUnqueue === true
    if (readingVersion === readingChange || !state.activeReading) state.activeReading = data.reading || null
    state.renderedThroughTurn = Math.max(state.renderedThroughTurn, Number(data.throughTurn) || 0)
    state.activeModel = normalizeModelRef(data.currentModel)
    if (data.agentPreset !== undefined) state.activePreset = data.agentPreset || null
    if (typeof data.presetLocked === 'boolean') state.activePresetLocked = data.presetLocked
    for (const a of data.pendingApprovals || []) {
      if (!state.pendingApprovals.some((x) => x.id === a.id)) state.pendingApprovals.push(a)
    }
    for (const q of data.pendingQuestions || []) {
      if (!state.pendingQuestions.some((x) => x.id === q.id)) state.pendingQuestions.push(q)
    }
    persistActiveSessionCache()
    updateSessionTopbarAndSendBtn()
    updateSessionQueue()
    updateSessionMessages()
    updateHistoryControls()
    updateSessionStream()
    updateSessionActionDock()
    if (followTail) scrollChatBottom(true)
    else restoreChatAnchor(anchor)
    updateLatestButton()
    scheduleReadAcknowledgement()
  } catch (err) {
    if (request !== sessionOpenRequest || state.activeSessionId !== sessionId || sessionViewGeneration !== generation) return
    state.errorBanner = err?.message || '打开会话失败'
    updateSessionMessages()
    updateHistoryControls()
    updateSessionUsage()
  }
}

function historyBoundary(beforeSeq) {
  const ranges = state.historyRanges
  return beforeSeq === undefined ? ranges.find((range, index) => index > 0 || range.from > 0)
    : ranges.find((range) => range.from === beforeSeq && range.from > 0)
}

async function loadOlderHistory(beforeSeq) {
  const range = historyBoundary(beforeSeq)
  if (!range || !state.activeSessionId || !state.hostOnline || !state.activeSessionReady || state.historyUnsupported || state.historyRequest) return
  const sessionId = state.activeSessionId
  const generation = sessionViewGeneration
  const request = { beforeSeq: range.from, throughSeq: range.to }
  state.browsingHistory = true
  state.historyRequest = request
  state.historyError = null
  updateHistoryControls()
  updateLatestButton()
  try {
    const data = await sendRpc('rpc/session-history', { sessionId, ...request })
    if (sessionViewGeneration !== generation || state.historyRequest !== request) return
    const page = historyRange(data.historyStartSeq, request.beforeSeq - 1)
    if (data.sessionId !== sessionId || data.cursor !== request.throughSeq || !page || !Array.isArray(data.items) ||
        data.items.some((item) => !item || !Number.isSafeInteger(item.seq) || item.seq < page.from || item.seq > page.to)) {
      throw new Error('Invalid history page')
    }
    const anchor = captureChatAnchor()
    const focusedLoad = document.activeElement?.closest('.history-load-btn')
    state.items = mergeItemsBySeq(state.items, data.items)
    state.historyRanges = addHistoryRange(state.historyRanges, page.from, page.to)
    updateSessionMessages()
    updateHistoryControls()
    restoreChatAnchor(anchor)
    if (focusedLoad && (!focusedLoad.isConnected || focusedLoad.hidden)) {
      const control = document.getElementById('history-start')
      const fallback = control?.hidden ? document.getElementById('chat-scroll') : control
      fallback?.focus({ preventScroll: true })
    }
    updateLatestButton()
    persistActiveSessionCache()
  } catch (err) {
    if (sessionViewGeneration !== generation || state.historyRequest !== request) return
    state.historyUnsupported = /^(?:Unknown RPC type:|电脑端暂不支持加载历史消息|电脑端未返回有效的历史消息分页)/.test(err?.message)
    state.historyError = state.historyUnsupported ? null : request.beforeSeq
  } finally {
    if (sessionViewGeneration === generation && state.historyRequest === request) {
      state.historyRequest = null
      updateHistoryControls()
    }
  }
}

function returnToOverview() {
  document.getElementById('prompt-input')?.blur()
  sessionViewGeneration++
  state.view = 'overview'
  state.activeSessionId = null
  state.sheet = null
  renderOverviewView()
  void refreshOverview()
}

async function refreshCurrentView() {
  if (!state.hostOnline) return
  if (state.view === 'session' && state.activeSessionId) {
    await openSession(state.activeSessionId, state.activeSessionTitle)
  } else {
    await refreshOverview()
  }
}

function captureChatAnchor() {
  const scroll = document.getElementById('chat-scroll')
  if (!scroll) return null
  const { top, bottom } = scroll.getBoundingClientRect()
  const elements = [...scroll.querySelectorAll('#session-messages [data-history-key]')]
  // Prefer a visible step within a potentially very tall expanded group.
  const visible = (el) => {
    const rect = el.getBoundingClientRect()
    return rect.bottom > top && rect.top < bottom && rect.height > 0
  }
  const firstBlock = elements.find((el) => el.parentElement.id === 'session-messages' && visible(el))
  const el = elements.find((el) => firstBlock?.contains(el) && el !== firstBlock && visible(el)) || firstBlock
  return { scroll, key: el?.dataset.historyKey, offset: el ? el.getBoundingClientRect().top - top : 0 }
}

function restoreChatAnchor(anchor) {
  if (!anchor?.key || !anchor.scroll.isConnected) return
  const el = [...anchor.scroll.querySelectorAll('[data-history-key]')].find((node) => node.dataset.historyKey === anchor.key)
  if (!el) return
  const top = el.getBoundingClientRect().top - anchor.scroll.getBoundingClientRect().top
  anchor.scroll.scrollTop += top - anchor.offset
}

function scrollChatBottom(force = false) {
  const generation = sessionViewGeneration
  requestAnimationFrame(() => {
    const el = document.getElementById('chat-scroll')
    if (!el || generation !== sessionViewGeneration || state.browsingHistory) return
    const nearBottom = isChatAtTail()
    if (force || nearBottom) el.scrollTop = el.scrollHeight
    updateLatestButton()
    scheduleReadAcknowledgement()
  })
}

function updateHistoryControls() {
  const start = document.getElementById('history-start')
  const jump = document.getElementById('btn-history-jump')
  if (!start || !jump) return
  const ranges = state.historyRanges
  const first = ranges[0]
  const hasOlder = first?.from > 0
  const scroll = document.getElementById('chat-scroll')
  const transcript = document.getElementById('session-messages')
  const longTranscript = scroll?.clientHeight > 0 && transcript?.offsetHeight > scroll.clientHeight
  start.hidden = !hasOlder && !state.historyUnsupported && (!first || state.items.length === 0 || (ranges.length > 1 && !longTranscript))
  jump.hidden = !hasOlder && !state.historyUnsupported && ranges.length < 2 && (!first || !longTranscript)
  for (const control of [start, ...document.querySelectorAll('.history-gap')]) {
    const gap = control !== start
    const beforeSeq = gap ? Number(control.dataset.beforeSeq) : first?.from ?? 0
    const button = control.querySelector('.history-load-btn')
    const status = control.querySelector('.history-hint')
    const pending = state.historyRequest?.beforeSeq === beforeSeq
    const offline = !state.hostOnline || !state.activeSessionReady
    const canLoad = !state.historyUnsupported && beforeSeq > 0
    const failed = state.historyError === beforeSeq
    const label = pending ? '正在加载…' : failed ? '重试加载' : gap ? '补齐中间消息' : '加载更早消息'
    const hint = state.historyUnsupported ? '电脑端暂不支持加载更早消息，请更新电脑端插件。'
      : !canLoad ? '已到会话开头' : offline ? '等待连接电脑端后可加载。'
      : failed ? '未能加载历史消息，请重试。' : gap ? '中间有尚未加载的消息' : ''
    button.hidden = !canLoad
    button.dataset.beforeSeq = String(beforeSeq)
    button.setAttribute('aria-disabled', String(offline || Boolean(state.historyRequest)))
    if (button.textContent !== label) button.textContent = label
    if (status.textContent !== hint) status.textContent = hint
  }
}

function isUnread(reading) {
  return Boolean(reading && (reading.manualUnread || reading.completedTurn > reading.readTurn))
}

function isChatAtTail() {
  const el = document.getElementById('chat-scroll')
  return Boolean(el && el.clientHeight > 0 && el.scrollHeight - el.scrollTop - el.clientHeight <= 8)
}

function updateLatestButton() {
  const button = document.getElementById('btn-latest')
  if (button) button.hidden = !state.browsingHistory && isChatAtTail()
}

function scheduleReadAcknowledgement() {
  if (readFrame !== null) cancelAnimationFrame(readFrame)
  const generation = sessionViewGeneration
  readFrame = requestAnimationFrame(() => {
    readFrame = null
    const sessionId = state.activeSessionId
    const reading = state.activeReading
    const throughTurn = reading?.completedTurn
    if (generation !== sessionViewGeneration || state.view !== 'session' || !sessionId || !state.activeSessionReady ||
        !state.hostOnline || document.visibilityState !== 'visible' || !document.hasFocus() || state.sheet ||
        document.querySelector('.lightbox') || state.browsingHistory || !isChatAtTail() ||
        !(throughTurn > reading?.readTurn) || throughTurn > state.renderedThroughTurn || readAck?.sessionId === sessionId) return
    const ack = { sessionId }
    readAck = ack
    let acknowledged = false
    sendRpc('rpc/session-acknowledge', { sessionId, throughTurn }).then(() => {
      acknowledged = true
      if (state.activeSessionId === sessionId && state.activeReading && generation === sessionViewGeneration) {
        state.activeReading.readTurn = Math.max(state.activeReading.readTurn, throughTurn)
      }
    }).catch(() => {}).finally(() => {
      if (readAck === ack) readAck = null
      if (acknowledged) scheduleReadAcknowledgement()
    })
  })
}

function updateUi(reason) {
  if (!state.pairing) {
    renderPairView()
    return
  }
  if (state.view === 'session') {
    if (reason === 'status' && !state.hostOnline) {
      state.activeSessionReady = false
      state.activeReading = null
      state.renderedThroughTurn = 0
      state.activeQueue = []
      updateSessionQueue()
    }
    if (state.mountedView !== 'session') mountSessionScreen()
    else if (reason === 'status') {
      updateSessionTopbarAndSendBtn()
      updateHistoryControls()
      updateSessionUsage()
    }
  } else {
    renderOverviewView()
  }
}

// ---------------------------------------------------------------------------
// Pair Screen
// ---------------------------------------------------------------------------
function renderPairView() {
  state.mountedView = 'pair'
  const root = document.getElementById('app')
  root.innerHTML = `
    <div class="screen">
      <div class="pair-box">
        <img src="./icon.svg" width="64" height="64" alt="DSH" style="margin-bottom:10px" />
        <h2 style="margin:0 0 8px">DSH Mobile Remote <span style="font-size:12px;color:var(--text-2)">v4</span></h2>
        <p style="color:var(--text-2);font-size:13.5px;margin:0 0 14px;line-height:1.55">
          iOS 主屏幕 App 与 Safari 存储独立：请先在 Safari 点顶部「复制链接」（或电脑端弹窗点「复制配对链接」），然后点下方按钮一键粘贴配对。
        </p>
        <button id="pair-paste-btn" class="btn primary" style="width:100%;margin-bottom:10px">📋 一键粘贴剪贴板链接并配对</button>
        <input id="pair-input" type="text" placeholder="或手动粘贴 https://.../#r=...&k=..." />
        <button id="pair-btn" class="btn" style="width:100%">手动配对连接 (E2EE)</button>
      </div>
    </div>
  `
  const doPair = (val) => {
    const parsed = parsePairingInput(val)
    if (!parsed) {
      alert('配对链接格式无效，请复制包含 #r=...&k=... 的完整配对链接')
      return
    }
    state.pairing = parsed
    localStorage.setItem(STORAGE_KEY, JSON.stringify(parsed))
    state.view = 'overview'
    connectRelay()
  }
  document.getElementById('pair-paste-btn')?.addEventListener('click', async () => {
    try {
      const txt = await navigator.clipboard.readText()
      doPair(txt)
    } catch {
      alert('无法自动读取剪贴板，请长按下方输入框粘贴后点「手动配对连接」')
    }
  })
  document.getElementById('pair-btn')?.addEventListener('click', () => {
    doPair(document.getElementById('pair-input')?.value || '')
  })
}

// ---------------------------------------------------------------------------
// Overview Screen (Workspaces sorted by latest session activity!)
// ---------------------------------------------------------------------------

async function syncExistingPushSubscription() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) return
  try {
    const reg = await navigator.serviceWorker.ready
    const sub = await reg.pushManager.getSubscription()
    state.pushEnabled = Boolean(sub)
    if (sub && ws && ws.readyState === 1) {
      ws.send(JSON.stringify({ kind: 'push-subscribe', endpoint: sub.endpoint }))
    }
    if (state.view === 'overview') renderOverviewView()
  } catch {}
}

async function togglePushNotifications() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) {
    alert('当前环境不支持 Web Push 通知。请确保在 iOS 16.4+ 中已「添加到主屏幕」并从桌面图标打开。')
    return
  }
  try {
    const reg = await navigator.serviceWorker.ready
    const existing = await reg.pushManager.getSubscription()
    if (existing) {
      const ep = existing.endpoint
      await existing.unsubscribe()
      if (ws && ws.readyState === 1) ws.send(JSON.stringify({ kind: 'push-unsubscribe', endpoint: ep }))
      state.pushEnabled = false
      renderOverviewView()
      return
    }
    const perm = await Notification.requestPermission()
    if (perm !== 'granted') {
      alert('未获得系统通知权限，请在 iPhone「设置 → 通知」中允许 DSH Remote 通知。')
      return
    }
    const relayU = new URL(state.pairing?.relayUrl || defaultRelayUrl())
    const vapidOrigin = (relayU.protocol === 'wss:' ? 'https://' : 'http://') + relayU.host
    const keyRes = await fetch(`${vapidOrigin}/vapid-public-key`, { cache: 'no-store' })
    const { publicKey } = await keyRes.json()
    const sub = await reg.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: base64UrlToBytes(publicKey),
    })
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify({ kind: 'push-subscribe', endpoint: sub.endpoint }))
      ws.send(JSON.stringify({ kind: 'push-test' }))
    }
    state.pushEnabled = true
    renderOverviewView()
    alert('已开启推送提醒并发送了一条测试通知！若 3 秒内收到系统通知即表示锁屏推送已打通。')
  } catch (err) {
    alert('开启通知失败：' + (err?.message || err))
  }
}

function renderOverviewView() {
  state.mountedView = 'overview'
  const root = document.getElementById('app')
  const statusDot = state.hostOnline ? 'ok' : state.wsState === 'connected' ? 'warn' : 'err'
  const statusText = state.hostOnline ? '电脑在线' : state.wsState === 'connected' ? '等待电脑上线' : '重连中...'
  const totalPending = state.pendingApprovals.length + state.pendingQuestions.length

  const buildWsListHtml = () => {
    const byId = new Map(state.sessions.map((s) => [s.sessionId, s]))
    const q = String(state.searchQuery || '').trim().toLowerCase()
    const matchesQuery = (sess, wsTitle = '') => {
      if (!q) return true
      return (
        String(sess.title || '').toLowerCase().includes(q) ||
        String(sess.cwd || '').toLowerCase().includes(q) ||
        String(wsTitle || '').toLowerCase().includes(q)
      )
    }
    const localAssigned = new Set()
    const wsEntries = state.workspaces.map((w) => {
      const archived = new Set(w.archivedSessionIds || [])
      const list = (w.sessionIds || [])
        .filter((id) => !archived.has(id) && byId.has(id))
        .map((id) => { localAssigned.add(id); return byId.get(id) })
        .filter((sess) => matchesQuery(sess, w.title || w.path))
        .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0))
      const latestTs = list[0]?.updatedAt || 0
      return { w, list, latestTs }
    }).filter((e) => !q || e.list.length > 0).sort((a, b) => b.latestTs - a.latestTs)

    const DEFAULT_PER_WS = 3
    let html = ''
    for (const { w, list } of wsEntries) {
      const isExpanded = Boolean(q) || state.showAllSessions || state.expandedWorkspaces.has(w.id)
      let visible = list
      if (!isExpanded && list.length > DEFAULT_PER_WS) {
        const keep = new Set()
        list.forEach((sess, idx) => {
          const hasPending = state.pendingApprovals.some((a) => a.sessionId === sess.sessionId) ||
            state.pendingQuestions.some((x) => x.sessionId === sess.sessionId)
          if (idx < DEFAULT_PER_WS || sess.running || hasPending || isUnread(sess.reading)) keep.add(sess.sessionId)
        })
        visible = list.filter((sess) => keep.has(sess.sessionId))
      }
      const hiddenCount = list.length - visible.length
      const astraBtnHtml = hasAstraBudgetPreset()
        ? `<button class="ws-new-btn ws-new-astra-btn" data-new-astra-ws="${esc(w.id)}" title="新建：Astra 省费 + Astra High">Astra 省费</button>`
        : ''
      html += `
        <div class="ws-group">
          <div class="ws-header">
            <span class="ws-name">${esc(w.title || w.path)} (${list.length})</span>
            <div class="ws-header-actions">
              ${astraBtnHtml}
              <button class="ws-new-btn" data-new-ws="${esc(w.id)}">+ 新会话</button>
            </div>
          </div>
          <div class="session-list">
            ${list.length === 0 ? `<div class="session-card" style="color:var(--text-2);font-size:13px">暂无活跃会话</div>` : visible.map(renderSessionCard).join('')}
          </div>
          ${hiddenCount > 0 ? `<button type="button" class="ws-more-btn" data-toggle-ws="${esc(w.id)}">展开更多会话 (+${hiddenCount})</button>` : (list.length > DEFAULT_PER_WS && !state.showAllSessions && !q ? `<button type="button" class="ws-more-btn" data-toggle-ws="${esc(w.id)}">收起会话</button>` : '')}
        </div>
      `
    }
    const unassigned = state.sessions
      .filter((s) => !localAssigned.has(s.sessionId) && matchesQuery(s))
      .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0))
    if (unassigned.length > 0) {
      html += `
        <div class="ws-group">
          <div class="ws-header"><span class="ws-name">其他会话</span></div>
          <div class="session-list">${unassigned.map(renderSessionCard).join('')}</div>
        </div>
      `
    }
    return html || `<div style="text-align:center;color:var(--text-2);margin-top:48px">${q ? '没有匹配的会话' : (state.hostOnline ? '正在加载 Workspace...' : '等待电脑端 DSH 连接...')}</div>`
  }
  const wsHtml = buildWsListHtml()

  root.innerHTML = `
    <div class="screen">
      <div class="topbar">
        <div class="topbar-left">
          <span class="pill"><span class="dot ${statusDot}"></span>${statusText}</span>
        </div>
        <div class="topbar-actions">
          ${!isStandalonePwa() ? '<button id="btn-copy-pair" class="icon-btn" title="复制配对链接">复制</button>' : ''}
          <button id="btn-push" class="icon-btn ${state.pushEnabled ? 'active' : ''}" title="任务完成/审批推送提醒">${state.pushEnabled ? '🔔' : '🔕'}</button>
          <button id="btn-more-all" class="icon-btn ${state.showAllSessions ? 'active' : ''}" title="切换显示更多或更少会话">${state.showAllSessions ? '精简' : '全部'}</button>
          <button id="btn-safe" class="icon-btn ${state.safeMode ? 'active' : ''}">${state.safeMode ? '脱敏' : '原文'}</button>
          <button id="btn-refresh" class="icon-btn">刷新</button>
        </div>
      </div>
      <div class="scroll">
        <div id="overview-status" class="composer-status" role="status">${esc(state.overviewNotice)}</div>
        <div class="search-wrap">
          <input id="overview-search" class="search-input" type="search" placeholder="🔍 搜索会话标题或工作区..." value="${esc(state.searchQuery)}" />
          <button id="overview-search-clear" type="button" class="search-clear" style="${state.searchQuery ? '' : 'display:none'}">×</button>
        </div>
        ${state.errorBanner ? `<div class="banner-alert" style="border-color:var(--red);color:#fca5a5">${esc(state.errorBanner)}</div>` : ''}
        ${totalPending > 0 ? `
          <div id="banner-pending" class="banner-alert">
            <span><strong>${totalPending} 项待处理</strong>（权限审批 / Agent 提问）</span>
            <span>立即处理 →</span>
          </div>
        ` : ''}
        <div id="overview-list">${wsHtml}</div>
      </div>
    </div>
  `

  document.getElementById('btn-refresh')?.addEventListener('click', refreshOverview)
  const bindOverviewListEvents = (container) => {
    if (!container) return
    container.querySelectorAll('[data-open-session]').forEach((el) => {
      el.addEventListener('click', () => {
        if (!archiveRequests.has(el.dataset.openSession)) openSession(el.dataset.openSession)
      })
    })
    container.querySelectorAll('[data-new-ws]').forEach((el) => {
      el.addEventListener('click', async () => {
        try {
          const created = await sendRpc('rpc/session-create', { workspaceId: el.dataset.newWs })
          if (created?.sessionId) openSession(created.sessionId, 'New Session')
        } catch (err) {
          alert(err?.message || '新建会话失败')
        }
      })
    })
    container.querySelectorAll('[data-new-astra-ws]').forEach((el) => {
      el.addEventListener('click', async () => {
        try {
          const created = await sendRpc('rpc/session-create', {
            workspaceId: el.dataset.newAstraWs,
            agentPreset: ASTRA_BUDGET_PRESET_ID,
            modelSelection: ASTRA_HIGH_SELECTION,
          })
          if (created?.sessionId) openSession(created.sessionId, 'New Session')
        } catch (err) {
          alert(err?.message || '新建 Astra 省费会话失败')
        }
      })
    })
    container.querySelectorAll('[data-toggle-ws]').forEach((el) => {
      el.addEventListener('click', () => {
        const id = el.dataset.toggleWs
        if (state.expandedWorkspaces.has(id)) state.expandedWorkspaces.delete(id)
        else state.expandedWorkspaces.add(id)
        const listBox = document.getElementById('overview-list')
        if (listBox) {
          listBox.innerHTML = buildWsListHtml()
          bindOverviewListEvents(listBox)
        }
      })
    })
  }

  const refreshListOnly = () => {
    const listBox = document.getElementById('overview-list')
    if (listBox) {
      listBox.innerHTML = buildWsListHtml()
      bindOverviewListEvents(listBox)
    }
    const clr = document.getElementById('overview-search-clear')
    if (clr) clr.style.display = state.searchQuery ? '' : 'none'
  }
  refreshOverviewList = refreshListOnly
  bindSessionSwipe(document.getElementById('overview-list'))

  const searchEl = document.getElementById('overview-search')
  if (searchEl) {
    let composing = false
    searchEl.addEventListener('compositionstart', () => { composing = true })
    searchEl.addEventListener('compositionend', (e) => {
      composing = false
      state.searchQuery = e.target.value
      refreshListOnly()
    })
    searchEl.addEventListener('input', (e) => {
      if (composing || e.isComposing) return
      state.searchQuery = e.target.value
      refreshListOnly()
    })
  }
  document.getElementById('overview-search-clear')?.addEventListener('click', () => {
    state.searchQuery = ''
    if (searchEl) searchEl.value = ''
    refreshListOnly()
    searchEl?.focus()
  })
  document.getElementById('btn-push')?.addEventListener('click', togglePushNotifications)
  document.getElementById('btn-more-all')?.addEventListener('click', () => {
    state.showAllSessions = !state.showAllSessions
    if (!state.showAllSessions) state.expandedWorkspaces.clear()
    renderOverviewView()
  })
  document.getElementById('btn-copy-pair')?.addEventListener('click', async () => {
    if (!state.pairing) return
    const p = new URLSearchParams()
    p.set('r', state.pairing.roomId)
    p.set('k', state.pairing.masterKey)
    if (state.pairing.relayUrl) p.set('w', state.pairing.relayUrl)
    const link = `${location.origin}${location.pathname}#${p.toString()}`
    try {
      await navigator.clipboard.writeText(link)
      alert('已复制配对链接！打开主屏幕图标粘贴即可配对。')
    } catch {
      prompt('请复制下方配对链接：', link)
    }
  })
  document.getElementById('btn-safe')?.addEventListener('click', async () => {
    try {
      const res = await sendRpc('rpc/safe-mode', { enabled: !state.safeMode })
      state.safeMode = Boolean(res.safeMode)
      renderOverviewView()
    } catch {}
  })
  document.getElementById('btn-unpair')?.addEventListener('click', () => {
    if (!confirm('确定解除与当前电脑的配对？')) return
      localStorage.removeItem(STORAGE_KEY)
      cacheClearAll()
      state.pairing = null
    if (ws) { try { ws.close() } catch {}; ws = null }
    renderPairView()
  })
  document.getElementById('banner-pending')?.addEventListener('click', () => {
    const first = state.pendingApprovals[0] || state.pendingQuestions[0]
    if (first?.sessionId) openSession(first.sessionId)
  })
  bindOverviewListEvents(document.getElementById('overview-list'))
}

function renderSessionCard(s) {
  const pending = state.pendingApprovals.filter((a) => a.sessionId === s.sessionId).length +
    state.pendingQuestions.filter((q) => q.sessionId === s.sessionId).length
  const eligible = state.hostOnline && s.canArchiveEmpty === true && !s.running && pending === 0
  const card = `
    <button type="button" class="session-card" data-open-session="${esc(s.sessionId)}">
      <span class="session-main">
        <span class="session-title">
          ${s.running ? '<span class="dot ok pulse"></span>' : ''}
          <span>${esc(s.title)}</span>
        </span>
        <span class="session-sub">${esc(relTime(s.updatedAt))}${s.cwd ? ` · ${esc(s.cwd.split(/[\\/]/).pop())}` : ''}</span>
      </span>
      <span class="badge-unread" ${isUnread(s.reading) ? '' : 'hidden'}>未读</span>
      ${pending > 0 ? `<span class="badge-red">${pending} 待处理</span>` : '<span aria-hidden="true" style="color:var(--text-2)">›</span>'}
    </button>
  `
  if (!eligible) return card
  const id = esc(s.sessionId)
  return `<div class="session-swipe" style="--swipe-width:${SESSION_SWIPE_WIDTH}px">
    <div class="session-swipe-front">${card}
      <button type="button" class="session-swipe-toggle" aria-label="会话操作：${esc(s.title)}" aria-expanded="false" aria-controls="archive-${id}">⋯</button>
    </div>
    <button type="button" class="session-swipe-archive" id="archive-${id}" data-archive-session="${id}" hidden${archiveRequests.has(s.sessionId) ? ' disabled' : ''}>归档</button>
  </div>`
}

function bindSessionSwipe(list) {
  let tracking = null
  let suppressTap = false
  const setOpen = (row, open) => {
    row.classList.toggle('revealed', open)
    row.querySelector('.session-swipe-toggle').setAttribute('aria-expanded', String(open))
    row.querySelector('.session-swipe-archive').hidden = !open
  }
  const closeOthers = (except) => {
    for (const row of list.querySelectorAll('.session-swipe.revealed')) if (row !== except) setOpen(row, false)
  }
  const settle = (event, cancelled) => {
    const gesture = tracking
    if (!gesture || gesture.id !== event.pointerId) return
    tracking = null
    if (gesture.axis !== 'horizontal') return
    const { row, startX, open } = gesture
    row.classList.remove('dragging')
    row.style.removeProperty('--swipe-offset')
    if (!cancelled) {
      suppressTap = true
      setOpen(row, swipeRevealed(open, event.clientX - startX))
    }
  }
  list.addEventListener('pointerdown', (event) => {
    if (!event.isPrimary) {
      if (tracking) settle({ pointerId: tracking.id }, true)
      return
    }
    suppressTap = false
    const card = event.target.closest('[data-open-session]')
    const row = card?.closest('.session-swipe')
    closeOthers(event.target.closest('.session-swipe'))
    if (!row || event.pointerType === 'mouse') return
    // Touch and pen get implicit pointer capture on the original target.
    tracking = { row, id: event.pointerId, startX: event.clientX, startY: event.clientY, open: row.classList.contains('revealed'), axis: null }
  })
  list.addEventListener('pointermove', (event) => {
    const gesture = tracking
    if (!gesture || gesture.id !== event.pointerId) return
    const dx = event.clientX - gesture.startX
    if (!gesture.axis) {
      gesture.axis = swipeAxis(dx, event.clientY - gesture.startY)
      if (gesture.axis === 'horizontal') gesture.row.classList.add('dragging')
    }
    if (gesture.axis === 'horizontal') gesture.row.style.setProperty('--swipe-offset', `${-swipeOffset(gesture.open, dx)}px`)
  })
  list.addEventListener('pointerup', (event) => settle(event, false))
  list.addEventListener('pointercancel', (event) => settle(event, true))
  list.addEventListener('lostpointercapture', (event) => settle(event, true))
  list.addEventListener('click', (event) => {
    if (suppressTap && event.detail !== 0) {
      suppressTap = false
      event.preventDefault()
      event.stopImmediatePropagation()
      return
    }
    const toggle = event.target.closest('.session-swipe-toggle')
    const action = event.target.closest('[data-archive-session]')
    if (toggle) {
      const row = toggle.closest('.session-swipe')
      closeOthers(row)
      setOpen(row, !row.classList.contains('revealed'))
    } else if (action) {
      void confirmListArchive(action)
    }
  }, { capture: true })
  list.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return
    const row = event.target.closest('.session-swipe.revealed')
    if (!row) return
    setOpen(row, false)
    row.querySelector('.session-swipe-toggle').focus()
  })
  list.closest('.scroll').addEventListener('pointerdown', (event) => {
    if (!list.contains(event.target)) closeOthers(null)
  })
}

async function confirmListArchive(action) {
  const sessionId = action.dataset.archiveSession
  const row = action.closest('.session-swipe')
  const session = state.sessions.find((item) => item.sessionId === sessionId)
  const stillAvailable = () => action.isConnected && state.view === 'overview' && state.hostOnline && !sendingSessions.has(sessionId)
  if (!session?.canArchiveEmpty || !stillAvailable() || archiveRequests.has(sessionId)) return
  const hadFocus = row.contains(document.activeElement)
  archiveRequests.add(sessionId)
  action.disabled = true
  try {
    const cachedDraft = await cacheGet('drafts', sessionId)
    if ((pendingDraftWrites.get(sessionId) ?? cachedDraft)?.text) {
      setOverviewNotice('这条会话有未发送的草稿，请先打开并清空草稿。')
      return
    }
    if (!stillAvailable()) return
    if (!window.confirm(`归档「${session.title}」？它将从手机和电脑的活跃列表移除，但不会删除记录。`)) return
    if (!stillAvailable() || pendingDraftWrites.get(sessionId)?.text) return
    action.textContent = '归档中…'
    setOverviewNotice('正在归档空白会话…')
    const result = await sendRpc('rpc/session-archive-empty', { sessionId })
    if (result?.archived !== true) throw new Error('电脑端没有确认归档')
    const restoreFocus = hadFocus && (row.contains(document.activeElement) || document.activeElement === document.body)
    const adjacent = row.nextElementSibling || row.previousElementSibling
    const nextId = adjacent?.querySelector('[data-open-session]')?.dataset.openSession || adjacent?.dataset.openSession
    overviewRequest++
    state.sessions = state.sessions.filter((item) => item.sessionId !== sessionId)
    state.overviewHash = ''
    void cacheDelete('sessions', sessionId)
    void cachePut('meta', { key: 'overview', hash: '', sessions: state.sessions, workspaces: state.workspaces, safeMode: state.safeMode })
    if (state.view === 'overview') {
      refreshOverviewList?.()
      if (restoreFocus) {
        const next = [...document.querySelectorAll('[data-open-session]')].find((card) => card.dataset.openSession === nextId)
        const focusTarget = next || document.getElementById('overview-search')
        focusTarget?.focus({ preventScroll: true })
      }
    }
    setOverviewNotice('空白会话已归档')
  } catch (err) {
    setOverviewNotice(err.unconfirmed ? '归档结果未确认，请刷新列表核对。' : err.message || '归档失败')
  } finally {
    archiveRequests.delete(sessionId)
    action.disabled = false
    action.textContent = '归档'
    if (hadFocus && action.isConnected && !action.hidden && document.activeElement === document.body) {
      action.focus({ preventScroll: true })
    }
    if (state.view === 'overview' && !action.isConnected) {
      for (const button of document.querySelectorAll('[data-archive-session]')) {
        if (button.dataset.archiveSession === sessionId) button.disabled = false
      }
    }
    if (state.activeSessionId === sessionId) updateSessionTopbarAndSendBtn()
  }
}

function setOverviewNotice(message) {
  state.overviewNotice = message
  const status = document.getElementById('overview-status')
  if (status) status.textContent = message
}

// ---------------------------------------------------------------------------
// Session Screen — Mounted ONCE, updated incrementally so typing is NEVER interrupted!
// ---------------------------------------------------------------------------
function composerIcon(path) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${path}</svg>`
}

const sendIcon = composerIcon('<path d="M12 19V5M5 12l7-7 7 7"/>')
const queueIcon = composerIcon('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>')
const steerIcon = composerIcon('<path d="m13 2-9 12h7l-1 8 10-12h-7z"/>')

function mountSessionScreen() {
  state.mountedView = 'session'
  const root = document.getElementById('app')
  root.innerHTML = `
    <div class="screen">
      <div class="topbar">
        <div class="topbar-left">
          <button id="btn-back" class="icon-btn">‹</button>
          <div class="session-heading">
            <span id="session-dot" class="dot ok"></span>
            <span id="session-title" class="topbar-title">${esc(state.activeSessionTitle)}</span>
            <button id="btn-preset" type="button" class="session-mode" disabled><span id="session-preset-label">模式：默认</span><span id="session-preset-lock" hidden>已锁定</span></button>
          </div>
        </div>
        <div class="topbar-actions">
          <button id="btn-history-jump" type="button" class="icon-btn" aria-label="查看更早消息" title="查看更早消息" hidden>历史</button>
          <button id="btn-diff" class="icon-btn">Diff</button>
          <button id="btn-stop" class="icon-btn danger" style="display:none">停止</button>
        </div>
      </div>

      <div id="chat-scroll" class="chat-scroll" tabindex="-1" aria-label="会话消息">
        <div id="history-start" class="history-controls" tabindex="-1" hidden>
          <button type="button" class="history-load-btn" aria-describedby="history-start-hint">加载更早消息</button>
          <div id="history-start-hint" class="history-hint" role="status"></div>
        </div>
        <div id="session-messages" style="display:flex;flex-direction:column;gap:12px"></div>
        <div id="session-stream"></div>
      </div>

      <div id="session-tool-bar"></div>
      <div id="session-action-dock"></div>
      <button id="btn-latest" type="button" class="latest-btn" hidden>回到最新 ↓</button>

      <div class="composer">
        <details id="session-queue" class="session-queue" hidden>
          <summary id="session-queue-summary">待发送</summary>
          <div id="session-queue-list"></div>
        </details>
        <div class="composer-card">
          <div id="composer-status" class="composer-status" role="status"></div>
          <div id="img-preview-row" class="img-preview-row" style="display:none"></div>
          <textarea id="prompt-input" rows="1" placeholder="输入指令或追问..."></textarea>
          <input id="img-file" type="file" accept="image/*" hidden />
          <div class="composer-toolbar">
            <div class="composer-options">
              <button id="btn-attach" type="button" class="send-btn secondary" aria-label="添加图片" title="添加图片" aria-expanded="false" aria-controls="composer-attachments">${composerIcon('<path d="M12 5v14M5 12h14"/>')}</button>
              <button id="btn-model" type="button" class="composer-choice" aria-haspopup="dialog"><span id="composer-model-label">模型</span></button>
              <button id="btn-effort" type="button" class="composer-choice effort" aria-haspopup="dialog" hidden><span id="composer-effort-label"></span></button>
            </div>
            <div class="composer-send-actions">
              <button id="btn-steer" type="button" class="send-btn secondary" aria-label="立即纠偏" title="在当前任务的后续步骤使用这条消息" hidden disabled>${steerIcon}</button>
              <button id="btn-submit" type="button" class="send-btn" aria-label="发送" disabled>${sendIcon}</button>
            </div>
          </div>
          <div id="composer-send-hint" class="composer-send-hint" aria-hidden="true" hidden>
            <span>${steerIcon} 立即纠偏</span><span>${queueIcon} 排队发送</span>
          </div>
          <div id="composer-attachments" class="composer-attachments" role="group" aria-label="图片操作" hidden>
            <button id="btn-pick-img" class="composer-choice" type="button">${composerIcon('<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="m21 15-5-5L5 21"/>')}选图 / 拍照</button>
            <button id="btn-paste-img" class="composer-choice" type="button">${composerIcon('<rect x="8" y="2" width="8" height="4" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>')}粘贴图片</button>
          </div>
        </div>
        <div id="session-usage" class="composer-usage" aria-label="会话用量（费用为美元估算）"></div>
      </div>

      <div id="sheet-root"></div>
    </div>
  `

  document.getElementById('btn-back').addEventListener('click', returnToOverview)

  // iOS left-edge swipe right to return to workspace/session list
  const screenEl = root.querySelector('.screen')
  let swipeStartX = -1
  let swipeStartY = 0
  screenEl?.addEventListener('touchstart', (e) => {
    swipeStartX = -1
    if (state.sheet || e.touches.length !== 1) return
    const t = e.touches[0]
    if (t.clientX <= 44) { swipeStartX = t.clientX; swipeStartY = t.clientY }
  }, { passive: true })
  screenEl?.addEventListener('touchend', (e) => {
    if (swipeStartX < 0 || e.changedTouches.length !== 1) return
    const t = e.changedTouches[0]
    const dx = t.clientX - swipeStartX
    const dy = Math.abs(t.clientY - swipeStartY)
    swipeStartX = -1
    if (dx > 72 && dy < 70) returnToOverview()
  }, { passive: true })

  // Handle message actions before an ordinary chat tap dismisses the keyboard.
  document.getElementById('chat-scroll')?.addEventListener('click', (event) => {
    const copy = event.target.closest('.msg-code-copy')
    if (copy) {
      const block = copy.closest('.msg-code-block')
      const status = block.querySelector('.msg-code-status')
      status.textContent = ''
      const text = block.querySelector('pre > code')?.textContent
      void copyCodeText(text, navigator.clipboard).then((message) => { status.textContent = message })
      return
    }
    const load = event.target.closest('.history-load-btn')
    if (load) {
      if (load.getAttribute('aria-disabled') !== 'true') void loadOlderHistory(Number(load.dataset.beforeSeq))
      return
    }
    const active = document.activeElement
    if (active && active.id === 'prompt-input') active.blur()
  })
  document.getElementById('chat-scroll')?.addEventListener('scroll', () => {
    updateLatestButton()
    scheduleReadAcknowledgement()
  }, { passive: true })
  const latestBtn = document.getElementById('btn-latest')
  const preserveInputFocus = (event) => {
    if (event.button === 0 && document.activeElement?.id === 'prompt-input') event.preventDefault()
  }
  for (const event of ['pointerdown', 'mousedown']) {
    document.getElementById('chat-scroll').addEventListener(event, (e) => {
      if (e.target.closest('.history-load-btn, .msg-code-copy')) preserveInputFocus(e)
    })
    document.getElementById('btn-history-jump').addEventListener(event, preserveInputFocus)
  }
  document.getElementById('btn-history-jump').addEventListener('click', (event) => {
    const target = document.querySelector('.history-controls:not([hidden])')
    const scroll = document.getElementById('chat-scroll')
    if (!scroll || !target) return
    state.browsingHistory = true
    scroll.scrollTop += target.getBoundingClientRect().top - scroll.getBoundingClientRect().top
    if (event.detail === 0 && document.activeElement?.id !== 'prompt-input') {
      (target.querySelector('button:not([hidden])') || target).focus({ preventScroll: true })
    }
    updateLatestButton()
  })
  // Keep the existing focus before the tap can dismiss the keyboard. Click
  // still handles activation, including keyboard and assistive technology.
  latestBtn.addEventListener('pointerdown', preserveInputFocus)
  latestBtn.addEventListener('mousedown', preserveInputFocus)
  latestBtn.addEventListener('click', () => {
    state.browsingHistory = false
    scrollChatBottom(true)
  })
  document.getElementById('session-queue-list').addEventListener('click', (event) => {
    const button = event.target.closest('[data-unqueue]')
    if (button) void withdrawQueuedItem(button.dataset.unqueue, button)
  })
  document.getElementById('btn-stop').addEventListener('click', async () => {
    try { await sendRpc('rpc/session-cancel', { sessionId: state.activeSessionId }) } catch {}
  })
  document.getElementById('btn-diff').addEventListener('click', () => openDiffSheet())
  const ta = document.getElementById('prompt-input')
  const fileInput = document.getElementById('img-file')
  const attachButton = document.getElementById('btn-attach')
  const attachments = document.getElementById('composer-attachments')
  const pickImage = document.getElementById('btn-pick-img')
  const setAttachmentsExpanded = (expanded) => {
    const atTail = isChatAtTail()
    if (!expanded && attachments.contains(document.activeElement)) attachButton.focus({ preventScroll: true })
    attachments.hidden = !expanded
    attachButton.setAttribute('aria-expanded', String(expanded))
    // Read the final layout after the row and any new image preview are painted.
    scrollChatBottom(atTail)
  }
  attachButton.addEventListener('pointerdown', preserveInputFocus)
  attachButton.addEventListener('mousedown', preserveInputFocus)
  attachButton.addEventListener('click', (event) => {
    const expanded = attachments.hidden
    setAttachmentsExpanded(expanded)
    if (expanded && event.detail === 0 && document.activeElement !== ta) pickImage.focus({ preventScroll: true })
  })
  const dismissAttachments = (event) => {
    if (event.key === 'Escape' && !attachments.hidden) {
      event.preventDefault()
      setAttachmentsExpanded(false)
    }
  }
  attachButton.addEventListener('keydown', dismissAttachments)
  attachments.addEventListener('keydown', dismissAttachments)
  pickImage.addEventListener('click', () => fileInput.click())
  document.getElementById('btn-preset').addEventListener('click', (event) => {
    ta.blur()
    void openPresetSheet(event.currentTarget)
  })
  document.getElementById('btn-model').addEventListener('click', (event) => void openModelSheet(event.currentTarget))
  document.getElementById('btn-effort').addEventListener('click', (event) => void openEffortSheet(event.currentTarget))

  let draftTimer = null
  let draftRevision = 0
  ta.addEventListener('input', () => {
    draftRevision++
    ta.dataset.edited = 'true'
    resizePromptInput(ta)
    clearTimeout(draftTimer)
    const sid = state.activeSessionId
    if (!sid) return
    const val = ta.value
    const pending = { text: val }
    pendingDraftWrites.set(sid, pending)
    draftTimer = setTimeout(async () => {
      if (pendingDraftWrites.get(sid) !== pending) return
      if (val) await cachePut('drafts', { sessionId: sid, text: val, updatedAt: Date.now() })
      else await cacheDelete('drafts', sid)
      if (pendingDraftWrites.get(sid) === pending) pendingDraftWrites.delete(sid)
    }, 250)
  })
  ta.addEventListener('focus', () => {
    document.getElementById('app')?.classList.add('kb-open')
    setTimeout(() => scrollChatBottom(), 120)
  })
  ta.addEventListener('blur', () => {
    document.getElementById('app')?.classList.remove('kb-open')
  })

  // Support pasting iOS screenshots directly inside textarea!
  ta.addEventListener('paste', async (e) => {
    const items = e.clipboardData?.items
    if (!items) return
    for (const item of items) {
      if (item.type && item.type.startsWith('image/')) {
        e.preventDefault()
        const blob = item.getAsFile()
        if (blob) {
          try {
            const compressed = await compressImageBlob(blob, 'clipboard.jpg')
            state.pendingImages.push(compressed)
            updateImagePreviewRow()
          } catch (err) {
            alert(err?.message || '粘贴图片失败')
          }
        }
        return
      }
    }
  })

  // Start clipboard access during the original tap so iOS preserves user activation.
  document.getElementById('btn-paste-img').addEventListener('click', async () => {
    const generation = sessionViewGeneration
    if (!navigator.clipboard || typeof navigator.clipboard.read !== 'function') {
      alert('当前浏览器不支持一键读取剪贴板图片，请在输入框长按选择「粘贴」。')
      return
    }
    try {
      const clipItems = await navigator.clipboard.read()
      let found = false
      for (const ci of clipItems) {
        const imgType = ci.types.find((t) => t.startsWith('image/'))
        if (imgType) {
          const blob = await ci.getType(imgType)
          const compressed = await compressImageBlob(blob, 'screenshot.jpg')
          if (generation !== sessionViewGeneration) return
          state.pendingImages.push(compressed)
          found = true
          break
        }
      }
      if (generation !== sessionViewGeneration) return
      if (found) {
        setAttachmentsExpanded(false)
        updateImagePreviewRow()
      }
      else alert('剪贴板里没有检测到图片（先截屏点「拷贝并删除」后再点此按钮）')
    } catch (err) {
      if (generation === sessionViewGeneration) alert('读取剪贴板被拒或无图片，也可直接在输入框长按「粘贴」')
    }
  })

  fileInput.addEventListener('change', async (e) => {
    if (!fileInput.isConnected) return
    const generation = sessionViewGeneration
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    try {
      const compressed = await compressImageBlob(file, file.name || 'photo.jpg')
      if (generation !== sessionViewGeneration) return
      state.pendingImages.push(compressed)
      setAttachmentsExpanded(false)
      updateImagePreviewRow()
    } catch (err) {
      if (generation === sessionViewGeneration) alert(err?.message || '图片处理失败')
    }
  })

  let isSending = false
  let unconfirmed = null
  const submit = async (mode) => {
    if (isSending || archiveRequests.has(state.activeSessionId) || sendingSessions.has(state.activeSessionId) || !state.activeSessionReady || !state.hostOnline || (mode === 'steer' && !state.activeSessionRunning)) return
    const sessionId = state.activeSessionId
    const generation = sessionViewGeneration
    const wasRunning = state.activeSessionRunning
    const original = ta.value
    const text = ta.value.trim()
    if (!text && state.pendingImages.length === 0) return
    const sentImages = state.pendingImages.slice()
    const revision = draftRevision
    const images = sentImages.map(({ name, mediaType, dataBase64 }) => ({ name, mediaType, dataBase64 }))
    const requestId = unconfirmed?.revision === revision && unconfirmed.mode === mode &&
      unconfirmed.images.length === sentImages.length && unconfirmed.images.every((image, i) => image === sentImages[i])
      ? unconfirmed.id : `mobile-${globalThis.crypto.randomUUID()}`
    const submitBtn = document.getElementById('btn-submit')
    isSending = true
    sendingSessions.add(sessionId)
    submitBtn.dataset.sending = 'true'
    updateSessionTopbarAndSendBtn()
    setComposerStatus('正在提交…')
    try {
      const result = await sendRpc('rpc/session-prompt', {
        sessionId,
        requestId,
        sessionControls: true,
        text,
        mode,
        images,
        timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      })
      if (state.activeSessionId !== sessionId || generation !== sessionViewGeneration) return
      unconfirmed = null
      if (draftRevision === revision && ta.value === original) {
        clearTimeout(draftTimer)
        pendingDraftWrites.delete(sessionId)
        ta.value = ''
        resizePromptInput(ta)
        cacheDelete('drafts', sessionId)
      }
      state.pendingImages = state.pendingImages.filter((image) => !sentImages.includes(image))
      updateImagePreviewRow()
      const queued = result?.queued || state.activeQueue.some((item) => item.requestId === requestId)
      setComposerStatus(mode === 'steer' ? '纠偏已提交' : queued ? '已排队' : wasRunning && result?.queued === undefined ? '已提交到电脑端' : '已发送', { transient: true })
      if (wasRunning && mode === 'queue') void refreshSessionQueue(sessionId, generation)
    } catch (err) {
      if (state.activeSessionId !== sessionId || generation !== sessionViewGeneration) return
      unconfirmed = err.unconfirmed ? { id: requestId, revision, images: sentImages, mode } : null
      setComposerStatus(err.unconfirmed ? '发送结果未确认，请先查看会话或待发送列表' : err?.message || '发送失败')
      if (err.unconfirmed && state.hostOnline) void refreshSessionQueue(sessionId, generation)
    } finally {
      isSending = false
      sendingSessions.delete(sessionId)
      delete submitBtn.dataset.sending
      if (state.activeSessionId === sessionId) updateSessionTopbarAndSendBtn()
    }
  }
  document.getElementById('btn-submit').addEventListener('click', () => void submit('queue'))
  document.getElementById('btn-steer').addEventListener('click', () => void submit('steer'))

  updateSessionTopbarAndSendBtn()
  updateSessionMessages()
  updateHistoryControls()
  updateSessionStream()
  updateSessionActionDock()
  updateImagePreviewRow()
  updateSessionUsage()
}

function applySessionUsage(usage) {
  if (Number.isSafeInteger(usage?.throughSeq) && usage.throughSeq >= (state.activeUsage?.throughSeq ?? -1)) {
    state.activeUsage = usage
  }
  updateSessionUsage()
}

function updateSessionUsage() {
  const footer = document.getElementById('session-usage')
  if (!footer) return
  const atTail = !state.browsingHistory && isChatAtTail()
  const fields = formatSessionUsage(state.activeUsage, {
    loading: state.hostOnline && !state.activeSessionReady && !state.errorBanner,
    stale: !state.hostOnline || !state.activeSessionReady || Boolean(state.errorBanner),
  })
  const html = fields.map((text) => `<span>${esc(text)}</span>`).join('')
  if (footer.innerHTML === html) return
  footer.innerHTML = html
  if (atTail) scrollChatBottom(true)
  updateLatestButton()
}

function resizePromptInput(ta) {
  const atTail = !state.browsingHistory && isChatAtTail()
  ta.style.height = 'auto'
  ta.style.height = `${Math.min(140, Math.max(28, ta.scrollHeight))}px`
  updateSessionTopbarAndSendBtn()
  if (atTail) scrollChatBottom(true)
}

function updateSessionTopbarAndSendBtn() {
  const dot = document.getElementById('session-dot')
  const title = document.getElementById('session-title')
  const stopBtn = document.getElementById('btn-stop')
  const submitBtn = document.getElementById('btn-submit')
  const steerBtn = document.getElementById('btn-steer')
  const sendHint = document.getElementById('composer-send-hint')
  const modelBtn = document.getElementById('btn-model')
  const modelLabel = document.getElementById('composer-model-label')
  const effortBtn = document.getElementById('btn-effort')
  const effortLabel = document.getElementById('composer-effort-label')
  const presetBtn = document.getElementById('btn-preset')
  const presetLabel = document.getElementById('session-preset-label')
  const presetLock = document.getElementById('session-preset-lock')
  const ta = document.getElementById('prompt-input')
  if (dot) dot.className = `dot ${state.activeSessionRunning ? 'ok pulse' : state.hostOnline ? 'ok' : 'err'}`
  if (title) title.textContent = state.activeSessionTitle
  if (stopBtn) stopBtn.style.display = state.activeSessionRunning ? '' : 'none'
  const modelInfo = resolveActiveModelInfo()
  if (modelBtn && modelLabel) {
    modelLabel.textContent = modelInfo.modelLabel
    modelBtn.title = modelInfo.modelId ? `模型：${modelInfo.modelLabel}` : '选择模型'
    modelBtn.setAttribute('aria-label', modelBtn.title)
  }
  if (effortBtn && effortLabel) {
    effortBtn.hidden = modelInfo.efforts.length === 0
    effortLabel.textContent = modelInfo.effortLabel || '默认'
    effortBtn.title = `推理强度：${effortLabel.textContent}`
    effortBtn.setAttribute('aria-label', effortBtn.title)
  }
  if (presetBtn && presetLabel && presetLock) {
    const presetInfo = resolveActivePresetInfo()
    const label = `模式：${presetInfo.label}`
    const canSelect = state.hostOnline && state.activeSessionReady && !presetInfo.locked && presetInfo.presets.length > 0
    presetLabel.textContent = label
    presetLock.hidden = !presetInfo.locked
    presetBtn.disabled = !canSelect
    presetBtn.title = presetInfo.locked ? `${label}（已锁定；如需切换，请新建会话）` : label
    presetBtn.setAttribute('aria-label', presetInfo.locked ? `${label}，已锁定` : canSelect ? `${label}，可切换 Agent 预设` : label)
    if (canSelect) presetBtn.setAttribute('aria-haspopup', 'dialog')
    else presetBtn.removeAttribute('aria-haspopup')
  }
  if (submitBtn) {
    const { primary, showSteer, disabled } = composerActions({
      running: state.activeSessionRunning,
      hasContent: Boolean(ta?.value?.trim()) || state.pendingImages.length > 0,
      online: state.hostOnline,
      ready: state.activeSessionReady,
      blocked: sendingSessions.has(state.activeSessionId) || archiveRequests.has(state.activeSessionId),
    })
    submitBtn.disabled = disabled
    if (steerBtn) {
      steerBtn.hidden = !showSteer
      steerBtn.disabled = disabled
    }
    if (sendHint) sendHint.hidden = !showSteer
    if (submitBtn.dataset.icon !== primary.icon) {
      submitBtn.dataset.icon = primary.icon
      submitBtn.innerHTML = primary.icon === 'queue' ? queueIcon : sendIcon
      submitBtn.setAttribute('aria-label', primary.label)
      submitBtn.title = primary.title
    }
  }
  if (ta) {
    ta.placeholder = state.activeSessionRunning ? '补充消息，默认排队发送…' : '输入指令或追问...'
  }
}

let composerStatusTimer
function setComposerStatus(message, { transient = false } = {}) {
  clearTimeout(composerStatusTimer)
  const status = document.getElementById('composer-status')
  if (!status) return
  status.textContent = message
  if (transient) composerStatusTimer = setTimeout(() => { status.textContent = '' }, 3200)
}

function updateSessionQueue() {
  const details = document.getElementById('session-queue')
  if (!details) return
  const { activeQueue, canUnqueue } = state
  details.hidden = activeQueue.length === 0
  document.getElementById('session-queue-summary').textContent = `待发送 · ${activeQueue.length}`
  document.getElementById('session-queue-list').innerHTML = activeQueue.map((item) => `
    <div class="session-queue-row">
      <span>${esc([item.text, item.images ? `图片 ${item.images} 张` : ''].filter(Boolean).join(' · ') || '补充消息')}</span>
      ${canUnqueue ? `<button type="button" class="queue-withdraw" data-unqueue="${esc(item.id)}">撤回</button>` : ''}
    </div>`).join('')
}

async function refreshSessionQueue(sessionId, generation) {
  if (!state.canUnqueue || !state.hostOnline || !state.activeSessionReady) return
  const version = queueChange
  try {
    const data = await sendRpc('rpc/session-queue', { sessionId })
    if (state.activeSessionId !== sessionId || generation !== sessionViewGeneration || version !== queueChange) return
    state.activeQueue = data.queue || []
    updateSessionQueue()
  } catch {}
}

async function withdrawQueuedItem(itemId, button) {
  const sessionId = state.activeSessionId
  const generation = sessionViewGeneration
  if (!sessionId || !state.hostOnline || !state.canUnqueue || button.disabled) return
  button.disabled = true
  button.textContent = '撤回中…'
  try {
    const result = await sendRpc('rpc/session-unqueue', { sessionId, itemId })
    if (generation !== sessionViewGeneration) return
    state.activeQueue = state.activeQueue.filter((item) => item.id !== itemId)
    updateSessionQueue()
    setComposerStatus(result.removed ? '已撤回' : '消息已不在队列，无法撤回', { transient: result.removed === true })
  } catch (err) {
    if (generation !== sessionViewGeneration) return
    setComposerStatus(err.unconfirmed ? '撤回结果未确认，正在同步队列' : err.message || '撤回失败')
  } finally {
    if (generation === sessionViewGeneration) {
      button.disabled = false
      button.textContent = '撤回'
      void refreshSessionQueue(sessionId, generation)
    }
  }
}

function openImageLightbox(src) {
  openZoomLightbox({ kind: 'img', content: src })
}

function updateImagePreviewRow() {
  const row = document.getElementById('img-preview-row')
  if (!row) return
  if (state.pendingImages.length === 0) {
    row.style.display = 'none'
    row.innerHTML = ''
    updateSessionTopbarAndSendBtn()
    return
  }
  row.style.display = 'flex'
  updateSessionTopbarAndSendBtn()
  row.innerHTML = state.pendingImages.map((im, i) => `
    <div class="img-thumb">
      <img src="${im.previewUrl}" data-preview-img="${i}" style="cursor:pointer" />
      <button type="button" data-rm-img="${i}">×</button>
    </div>
  `).join('')
  row.querySelectorAll('[data-preview-img]').forEach((img) => {
    img.addEventListener('click', () => {
      const target = state.pendingImages[Number(img.dataset.previewImg)]
      if (target?.previewUrl) openImageLightbox(target.previewUrl)
    })
  })
  row.querySelectorAll('[data-rm-img]').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation()
      state.pendingImages.splice(Number(btn.dataset.rmImg), 1)
      updateImagePreviewRow()
    })
  })
}

/**
 * Group intermediate tool-call turns & tool-results into a single collapsible summary
 * so the conversation stays clean and focused on user prompts + final answers.
 */
function buildCleanDisplayBlocks(items) {
  const blocks = []
  let stepBuf = []

  const flushSteps = () => {
    if (stepBuf.length > 0) {
      blocks.push({ kind: 'steps-group', seq: stepBuf.at(-1).seq, steps: stepBuf })
      stepBuf = []
    }
  }

  for (const it of items) {
    if (it.kind === 'user') {
      const cleaned = cleanUserText(it.text)
      if (!cleaned) continue
      flushSteps()
      blocks.push({ ...it, text: cleaned })
      continue
    }

    if (it.kind === 'tool-result') {
      stepBuf.push(it)
      continue
    }

    if (it.kind === 'assistant') {
      const hasText = Boolean(it.text && it.text.trim())
      const hasTools = Array.isArray(it.toolCalls) && it.toolCalls.length > 0
      // Intermediate assistant turn (only tool calls / thinking, no final prose)
      if (!hasText && (hasTools || it.reasoning)) {
        stepBuf.push(it)
        continue
      }
      // Assistant turn with prose + tool calls: put tool calls into steps, keep prose visible
      if (hasText && hasTools) {
        stepBuf.push({ ...it, text: '' })
        flushSteps()
        blocks.push({ ...it, toolCalls: [], reasoning: '' })
        continue
      }
      flushSteps()
      blocks.push(it)
      continue
    }

    if (it.kind === 'workspace-changes') {
      if ((it.total || 0) === 0) continue
      flushSteps()
      blocks.push(it)
      continue
    }
  }

  flushSteps()
  return blocks
}

function updateSessionMessages() {
  const box = document.getElementById('session-messages')
  if (!box) return
  const blocks = historySections(state.items, state.historyRanges).flatMap(({ items, from }, i) => [
    ...(i ? [{ kind: 'gap', seq: from }] : []), ...buildCleanDisplayBlocks(items),
  ])
  if (blocks.length === 0) {
    box.innerHTML = `<div style="text-align:center;color:var(--text-2);margin-top:40px">${state.errorBanner ? esc(state.errorBanner) : '暂无消息，开始对话吧'}</div>`
    return
  }

  const render = (b) => {
    if (b.kind === 'gap') {
      return `<div class="history-controls history-gap" data-before-seq="${b.seq}" tabindex="-1">
        <button type="button" class="history-load-btn" aria-describedby="history-gap-${b.seq}">补齐中间消息</button>
        <div id="history-gap-${b.seq}" class="history-hint" role="status"></div>
      </div>`
    }
    if (b.kind === 'user') {
      return `<div class="msg msg-user"><div class="msg-body">${renderMarkdown(b.text, { copyFences: true })}</div></div>`
    }
    if (b.kind === 'steps-group') {
      const toolNames = []
      let errCount = 0
      const inner = b.steps.map((st) => {
        if (st.kind === 'assistant') {
          const names = (st.toolCalls || []).map((t) => t.name)
          toolNames.push(...names)
          return `<div class="step-item" data-history-key="step-${esc(st.seq)}">${st.reasoning ? `<div style="margin-bottom:4px;opacity:0.85">${esc(st.reasoning.slice(0, 300))}</div>` : ''}${names.map((n) => `<span class="tool-chip">⚙ ${esc(n)}</span>`).join('')}</div>`
        }
        if (st.kind === 'tool-result') {
          if (st.isError) errCount += 1
          return `<div class="step-item" data-history-key="step-${esc(st.seq)}" style="${st.isError ? 'color:#fca5a5' : ''}">${st.isError ? '✗ 失败' : '✓ 输出'}<pre>${esc((st.text || '').slice(0, 1000))}</pre></div>`
        }
        return ''
      }).join('')
      const uniqueTools = [...new Set(toolNames)].slice(0, 4).join(', ')
      const count = toolNames.length || b.steps.length
      return `
        <details class="steps-group">
          <summary>
            <span>⚙ 执行过程 · ${count} 步${uniqueTools ? `（${esc(uniqueTools)}${toolNames.length > 4 ? '…' : ''}）` : ''}${errCount ? ` · ${errCount} 失败` : ''}</span>
            <span>展开 ›</span>
          </summary>
          <div class="steps-body">${inner}</div>
        </details>
      `
    }
    if (b.kind === 'assistant') {
      const think = b.reasoning ? `<details class="thinking-box"><summary>思考过程</summary><div style="margin-top:6px;white-space:pre-wrap">${esc(b.reasoning)}</div></details>` : ''
      return `
        <div class="msg msg-assistant">
          ${b.model ? `<div class="msg-meta">${esc(b.model)}${b.interrupted ? ' · 已中断' : ''}</div>` : ''}
          ${think}
          <div class="msg-body">${renderMarkdown(b.text, { copyFences: true })}</div>
        </div>
      `
    }
    if (b.kind === 'workspace-changes') {
      return `
        <div class="tool-res" style="cursor:pointer" data-open-diff="${b.seq}">
          📝 本轮改动 ${b.total} 个文件（<span style="color:var(--green)">+${b.added}</span> / <span style="color:var(--red)">-${b.deleted}</span>）— 点击查看 Diff
        </div>
      `
    }
    return ''
  }

  // Reuse untouched bubbles, diagrams and details. Key groups by their last
  // step so prepending can extend the group without discarding its open state.
  const oldNodes = new Map([...box.children].map((el) => [el.dataset.historyKey, el]))
  const oldOpenStep = new Set([...box.querySelectorAll('.steps-group[open] [data-history-key]')].map((el) => el.dataset.historyKey))
  let next = box.firstElementChild
  for (const b of blocks) {
    const key = `${b.kind}-${b.seq}`
    let node = oldNodes.get(key)
    const signature = JSON.stringify(b)
    if (node?.historySignature !== signature) {
      const template = document.createElement('template')
      template.innerHTML = render(b)
      const replacement = template.content.firstElementChild
      replacement.dataset.historyKey = key
      replacement.historySignature = signature
      if (node?.querySelector('.thinking-box[open]')) replacement.querySelector('.thinking-box')?.setAttribute('open', '')
      if (b.kind === 'steps-group') {
        replacement.open = node?.open || b.steps.some((step) => oldOpenStep.has(`step-${step.seq}`))
      }
      if (node) {
        if (next === node) next = replacement
        node.replaceWith(replacement)
      }
      node = replacement
      if (b.kind === 'workspace-changes') node.addEventListener('click', () => openDiffSheet(b.seq))
    }
    if (node !== next) box.insertBefore(node, next)
    next = node.nextElementSibling
  }
  while (next) {
    const later = next.nextElementSibling
    next.remove()
    next = later
  }

  hydrateMermaidDiagrams(box)
}

function updateSessionStream() {
  const box = document.getElementById('session-stream')
  if (!box) return
  if (!state.streamText && !state.streamReasoning) {
    box.innerHTML = ''
    return
  }
  box.innerHTML = `
    <div class="msg msg-assistant" style="margin-top:12px">
      <div class="msg-meta"><span class="dot ok pulse"></span> 正在输出...</div>
      ${state.streamReasoning ? `<details class="thinking-box"><summary>思考中...</summary><div style="margin-top:6px;white-space:pre-wrap">${esc(state.streamReasoning)}</div></details>` : ''}
      ${state.streamText ? `<div class="msg-body">${renderMarkdown(state.streamText)}</div>` : ''}
    </div>
  `
}


function updateSessionToolBar() {
  const bar = document.getElementById('session-tool-bar')
  if (!bar) return
  if (!state.activeTools || state.activeTools.length === 0) {
    bar.innerHTML = ''
    return
  }
  const latest = state.activeTools[state.activeTools.length - 1]
  const extra = state.activeTools.length > 1 ? ` (+${state.activeTools.length - 1})` : ''
  bar.innerHTML = `
    <div class="tool-live-bar">
      <span class="dot ok pulse"></span>
      <span>正在执行</span>
      <span class="tool-live-name">${esc(latest.toolName)}${extra}</span>
      ${latest.detail ? `<span class="tool-live-detail">· ${esc(latest.detail)}</span>` : ''}
    </div>
  `
}

function updateSessionActionDock() {
  const dock = document.getElementById('session-action-dock')
  if (!dock) return
  const activeApprovals = state.pendingApprovals.filter((a) => a.sessionId === state.activeSessionId)
  const activeQuestions = state.pendingQuestions.filter((q) => q.sessionId === state.activeSessionId)
  const otherPending = [
    ...state.pendingApprovals.filter((a) => a.sessionId !== state.activeSessionId),
    ...state.pendingQuestions.filter((q) => q.sessionId !== state.activeSessionId),
  ]

  if (activeApprovals.length > 0) {
    const ap = activeApprovals[0]
    dock.innerHTML = `
      <div class="action-dock">
        <div class="action-title">🔐 权限审批请求：${esc(ap.toolName)}</div>
        <div class="action-reason">${esc(ap.reason || '请求执行工具操作')}</div>
        <div class="action-btns">
          <button class="btn red" data-ap-id="${esc(ap.id)}" data-ap-dec="rejected">拒绝</button>
          <button class="btn green" data-ap-id="${esc(ap.id)}" data-ap-dec="allowed-once">允许本次</button>
        </div>
      </div>
    `
    dock.querySelectorAll('[data-ap-id]').forEach((el) => {
      el.addEventListener('click', async () => {
        try {
          await sendRpc('rpc/approval-decide', { id: el.dataset.apId, decision: el.dataset.apDec })
          state.pendingApprovals = state.pendingApprovals.filter((a) => a.id !== el.dataset.apId)
          updateSessionActionDock()
        } catch (err) {
          alert(err?.message || '审批提交失败')
        }
      })
    })
    return
  }

  if (activeQuestions.length > 0) {
    const qReq = activeQuestions[0]
    const firstQ = qReq.questions?.[0]
    if (firstQ) {
      const sel = state.questionSelections[qReq.id] || { selected: [], custom: '' }
      const optsHtml = (firstQ.options || []).map((opt) => {
        const isSel = sel.selected.includes(opt.label)
        return `<button class="q-opt ${isSel ? 'selected' : ''}" data-q-id="${esc(qReq.id)}" data-q-opt="${esc(opt.label)}" data-q-multi="${firstQ.multiSelect ? '1' : '0'}"><strong>${esc(opt.label)}</strong>${opt.description ? `<div style="font-size:12px;color:var(--text-2)">${esc(opt.description)}</div>` : ''}</button>`
      }).join('')
      dock.innerHTML = `
        <div class="action-dock">
          <div class="action-title">❓ Agent 提问：${esc(firstQ.question)}</div>
          ${optsHtml}
          <input id="q-custom" type="text" placeholder="或输入自定义回复..." value="${esc(sel.custom)}" style="width:100%;padding:8px 10px;border-radius:10px;border:1px solid var(--border);background:var(--surface);color:var(--text);margin:4px 0 8px" />
          <div class="action-btns">
            <button id="q-submit" class="btn primary" data-q-submit="${esc(qReq.id)}" data-item-id="${esc(firstQ.id)}">提交回答</button>
          </div>
        </div>
      `
      dock.querySelectorAll('[data-q-id]').forEach((el) => {
        el.addEventListener('click', () => {
          const qid = el.dataset.qId
          const opt = el.dataset.qOpt
          const multi = el.dataset.qMulti === '1'
          const cur = state.questionSelections[qid] || { selected: [], custom: '' }
          if (multi) cur.selected = cur.selected.includes(opt) ? cur.selected.filter((x) => x !== opt) : [...cur.selected, opt]
          else cur.selected = [opt]
          state.questionSelections[qid] = cur
          updateSessionActionDock()
        })
      })
      document.getElementById('q-custom')?.addEventListener('input', (e) => {
        const cur = state.questionSelections[qReq.id] || { selected: [], custom: '' }
        cur.custom = e.target.value
        state.questionSelections[qReq.id] = cur
      })
      document.getElementById('q-submit')?.addEventListener('click', async (e) => {
        const qid = e.target.dataset.qSubmit
        const itemId = e.target.dataset.itemId
        const cur = state.questionSelections[qid] || { selected: [], custom: '' }
        try {
          await sendRpc('rpc/question-answer', {
            id: qid,
            answers: [{ id: itemId, selected: cur.selected, custom: cur.custom || undefined }],
          })
          state.pendingQuestions = state.pendingQuestions.filter((q) => q.id !== qid)
          delete state.questionSelections[qid]
          updateSessionActionDock()
        } catch (err) {
          alert(err?.message || '提交失败')
        }
      })
      return
    }
  }

  if (otherPending.length > 0) {
    const first = otherPending[0]
    dock.innerHTML = `
      <div id="jump-other-pending" class="action-dock" style="cursor:pointer;display:flex;align-items:center;justify-content:space-between;gap:8px">
        <div class="action-title" style="margin:0">🔔 其他会话有 ${otherPending.length} 项待审批/提问</div>
        <span style="color:#fde68a;font-size:13px;font-weight:600">前往处理 →</span>
      </div>
    `
    document.getElementById('jump-other-pending')?.addEventListener('click', () => {
      if (first?.sessionId) openSession(first.sessionId)
    })
    return
  }

  dock.innerHTML = ''
}

// ---------------------------------------------------------------------------
// Bottom Sheets (Diff & Models)
// ---------------------------------------------------------------------------
async function openDiffSheet(seq) {
  state.sheet = { kind: 'diff', loading: true, data: null, fileDiff: null }
  updateSheetRoot()
  try {
    const data = await sendRpc('rpc/session-diff', { sessionId: state.activeSessionId, seq })
    state.sheet = { kind: 'diff', loading: false, data, fileDiff: null }
    updateSheetRoot()
  } catch (err) {
    state.sheet = { kind: 'diff', loading: false, error: err?.message || '读取 Diff 失败' }
    updateSheetRoot()
  }
}

async function openModelSheet(opener) {
  document.getElementById('prompt-input')?.blur()
  const sheet = { kind: 'models', loading: !state.modelCatalog, data: state.modelCatalog, opener }
  state.sheet = sheet
  updateSheetRoot()
  try {
    const data = await sendRpc('rpc/models')
    state.modelCatalog = data
    modelCatalogFresh = true
    cachePut('meta', { key: 'modelCatalog', data, updatedAt: Date.now() })
    if (state.sheet === sheet) {
      Object.assign(sheet, { loading: false, data })
      updateSheetRoot()
    }
    updateSessionTopbarAndSendBtn()
  } catch (err) {
    if (state.sheet === sheet && sheet.loading) {
      Object.assign(sheet, { loading: false, data: state.modelCatalog, error: state.modelCatalog ? '' : err?.message || '读取模型列表失败' })
      updateSheetRoot()
    }
  }
}

async function openEffortSheet(opener) {
  document.getElementById('prompt-input')?.blur()
  const sheet = { kind: 'effort', loading: !state.modelCatalog, opener }
  state.sheet = sheet
  updateSheetRoot()
  if (sheet.loading) {
    try {
      state.modelCatalog = await sendRpc('rpc/models')
      modelCatalogFresh = true
      cachePut('meta', { key: 'modelCatalog', data: state.modelCatalog, updatedAt: Date.now() })
    } catch (err) {
      sheet.error = err?.message || '读取推理强度列表失败'
    }
    sheet.loading = false
    if (state.sheet === sheet) updateSheetRoot()
  } else if (!modelCatalogFresh && state.hostOnline) {
    ensureModelCatalog()
  }
}

async function selectModelAndEffort(provider, model, reasoningEffort) {
  const sheet = state.sheet
  const generation = sessionViewGeneration
  const payload = {
    sessionId: state.activeSessionId,
    provider,
    model,
  }
  if (reasoningEffort) payload.reasoningEffort = reasoningEffort
  const res = await sendRpc('rpc/session-select-model', payload)
  if (generation !== sessionViewGeneration) return
  state.activeModel = normalizeModelRef(res?.selected) || {
    provider,
    model,
    reasoningEffort: reasoningEffort || '',
  }
  persistActiveSessionCache()
  updateSessionTopbarAndSendBtn()
  if (state.sheet === sheet) closeSessionSheet()
}

async function openPresetSheet(opener) {
  const sheet = { kind: 'presets', loading: state.hostOnline && state.presets.length === 0, opener }
  state.sheet = sheet
  updateSheetRoot()
  if (state.hostOnline) {
    try {
      const data = await sendRpc('rpc/presets')
      const list = Array.isArray(data?.presets) ? data.presets : []
      state.presets = list
      presetsFresh = true
      cachePut('meta', { key: 'presets', data: list, updatedAt: Date.now() })
      updateSessionTopbarAndSendBtn()
    } catch (err) {
      if (state.presets.length === 0) sheet.error = err?.message || '读取预设列表失败'
    }
    sheet.loading = false
    if (state.sheet === sheet) updateSheetRoot()
  }
}

async function selectPreset(agentPreset) {
  if (!state.activeSessionId || !agentPreset) return
  if (state.activePresetLocked) {
    alert('当前会话已开始对话，预设已锁定无法切换')
    return
  }
  const sheet = state.sheet
  const generation = sessionViewGeneration
  const res = await sendRpc('rpc/session-select-preset', {
    sessionId: state.activeSessionId,
    agentPreset,
  })
  if (generation !== sessionViewGeneration) return
  state.activePreset = res?.agentPreset || agentPreset
  state.activePresetLocked = Boolean(res?.locked)
  persistActiveSessionCache()
  updateSessionTopbarAndSendBtn()
  if (state.sheet === sheet) closeSessionSheet()
}

function closeSessionSheet() {
  const { opener } = state.sheet || {}
  state.sheet = null
  updateSheetRoot()
  if (opener?.isConnected) {
    let target = opener
    if (opener.hidden) target = document.getElementById('btn-model')
    else if (opener.disabled) target = document.getElementById('btn-back')
    target?.focus({ preventScroll: true })
  }
  scheduleReadAcknowledgement()
}

function updateSheetRoot() {
  const root = document.getElementById('sheet-root')
  if (!root) return
  // Settings sheets are modal: don't let keyboard focus reach the composer
  // (including its send actions) or the top bar behind their backdrop.
  const modal = Boolean(state.sheet?.opener)
  for (const el of root.parentElement.children) {
    if (el !== root) el.inert = modal
  }
  if (!state.sheet) {
    root.innerHTML = ''
    return
  }

  let title = ''
  let body = ''
  if (state.sheet.kind === 'diff') {
    title = '文件改动 (Diff)'
    if (state.sheet.loading) body = '<div style="color:var(--text-2);padding:20px;text-align:center">加载中...</div>'
    else if (state.sheet.error) body = `<div style="color:var(--red);padding:12px">${esc(state.sheet.error)}</div>`
    else if (!state.sheet.data?.available) body = '<div style="color:var(--text-2);padding:20px;text-align:center">当前会话暂无可查看的改动记录</div>'
    else if (state.sheet.fileDiff) {
      const fd = state.sheet.fileDiff
      const lines = fd.kind === 'text'
        ? (fd.hunks || []).map((hk) =>
            `<div class="diff-line diff-hunk">@@ -${hk.oldStart},${hk.oldLines} +${hk.newStart},${hk.newLines} @@</div>` +
            (hk.lines || []).map((ln) => {
              const cls = ln.startsWith('+') ? 'diff-add' : ln.startsWith('-') ? 'diff-del' : ''
              return `<div class="diff-line ${cls}">${esc(ln)}</div>`
            }).join(''),
          ).join('')
        : `<div style="padding:12px;color:var(--text-2)">[${esc(fd.kind)} file]</div>`
      body = `<button id="diff-back" class="icon-btn" style="margin-bottom:10px">‹ 返回文件列表</button><div style="font-size:12.5px;margin-bottom:8px;color:var(--text-2)">${esc(fd.display || fd.path)}</div>${lines}`
    } else {
      body = (state.sheet.data.files || []).map((f) => `
        <div class="session-card" style="margin-bottom:8px" data-diff-idx="${f.index}">
          <div class="session-main">
            <div class="session-title" style="font-size:13.5px">${esc(f.display)}</div>
            <div class="session-sub"><span style="color:var(--green)">+${f.added}</span> <span style="color:var(--red)">-${f.deleted}</span></div>
          </div>
          <span>›</span>
        </div>
      `).join('')
    }
  } else if (state.sheet.kind === 'models') {
    title = '切换模型（电脑端配置）'
    if (state.sheet.loading) body = '<div style="color:var(--text-2);padding:20px;text-align:center">加载中...</div>'
    else if (state.sheet.error) body = `<div style="color:var(--red);padding:12px">${esc(state.sheet.error)}</div>`
    else {
      const groups = state.sheet.data?.groups || state.sheet.data?.providers || []
      const curInfo = resolveActiveModelInfo()
      const curProvider = curInfo.provider
      const curModel = curInfo.modelId
      const curEffort = curInfo.reasoningEffort
      body = groups.map((p) => `
        <div style="margin-bottom:14px">
          <div class="ws-name" style="margin-bottom:6px">${esc(p.name || p.label || p.id || p.provider)}</div>
          ${(p.models || []).map((m) => {
            const mid = typeof m === 'string' ? m : m.id
            const label = typeof m === 'string' ? m : (m.name || m.label || m.id)
            const desc = typeof m === 'object' && m.description ? m.description : ''
            const pid = p.id || p.provider
            const isCur = pid === curProvider && mid === curModel
            const efforts = typeof m === 'object' && Array.isArray(m.reasoning?.efforts) ? m.reasoning.efforts : []
            const defaultEffort = typeof m === 'object' ? (m.reasoning?.defaultEffort || '') : ''
            const activeEff = isCur ? curEffort : ''
            const pickDefaultEff = isCur ? (curEffort || defaultEffort) : defaultEffort
            const effortChipsHtml = efforts.length > 0
              ? `<div class="model-effort-chips">${efforts.map((ef) => `
                  <button type="button" class="effort-chip ${isCur && ef.id === activeEff ? 'selected' : ''}" data-pick-provider="${esc(pid)}" data-pick-model="${esc(mid)}" data-pick-effort="${esc(ef.id)}">${esc(ef.name || ef.id)}</button>
                `).join('')}</div>`
              : ''
            return `
              <div class="model-opt-card ${isCur ? 'selected' : ''}">
                <button type="button" class="model-opt-main" data-pick-provider="${esc(pid)}" data-pick-model="${esc(mid)}" data-pick-effort="${esc(pickDefaultEff)}">
                  <strong>${esc(label)}${isCur ? ' ✓' : ''}</strong>
                  <div style="font-size:11.5px;color:var(--text-2)">${esc(pid)} / ${esc(mid)}${desc ? ` · ${esc(desc.slice(0, 50))}` : ''}</div>
                </button>
                ${effortChipsHtml}
              </div>
            `
          }).join('')}
        </div>
      `).join('') || '<div style="color:var(--text-2);padding:16px">未发现可用模型</div>'
    }
  } else if (state.sheet.kind === 'effort') {
    const curInfo = resolveActiveModelInfo()
    title = `推理强度 · ${esc(curInfo.modelLabel)}`
    if (state.sheet.loading) body = '<div style="color:var(--text-2);padding:20px;text-align:center">加载中...</div>'
    else if (state.sheet.error) body = `<div style="color:var(--red);padding:12px">${esc(state.sheet.error)}</div>`
    else if (!curInfo.efforts.length) body = '<div style="color:var(--text-2);padding:16px">当前模型不支持切换推理强度</div>'
    else {
      body = curInfo.efforts.map((ef) => {
        const isCur = ef.id === curInfo.reasoningEffort
        return `
          <button type="button" class="q-opt ${isCur ? 'selected' : ''}" data-pick-provider="${esc(curInfo.provider)}" data-pick-model="${esc(curInfo.modelId)}" data-pick-effort="${esc(ef.id)}">
            <strong>${esc(ef.name || ef.id)}${isCur ? ' ✓' : ''}</strong>
            ${ef.description ? `<div style="font-size:11.5px;color:var(--text-2)">${esc(ef.description)}</div>` : ''}
          </button>
        `
      }).join('')
    }
  } else if (state.sheet.kind === 'presets') {
    const presetInfo = resolveActivePresetInfo()
    title = presetInfo.locked ? `Agent 预设 · ${esc(presetInfo.label)}（已锁定）` : '选择 Agent 预设'
    if (state.sheet.loading) body = '<div style="color:var(--text-2);padding:20px;text-align:center">加载中...</div>'
    else if (state.sheet.error) body = `<div style="color:var(--red);padding:12px">${esc(state.sheet.error)}</div>`
    else if (!presetInfo.presets.length) body = '<div style="color:var(--text-2);padding:16px">当前未发现可用预设</div>'
    else {
      const lockNote = presetInfo.locked
        ? '<div style="font-size:12px;color:var(--text-2);padding:4px 2px 10px">首轮对话开始后预设已锁定；如需切换，请新建会话。</div>'
        : ''
      body = lockNote + presetInfo.presets.map((p) => {
        const isCur = p.id === presetInfo.id
        return `
          <button type="button" class="q-opt ${isCur ? 'selected' : ''}" data-pick-preset="${esc(p.id)}" ${presetInfo.locked ? 'disabled style="opacity:0.6;cursor:not-allowed"' : ''}>
            <strong>${esc(p.name || p.id)}${p.isDefault ? ' · 默认' : ''}${isCur ? ' ✓' : ''}</strong>
            ${p.description ? `<div style="font-size:11.5px;color:var(--text-2);margin-top:2px">${esc(p.description)}</div>` : ''}
          </button>
        `
      }).join('')
    }
  }

  const { opener } = state.sheet
  const moveFocus = opener && (!root.firstElementChild || root.contains(document.activeElement) || document.activeElement === opener)
  root.innerHTML = `
    <div id="sheet-backdrop" class="sheet-backdrop">
      <div class="sheet" role="dialog" ${modal ? 'aria-modal="true"' : ''} aria-labelledby="sheet-title">
        <div class="sheet-head">
          <strong id="sheet-title">${title}</strong>
          <button id="sheet-close" type="button" class="icon-btn" aria-label="关闭">×</button>
        </div>
        <div class="sheet-body">${body}</div>
      </div>
    </div>
  `

  const closeButton = document.getElementById('sheet-close')
  closeButton.addEventListener('click', closeSessionSheet)
  if (moveFocus) closeButton.focus({ preventScroll: true })
  const backdrop = document.getElementById('sheet-backdrop')
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop) closeSessionSheet()
  })
  backdrop.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      e.preventDefault()
      closeSessionSheet()
    } else if (modal && e.key === 'Tab') {
      const buttons = backdrop.querySelectorAll('button:not(:disabled)')
      const last = buttons[buttons.length - 1]
      if (e.shiftKey ? document.activeElement === closeButton : document.activeElement === last) {
        e.preventDefault()
        const target = e.shiftKey ? last : closeButton
        target.focus({ preventScroll: true })
      }
    }
  })
  document.getElementById('diff-back')?.addEventListener('click', () => {
    if (state.sheet) { state.sheet.fileDiff = null; updateSheetRoot() }
  })
  root.querySelectorAll('[data-diff-idx]').forEach((el) => {
    el.addEventListener('click', async () => {
      const idx = Number(el.dataset.diffIdx)
      const seq = state.sheet?.data?.seq
      try {
        const res = await sendRpc('rpc/session-diff', { sessionId: state.activeSessionId, seq, fileIndex: idx })
        if (state.sheet) { state.sheet.fileDiff = res.fileDiff; updateSheetRoot() }
      } catch (err) {
        alert(err?.message || '读取文件 Diff 失败')
      }
    })
  })
  root.querySelectorAll('[data-pick-model]').forEach((el) => {
    el.addEventListener('click', async () => {
      try {
        await selectModelAndEffort(
          el.dataset.pickProvider,
          el.dataset.pickModel,
          el.dataset.pickEffort || undefined,
        )
      } catch (err) {
        alert(err?.message || '切换模型失败')
      }
    })
  })
  root.querySelectorAll('[data-pick-preset]').forEach((el) => {
    el.addEventListener('click', async () => {
      try {
        await selectPreset(el.dataset.pickPreset)
      } catch (err) {
        alert(err?.message || '切换预设失败')
      }
    })
  })
}

// ---------------------------------------------------------------------------
// Lifecycle, iOS Resume & VisualViewport Keyboard Fix
// ---------------------------------------------------------------------------
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('./sw.js').catch(() => {})
}

if (window.visualViewport) {
  const syncViewport = () => {
    const app = document.getElementById('app')
    if (!app) return
    const atTail = state.view === 'session' && !state.browsingHistory && isChatAtTail()
    const vv = window.visualViewport
    app.style.top = `${Math.max(0, Math.round(vv.offsetTop))}px`
    app.style.height = `${Math.round(vv.height)}px`
    app.classList.toggle('kb-open', vv.height < window.innerHeight - 120)
    if (window.scrollY !== 0) window.scrollTo(0, 0)
    if (state.view === 'session') {
      updateHistoryControls()
      scrollChatBottom(atTail)
    }
  }
  window.visualViewport.addEventListener('resize', syncViewport)
  window.visualViewport.addEventListener('scroll', syncViewport)
  syncViewport()
}

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && state.pairing) {
    sendPingProbe(WS_RESUME_PROBE_MS, true)
    scheduleReadAcknowledgement()
  }
})
window.addEventListener('focus', scheduleReadAcknowledgement)
window.addEventListener('online', () => {
  if (state.pairing) sendPingProbe(WS_RESUME_PROBE_MS, true)
})

if (!state.pairing) renderPairView()
else {
  renderOverviewView()
  Promise.all([cacheGet('meta', 'overview'), cacheGet('meta', 'modelCatalog'), cacheGet('meta', 'presets')]).then(([ov, mc, pr]) => {
    if (mc?.data && !state.modelCatalog) state.modelCatalog = mc.data
    if (Array.isArray(pr?.data) && state.presets.length === 0) state.presets = pr.data
    if (ov && state.sessions.length === 0) {
      state.overviewHash = ov.hash || ''
      state.workspaces = ov.workspaces || []
      state.sessions = ov.sessions || []
      state.safeMode = Boolean(ov.safeMode)
      if (state.view === 'overview') renderOverviewView()
    }
  })
  connectRelay()
}

window.matchMedia?.('(prefers-color-scheme: light)')?.addEventListener?.('change', () => {
  mermaidSvgCache.clear()
  if (window.mermaid) configureMermaidTheme(window.mermaid)
  if (state.view === 'session') {
    for (const card of document.querySelectorAll('#session-messages .mermaid-card')) delete card.dataset.mDone
    hydrateMermaidDiagrams(document.getElementById('session-messages'))
  }
})
