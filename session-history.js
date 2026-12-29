export function historyRange(from, to) {
  return Number.isSafeInteger(from) && from >= 0 && Number.isSafeInteger(to) && to >= from ? { from, to } : null
}

// Ranges cover durable events, including events the mobile transcript does not
// display. Keep disconnected ranges in memory when a reconnect skips a window.
export function addHistoryRange(ranges, from, to) {
  const range = historyRange(from, to)
  if (!range) return ranges
  const merged = []
  for (const next of [...ranges, range].sort((a, b) => a.from - b.from)) {
    const last = merged.at(-1)
    if (last && last.to + 1 >= next.from) last.to = Math.max(last.to, next.to)
    else merged.push({ ...next })
  }
  return merged
}

export function mergeItemsBySeq(existing, incoming) {
  if (!incoming || incoming.length === 0) return existing
  const byKey = new Map()
  for (const it of existing) byKey.set(`${it.seq}:${it.kind}`, it)
  for (const it of incoming) byKey.set(`${it.seq}:${it.kind}`, it)
  return Array.from(byKey.values()).sort((a, b) => (a.seq || 0) - (b.seq || 0))
}

export function applySessionOpenHistory(data, sinceSeq, items, ranges) {
  const incoming = Array.isArray(data.items) ? data.items : []
  const range = historyRange(data.historyStartSeq, data.cursor)
  if (!range) {
    // Older mobile bridges still support the original open/delta protocol.
    return data.syncMode === 'delta' ? { items: mergeItemsBySeq(items, incoming), ranges }
      : { items: mergeItemsBySeq(incoming, items.filter((item) => item.seq > data.cursor)), ranges: [] }
  }
  if (data.syncMode === 'delta') {
    // The response describes the examined range, but only emits items after
    // sinceSeq. Never use it as evidence that the older prefix was delivered.
    return {
      items: mergeItemsBySeq(items, incoming),
      ranges: addHistoryRange(ranges, Math.max(range.from, sinceSeq + 1), range.to),
    }
  }
  const regressed = data.cursor < sinceSeq
  const existing = regressed ? [] : ranges.length ? items : items.filter((item) => item.seq > data.cursor)
  return {
    items: mergeItemsBySeq(existing, incoming),
    ranges: addHistoryRange(regressed ? [] : ranges, range.from, range.to),
  }
}

export function historySections(items, ranges) {
  if (ranges.length < 2) return [{ items }]
  // Preserve already loaded messages across long disconnects, but show the
  // missing interval explicitly until the reader fills it by paging backward.
  return ranges.map(({ from, to }, index) => ({
    from,
    items: items.filter((item) => item.seq >= from && (index === ranges.length - 1 || item.seq <= to)),
  }))
}

export function cachedHistoryTail(items, ranges, limit) {
  const range = ranges.at(-1)
  if (!range) return { items: items.slice(-limit), range: null }
  const covered = items.filter((item) => item.seq >= range.from && item.seq <= range.to)
  const tail = covered.slice(-limit)
  return {
    items: tail,
    range: { from: tail.length < covered.length ? tail[0].seq : range.from, to: range.to },
  }
}
