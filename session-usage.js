const tokenFormat = new Intl.NumberFormat('zh-CN', { notation: 'compact', maximumFractionDigits: 1 })
const usdFormat = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', minimumFractionDigits: 2, maximumFractionDigits: 4 })

export function formatSessionUsage(usage, { loading = false, stale = false } = {}) {
  if (loading && !usage) return ['用量加载中…']
  const usd = usage?.costUsd
  const cost = !Number.isFinite(usd) ? '费用 —'
    : usd > 0 && usd < 0.0001 ? '费用 <$0.0001'
      : `费用 ≈${usdFormat.format(usd)}`
  const total = Number.isSafeInteger(usage?.totalTokens) ? `${tokenFormat.format(usage.totalTokens)} tokens` : '—'
  const context = Number.isSafeInteger(usage?.contextTokens) ? tokenFormat.format(usage.contextTokens) : '—'
  const limit = usage?.contextWindow > 0 ? `/${tokenFormat.format(usage.contextWindow)}` : ''
  const fields = [cost + (usage?.costPartial ? '（部分）' : ''), `累计 ${total}`, `上下文 ${context}${limit}`]
  if (stale && usage) fields.push('未同步')
  return fields
}
