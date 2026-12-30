export function renderCodeBlock(escapedCode, { copy = false } = {}) {
  const code = `<pre><code>${escapedCode}</code></pre>`
  if (!copy || !escapedCode) return code
  return `<div class="msg-code-block"><div class="msg-code-toolbar"><span class="msg-code-status" role="status"></span><button type="button" class="msg-code-copy" aria-label="复制代码块">复制</button></div>${code}</div>`
}

export async function copyCodeText(text, clipboard) {
  if (typeof text !== 'string' || !text) return ''
  try {
    // Call writeText in the original click task to retain iOS user activation.
    await clipboard.writeText(text)
    return '已复制'
  } catch {
    return '无法自动复制，请长按正文手动复制'
  }
}
