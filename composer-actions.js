const SEND = { icon: 'send', label: '发送', title: '发送' }
const QUEUE = { icon: 'queue', label: '排队发送', title: '当前任务结束后发送' }

export function composerActions({ running, hasContent, online, ready, blocked }) {
  return {
    primary: running ? QUEUE : SEND,
    showSteer: running,
    disabled: !hasContent || !online || !ready || blocked,
  }
}
