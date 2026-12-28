const TOUCH_SLOP = 10
export const SESSION_SWIPE_WIDTH = 76

export function swipeAxis(dx, dy) {
  const x = Math.abs(dx)
  const y = Math.abs(dy)
  if (x < TOUCH_SLOP && y < TOUCH_SLOP) return null
  return x >= y * 1.35 ? 'horizontal' : 'scroll'
}

export function swipeOffset(open, dx) {
  return Math.max(0, Math.min(SESSION_SWIPE_WIDTH, (open ? SESSION_SWIPE_WIDTH : 0) - dx))
}

export function swipeRevealed(open, dx) {
  return swipeOffset(open, dx) >= SESSION_SWIPE_WIDTH / 2
}
