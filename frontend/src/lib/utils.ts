export { cn } from "cn"

// Backend filenames (History/*.json, History/reports/report_*.md) embed
// their timestamp as "YYYYMMDD_HHMMSS" or "YYYYMMDD_HHMMSS_ffffff" — a
// local-timezone, 24h, unpunctuated string, not meant for display as-is.
// This parses that exact shape and renders it as a normal date + AM/PM
// time; anything that doesn't match (missing, already-ISO, malformed)
// is returned unchanged rather than silently hidden.
const RAW_TIMESTAMP_RE = /^(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})/

export function formatTimestamp(raw: string | null | undefined): string {
  if (!raw) return '—'
  const m = raw.match(RAW_TIMESTAMP_RE)
  if (!m) return raw
  const [, year, month, day, hour, minute, second] = m
  const date = new Date(
    Number(year), Number(month) - 1, Number(day),
    Number(hour), Number(minute), Number(second),
  )
  if (isNaN(date.getTime())) return raw
  const datePart = date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
  const timePart = date.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit', hour12: true })
  return `${datePart}, ${timePart}`
}
