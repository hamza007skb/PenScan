import { useEffect, useRef } from 'react'
import type { ReactNode } from 'react'
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card'
import { Alert, AlertDescription } from './ui/alert'
import { Badge as ShadcnBadge } from './ui/badge'
import { Button as ShadcnButton } from './ui/button'
import { Skeleton as ShadcnSkeleton } from './ui/skeleton'
import { cn } from '../lib/utils'

// Every one of the app's 12 panels imports from this file instead of
// shadcn's ui/* directly — rebuilding these internals on shadcn
// primitives (while keeping the exact same exported names/props) upgrades
// every panel's look in one place, with zero changes needed to any of
// the panel files themselves.

export function Panel({
  title,
  subtitle,
  icon,
  action,
  children,
}: {
  title: string
  subtitle?: string
  icon?: ReactNode
  action?: ReactNode
  children: ReactNode
}) {
  return (
    <Card className="animate-fade-in border-white/10 bg-white/[0.03] shadow-[0_0_0_1px_rgba(255,255,255,0.02)] backdrop-blur-sm transition-colors hover:border-white/[0.14]">
      <CardHeader>
        <div className="flex items-start gap-3">
          {icon && (
            <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-white/10 bg-purple-500/10 text-purple-300">
              {icon}
            </span>
          )}
          <div>
            <CardTitle className="text-lg font-semibold tracking-tight text-slate-100">{title}</CardTitle>
            {subtitle && (
              <CardDescription className="mt-1 max-w-3xl text-sm leading-relaxed text-slate-400">
                {subtitle}
              </CardDescription>
            )}
          </div>
        </div>
        {action && <CardAction>{action}</CardAction>}
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  )
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <Alert variant="destructive" className="border-red-500/30 bg-red-500/10 py-2">
      <AlertDescription className="flex items-start gap-2 text-sm text-red-300">
        <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-red-400" />
        {message}
      </AlertDescription>
    </Alert>
  )
}

export function Spinner({ className = 'h-4 w-4' }: { className?: string }) {
  return (
    <span
      className={cn('inline-block animate-spin rounded-full border-2 border-slate-500 border-t-purple-400', className)}
      aria-label="loading"
    />
  )
}

type BadgeTone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral'

const BADGE_TONE: Record<BadgeTone, string> = {
  ok: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25',
  warn: 'bg-amber-500/10 text-amber-300 border-amber-500/25',
  danger: 'bg-red-500/10 text-red-300 border-red-500/25',
  info: 'bg-sky-500/10 text-sky-300 border-sky-500/25',
  neutral: 'bg-white/5 text-slate-300 border-white/10',
}

export function Badge({ tone = 'neutral', children, pulse }: { tone?: BadgeTone; children: ReactNode; pulse?: boolean }) {
  return (
    <ShadcnBadge variant="outline" className={cn('h-auto gap-1.5 rounded-full px-2.5 py-1 font-medium', BADGE_TONE[tone])}>
      <span className={cn('h-1.5 w-1.5 rounded-full bg-current', pulse && 'animate-pulse-ring')} />
      {children}
    </ShadcnBadge>
  )
}

export function StatCard({
  label,
  value,
  tone = 'neutral',
  icon,
}: {
  label: string
  value: ReactNode
  tone?: BadgeTone
  icon?: ReactNode
}) {
  const valueColor: Record<BadgeTone, string> = {
    ok: 'text-emerald-300',
    warn: 'text-amber-300',
    danger: 'text-red-300',
    info: 'text-sky-300',
    neutral: 'text-slate-100',
  }
  return (
    <Card className="group rounded-xl border-white/10 bg-gradient-to-b from-white/[0.04] to-transparent p-4 py-0 transition-all hover:border-white/20 hover:shadow-[0_0_24px_-8px_var(--accent-glow)]">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</span>
        {icon && <span className="text-slate-500 transition-colors group-hover:text-purple-300">{icon}</span>}
      </div>
      <div className={cn('mt-2 text-2xl font-semibold tabular-nums', valueColor[tone])}>{value}</div>
    </Card>
  )
}

export function EmptyState({ icon, message }: { icon?: ReactNode; message: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-white/10 py-10 text-center">
      {icon && <span className="text-slate-600">{icon}</span>}
      <p className="text-sm text-slate-500">{message}</p>
    </div>
  )
}

export function Skeleton({ className = 'h-4 w-full' }: { className?: string }) {
  return <ShadcnSkeleton className={cn('bg-white/[0.06]', className)} />
}

type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost'

// Maps this app's existing variant names (used across all 12 panels) onto
// shadcn Button's own variant set, so no call site needs to change.
const VARIANT_MAP: Record<ButtonVariant, 'default' | 'secondary' | 'destructive' | 'ghost'> = {
  primary: 'default',
  secondary: 'secondary',
  danger: 'destructive',
  ghost: 'ghost',
}

export function Button({
  variant = 'primary',
  className = '',
  children,
  ...props
}: { variant?: ButtonVariant } & React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <ShadcnButton
      variant={VARIANT_MAP[variant]}
      className={cn(
        'h-auto rounded-lg px-4 py-2 text-sm font-medium active:scale-[0.97]',
        variant === 'primary' &&
          'bg-purple-600 text-white hover:bg-purple-500 shadow-[0_0_20px_-6px_var(--accent-glow)] hover:shadow-[0_0_24px_-4px_var(--accent-glow)]',
        className
      )}
      {...props}
    >
      {children}
    </ShadcnButton>
  )
}

/** A small auto-scrolling terminal box — used both by the single-agent
 * RunPanel view and by each cell of the parallel-mode grid, so this is
 * written once and reused rather than duplicated per cell. */
export function LogStreamBox({ title, lines, running }: { title: string; lines: string[]; running: boolean }) {
  const boxRef = useRef<HTMLPreElement>(null)
  useEffect(() => {
    boxRef.current?.scrollTo({ top: boxRef.current.scrollHeight })
  }, [lines])

  return (
    <div className="overflow-hidden rounded-xl border border-white/10 bg-black/40">
      <div className="flex items-center justify-between border-b border-white/5 bg-white/[0.02] px-3 py-1.5 text-xs font-medium text-slate-400">
        <span className="font-mono">{title}</span>
        {running && (
          <span className="flex items-center gap-1.5 text-emerald-400">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse-ring" />
            live
          </span>
        )}
      </div>
      <pre
        ref={boxRef}
        className="h-48 overflow-auto p-2.5 font-mono text-xs leading-relaxed text-emerald-300"
      >
        {lines.length === 0 ? (running ? 'Waiting for output...\n' : 'No output yet.\n') : lines.join('\n')}
        {running && <span className="animate-pulse">▊</span>}
      </pre>
    </div>
  )
}
