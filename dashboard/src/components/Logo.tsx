/** Two lenses; the right one has caught something. */
export function Logo({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <g fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round">
        <circle cx="10" cy="16" r="5.4" />
        <circle cx="22" cy="16" r="5.4" />
        <path d="M14.6 13.4c.9-.8 1.9-.8 2.8 0" />
      </g>
      <circle cx="22" cy="16" r="2" className="fill-red-400" />
    </svg>
  )
}
