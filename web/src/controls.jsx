import { ChevronDown, ChevronLeft, ChevronRight } from 'lucide-react'
import { count } from './inventory.js'

export function IconButton({ label, icon: Icon, ...attrs }) {
  return <button type="button" className="icon-btn" title={label} aria-label={label} {...attrs}><Icon /></button>
}

export function Filter({ label, value, change, options, icon: Icon }) {
  return <label className={'filter' + (value ? ' selected' : '')}>
    {Icon && <Icon />}<span className="truncate">{value ? options.find(([key]) => value === key)?.[1] : label}</span><ChevronDown />
    <select aria-label={label} value={value} onChange={e => change(e.target.value)}>
      <option value="">{label}</option>
      {options.map(([key,text]) => <option key={key} value={key}>{text}</option>)}
    </select>
  </label>
}

export const pageSize = 25

export function Pagination({total, active, setPage}) {
  const offset = active * pageSize
  const last = Math.ceil(total / pageSize) - 1
  if (last <= 0) return null
  return <div className="pagination">
      <span>{count(offset+1)}–{count(Math.min(offset+pageSize, total))} of {count(total)}</span>
      <IconButton label="Previous page" icon={ChevronLeft} disabled={!active} onClick={() => setPage(active-1)} />
      <IconButton label="Next page" icon={ChevronRight} disabled={active === last} onClick={() => setPage(active+1)} />
    </div>
}
