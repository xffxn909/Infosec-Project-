import { useSearchParams } from 'react-router-dom'
import { Search } from 'lucide-react'
import { LoadState, Register, states, UploadLink, useDocuments } from '../components/Register'

export default function DocumentsPage() {
  const docs = useDocuments()
  const [params, setParams] = useSearchParams()
  const search = params.get('q') || ''
  const status = params.get('status') || ''
  const matches = docs.data?.filter(doc =>
    (!status || doc.status === status) &&
    [doc.title, doc.original_filename, doc.uploader_name, doc.file_hash]
      .some(field => field?.toLowerCase().includes(search.trim().toLowerCase()))
  ) || []

  function update(key, value) {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    setParams(next, { replace: true })
  }

  return (
    <div className="space-y-6">
      <div className="section-heading">
        <h1>Documents</h1>
        <UploadLink />
      </div>
      <section className="paper">
        <div className="filters">
          <label><Search size={17}/>
            <input type="search" aria-label="Search documents" placeholder="Search title, file, uploader or hash"
              value={search} onChange={e => update('q', e.target.value)}/>
          </label>
          <select aria-label="Document status" value={status} onChange={e => update('status', e.target.value)}>
            <option value="">All statuses</option>
            {states.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
          {docs.data && <small aria-live="polite">{matches.length} of {docs.data.length}</small>}
        </div>
        {!docs.data ? <LoadState query={docs}/> : !matches.length && docs.data.length ? (
          <div className="empty">
            <h2>No matching documents</h2>
            <button className="text-link" onClick={() => setParams({})}>Clear filters</button>
          </div>
        ) : <Register documents={matches}/>}
      </section>
    </div>
  )
}
