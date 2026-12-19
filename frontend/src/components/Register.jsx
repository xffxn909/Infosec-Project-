import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { FileText, ArrowUpRight, Upload, FileCheck2, PenLine, FileClock } from 'lucide-react'
import { listDocuments } from '../api/documents'

export const states = [
  ['draft', 'Drafts', FileClock],
  ['signed', 'Signed', PenLine],
  ['verified', 'Verified', FileCheck2],
]

export function useDocuments() {
  return useQuery({
    queryKey: ['documents'],
    queryFn: async () => (await listDocuments()).data.documents,
  })
}

export function UploadLink() {
  return <Link to="/upload" className="primary"><Upload size={17}/>Upload document</Link>
}

export function LoadState({ query }) {
  return query.isError ? (
    <div role="alert" className="empty">
      Documents could not be loaded.
      <button className="text-link" onClick={() => query.refetch()}>Try again</button>
    </div>
  ) : <p role="status" className="empty">Loading documents…</p>
}

const date = new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric', year: 'numeric' })

export function Register({ documents }) {
  if (!documents.length) return (
    <section className="empty">
      <FileText size={36} strokeWidth={1.4}/>
      <h2>Start your document register</h2>
      <p>Upload a file to sign it or check its integrity.</p>
      <Link to="/upload" className="text-link">Choose a file →</Link>
    </section>
  )

  return (
    <ul className="register">
      {documents.map(doc => (
        <li key={doc.id}>
          <Link to={'/documents/' + doc.id}>
            <FileText size={21} aria-hidden="true"/>
            <div className="min-w-0">
              <strong>{doc.title}</strong>
              <small>{doc.original_filename}</small>
            </div>
            <div className="byline">
              <span>{doc.uploader_name}</span>
              <small>{date.format(new Date(doc.created_at + 'Z'))}</small>
            </div>
            <span className={'state ' + doc.status}>{doc.status}</span>
            <ArrowUpRight size={16} aria-hidden="true"/>
          </Link>
        </li>
      ))}
    </ul>
  )
}
