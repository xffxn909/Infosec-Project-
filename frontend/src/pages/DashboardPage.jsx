import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ArrowRight, Files, Clock3 } from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'
import { getAuditLogs } from '../api/audit'
import { useAuth } from '../context/AuthContext'
import { Register, states, UploadLink, LoadState, useDocuments } from '../components/Register'

export default function DashboardPage() {
  const { role } = useAuth()
  const privileged = role === 'admin' || role === 'manager'
  const docs = useDocuments()
  const activity = useQuery({
    queryKey: ['audit-logs', 'recent'],
    queryFn: async () => (await getAuditLogs({ per_page: 5 })).data.logs,
    enabled: privileged,
  })

  return (
    <div className="space-y-7">
      <div className="section-heading">
        <div>
          <p className="kicker">{privileged ? 'Organization' : 'Personal'} workspace</p>
          <h1>Document overview</h1>
        </div>
        <UploadLink />
      </div>
      {docs.data ? <>
        <div className="ledger">
          {[['', 'All documents', Files], ...states].map(([status, label, Icon]) => (
            <Link key={label} to={status ? '/documents?status=' + status : '/documents'}>
              <span><Icon size={17}/>{label}</span>
              <strong>{status ? docs.data.filter(doc => doc.status === status).length : docs.data.length}</strong>
              <ArrowRight className="count-arrow" size={16}/>
            </Link>
          ))}
        </div>
        <div className={privileged ? 'overview-grid' : ''}>
          <section className="paper">
            <div className="paper-head"><h2>Recent documents</h2><Link className="text-link" to="/documents">View all →</Link></div>
            <Register documents={docs.data.slice(0, 6)} />
          </section>
          {privileged && (
            <section className="paper">
              <div className="paper-head"><h2>Activity</h2><Link className="text-link" to="/audit">Audit log →</Link></div>
              {activity.isError ? <button className="empty text-link" onClick={() => activity.refetch()}>Retry loading activity</button>
                : !activity.data?.length ? <p className="empty">{activity.isPending ? 'Loading activity…' : 'No events yet.'}</p>
                : <ol className="activity">
                  {activity.data.map(event => (
                    <li key={event.id}>
                      <Clock3 size={16}/>
                      <div><strong>{event.action.replaceAll('_', ' ')}</strong>
                        <small>{event.user_name || event.user_email || 'System'} · {formatDistanceToNow(new Date(event.timestamp + 'Z'), { addSuffix: true })}</small>
                      </div>
                    </li>
                  ))}
                </ol>}
            </section>
          )}
        </div>
      </> : <LoadState query={docs}/>}
    </div>
  )
}
