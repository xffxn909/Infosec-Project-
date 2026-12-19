import { useState, useRef } from 'react'
import { NavLink, Link, Outlet, useNavigate, useLocation } from 'react-router-dom'
import {
  LayoutDashboard, Files, Upload, ScrollText, Users, User, LogOut,
  Menu, X, ShieldCheck, ShieldAlert, ChevronRight,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext.jsx'
import { logout as apiLogout } from '../api/auth'
import toast from 'react-hot-toast'

const routes = [
  ['/dashboard', 'Overview', LayoutDashboard],
  ['/documents', 'Documents', Files],
  ['/upload', 'Upload', Upload],
  ['/audit', 'Audit log', ScrollText, ['admin', 'manager']],
  ['/admin', 'Team access', Users, ['admin']],
  ['/profile', 'Profile', User],
]

export default function Layout() {
  const { user, role, logout } = useAuth()
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const [open, setOpen] = useState(false)
  const toggle = useRef(null)
  const visible = routes.filter(([, , , roles]) => !roles || roles.includes(role))
  const title = visible.find(([path]) => pathname.startsWith(path))?.[1] || 'Two-factor authentication'

  async function signOut() {
    try {
      await apiLogout()
      toast.success('Signed out')
    } catch {
      toast.error('Signed out locally. The server could not confirm revocation.')
    }
    logout()
    navigate('/login', { replace: true })
  }

  return (
    <div className="workspace" onKeyDown={(e) => {
      if (e.key === 'Escape' && open) {
        setOpen(false)
        toggle.current.focus()
      }
    }}>
      <a className="skip" href="#content">Skip to content</a>
      <aside className="rail">
        <div className="brand">
          <img src="/mark.svg" width="34" height="34" alt="" />SecureDoc
          <button className="menu-switch" ref={toggle} aria-expanded={open} aria-controls="navigation"
            aria-label="Toggle navigation" onClick={() => setOpen(!open)}>{open ? <X /> : <Menu />}</button>
        </div>
        <div id="navigation" className={open ? 'rail-body expanded' : 'rail-body'}>
          <nav aria-label="Workspace">
            <p className="kicker">Workspace</p>
            {visible.map(([path, label, Icon]) => (
              <NavLink key={path} to={path} onClick={() => setOpen(false)}>
                <Icon size={18} />{label}
              </NavLink>
            ))}
          </nav>
          <div className="identity">
            <strong>{user.full_name}</strong>
            <span>{user.email}</span>
            <button onClick={signOut}><LogOut size={17} />Sign out</button>
          </div>
        </div>
      </aside>
      <div className="min-w-0">
        <header className="topline">
          <span className="flex gap-2 items-center capitalize">{role}<ChevronRight size={14}/>{title}</span>
          <Link to="/profile">
            {user.mfa_enabled ? <ShieldCheck size={17}/> : <ShieldAlert size={17}/>}
            {user.mfa_enabled ? 'MFA enabled' : 'Set up MFA'}
          </Link>
        </header>
        <main id="content" tabIndex={-1}><Outlet /></main>
      </div>
    </div>
  )
}
