import { createContext, useContext, useState, useEffect, useCallback } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { getMe } from '../api/auth'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const cache = useQueryClient()
  const [user, setUser] = useState(null)
  const [token, setToken] = useState(() => localStorage.getItem('token'))
  const [loading, setLoading] = useState(true)

  const [unavailable, setUnavailable] = useState(false)
  const isAuthenticated = Boolean(token && user)
  const role = user?.role || null

  // On mount / token change, fetch current user
  useEffect(() => {
    if (!token) {
      setLoading(false)
      return
    }
    let active = true
    getMe()
      .then((res) => {
        if (active) setUser(res.data.user || res.data)
      })
      .catch((error) => {
        if (!active) return
        if (!error.response || error.response.status >= 500) {
          setUnavailable(true)
          return
        }
        setToken(null)
        setUser(null)
        localStorage.removeItem('token')
      })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [token])

  const login = useCallback((accessToken, userData) => {
    cache.clear()
    localStorage.setItem('token', accessToken)
    setToken(accessToken)
    setUser(userData)
  }, [cache])

  const logout = useCallback(() => {
    cache.clear()
    localStorage.removeItem('token')
    setToken(null)
    setUser(null)
  }, [cache])

  if (unavailable) {
    return (
      <main role="alert" className="empty">
        We could not reach the workspace. Your session is saved.
        <button className="primary" onClick={() => window.location.reload()}>Try again</button>
        <button className="text-link" onClick={() => { logout(); setUnavailable(false) }}>Sign out locally</button>
      </main>
    )
  }

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-gray-50">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-accent"></div>
      </div>
    )
  }

  return (
    <AuthContext.Provider value={{ user, token, login, logout, isAuthenticated, role, setUser }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
