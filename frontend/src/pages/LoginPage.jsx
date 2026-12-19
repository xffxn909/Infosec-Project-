import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { useForm } from 'react-hook-form'
import { Eye, EyeOff, ShieldCheck } from 'lucide-react'
import toast from 'react-hot-toast'
import { login as apiLogin, register as apiRegister, getSetupStatus } from '../api/auth'
import { useAuth } from '../context/AuthContext.jsx'

export default function LoginPage() {
  const navigate = useNavigate()
  const { login } = useAuth()
  const [showPassword, setShowPassword] = useState(false)
  const [mfaRequired, setMfaRequired] = useState(false)
  const [mfaCode, setMfaCode] = useState('')
  const [pendingCreds, setPendingCreds] = useState(null)
  const [needsInit, setNeedsInit] = useState(false)
  const [registerMode, setRegisterMode] = useState(false)
  const [loading, setLoading] = useState(false)

  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm()

  useEffect(() => {
    getSetupStatus()
      .then((res) => {
        if (res.data?.initialized === false) {
          setNeedsInit(true)
          setRegisterMode(true)
        }
      })
      .catch(() => {})
  }, [])

  const onSubmit = async ({ email, password, full_name }) => {
    setLoading(true)
    try {
      if (registerMode) {
        await apiRegister({ email, password, full_name, role: 'admin' })
        toast.success('Initial admin account created! Signing you in…')
        setNeedsInit(false)
        setRegisterMode(false)
      }

      const res = await apiLogin(email, password)
      const data = res.data
      login(data.access_token, data.user)
      toast.success(`Welcome back, ${data.user?.full_name || 'User'}!`)
      navigate('/dashboard')
    } catch (err) {
      const respData = err.response?.data
      if (respData?.mfa_required) {
        setPendingCreds({ email, password })
        setMfaRequired(true)
        toast('Enter your authenticator code', { icon: '🔐' })
      } else {
        const msg = respData?.error || respData?.message || 'Login failed'
        toast.error(msg)
      }
    } finally {
      setLoading(false)
    }
  }

  const handleMFASubmit = async (e) => {
    e.preventDefault()
    if (!mfaCode.trim() || !pendingCreds) return
    setLoading(true)
    try {
      const res = await apiLogin(pendingCreds.email, pendingCreds.password, mfaCode)
      const data = res.data
      login(data.access_token, data.user)
      toast.success('Authenticated successfully!')
      navigate('/dashboard')
    } catch (err) {
      const msg = err.response?.data?.error || err.response?.data?.message || 'Invalid MFA code'
      toast.error(msg)
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="entry">
      <section className="entry-cover">
        <div className="brand"><img src="/mark.svg" width="36" height="36" alt=""/>SecureDoc</div>
        <svg className="seal" viewBox="-205 -205 410 410" aria-hidden="true">
          {Array.from({ length: 72 }, (_, i) => (
            <ellipse key={i} transform={`rotate(${i * 5})`} cx="0" cy="60" rx="68" ry="123" />
          ))}
          <circle r="194" strokeDasharray="1 6" strokeWidth="4" />
          <circle r="91" className="seal-core" />
          <circle r="80" />
          <path d="M-49 2l32 32 65-70" strokeWidth="11" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        <div className="cover-title">Document management<br/> &amp; digital signatures</div>
      </section>
      <section className="entry-form">
        <div>
          <p className="kicker">SecureDoc / {mfaRequired ? 'Verification' : registerMode ? 'First use' : 'Workspace access'}</p>
            {!mfaRequired ? (
              <>
                <h1 className="text-xl font-semibold text-gray-800 mb-6 flex items-center gap-2">
                  {registerMode ? 'Create your workspace' : 'Welcome back'}
                </h1>
                <p className="intro">{registerMode ? 'Create the first administrator account to get started.' : 'Sign in to review, sign and verify your documents.'}</p>
                <form onSubmit={handleSubmit(onSubmit)} className="space-y-5">
                  {registerMode && (
                    <div>
                      <label htmlFor="full_name" className="block text-sm font-medium text-gray-700 mb-1">
                        Full Name
                      </label>
                      <input
                        type="text"
                        id="full_name" {...register('full_name', { required: 'Full name is required' })}
                        className="w-full px-4 py-2.5 border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-pine-500 text-sm"
                        placeholder="System Administrator"
                      />
                      {errors.full_name && (
                        <p className="text-red-500 text-xs mt-1">{errors.full_name.message}</p>
                      )}
                    </div>
                  )}

                  <div>
                    <label htmlFor="email" className="block text-sm font-medium text-gray-700 mb-1">
                      Email address
                    </label>
                    <input
                      type="email"
                      id="email" {...register('email', { required: 'Email is required' })}
                      className="w-full px-4 py-2.5 border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-pine-500 text-sm"
                      placeholder="you@example.com"
                    />
                    {errors.email && (
                      <p className="text-red-500 text-xs mt-1">{errors.email.message}</p>
                    )}
                  </div>

                  <div>
                    <label htmlFor="password" className="block text-sm font-medium text-gray-700 mb-1">Password</label>
                    <div className="relative">
                      <input
                        type={showPassword ? 'text' : 'password'}
                        autoComplete={registerMode ? "new-password" : "current-password"} id="password" {...register('password', { required: 'Password is required' })}
                        className="w-full px-4 py-2.5 border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-pine-500 text-sm pr-10"
                        placeholder="••••••••"
                      />
                      <button
                        type="button"
                        aria-label={showPassword ? "Hide password" : "Show password"}
                        onClick={() => setShowPassword(!showPassword)}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-400 hover:text-gray-600"
                      >
                        {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                      </button>
                    </div>
                    {errors.password && (
                      <p className="text-red-500 text-xs mt-1">{errors.password.message}</p>
                    )}
                  </div>

                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-2.5 px-4 bg-pine-500 hover:bg-pine-600 disabled:bg-pine-300 text-white font-medium rounded-lg transition-colors text-sm"
                  >
                    {loading
                      ? registerMode
                        ? 'Creating account…'
                        : 'Signing in…'
                      : registerMode
                        ? 'Create Admin Account'
                        : 'Sign in'}
                  </button>

                  {needsInit && (
                    <button
                      type="button"
                      onClick={() => {
                        setRegisterMode(!registerMode)
                        reset()
                      }}
                      className="w-full text-xs text-pine-600 hover:text-pine-700 text-center"
                    >
                      {registerMode
                        ? 'Already initialized? Sign in instead'
                        : 'First-time setup? Create initial admin account'}
                    </button>
                  )}
                </form>
              </>
            ) : (
              <>
                <div className="flex items-center gap-2 mb-6">
                  <ShieldCheck className="text-pine-500" size={22} />
                  <h1 className="text-xl font-semibold text-gray-800">Two-Factor Authentication</h1>
                </div>
                <p className="text-sm text-gray-600 mb-5">
                  Enter the 6-digit code from your authenticator app.
                </p>
                <form onSubmit={handleMFASubmit} className="space-y-5">
                  <input
                    type="text"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    className="w-full px-4 py-2.5 border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-pine-500 text-sm text-center tracking-widest text-lg"
                    aria-label="Authenticator code" autoComplete="one-time-code" inputMode="numeric" placeholder="000000"
                    maxLength={6}
                    autoFocus
                  />
                  <button
                    type="submit"
                    disabled={loading || mfaCode.length !== 6}
                    className="w-full py-2.5 px-4 bg-pine-500 hover:bg-pine-600 disabled:bg-pine-300 text-white font-medium rounded-lg transition-colors text-sm"
                  >
                    {loading ? 'Verifying…' : 'Verify'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setMfaRequired(false)}
                    className="w-full text-gray-500 hover:text-gray-700 text-sm text-center"
                  >
                    ← Back to login
                  </button>
                </form>
              </>
            )}
          </div>
      </section>
    </main>
  )
}
