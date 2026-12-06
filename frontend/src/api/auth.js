import client from './client'

export const getSetupStatus = () =>
  client.get('/auth/setup-status')

export const login = (email, password, totp_code) =>
  client.post('/auth/login', {
    email,
    password,
    ...(totp_code ? { totp_code } : {}),
  })

export const register = (userData) =>
  client.post('/auth/register', userData)

export const getMe = () =>
  client.get('/auth/me')

export const setupMFA = () =>
  client.post('/auth/mfa/setup')

export const verifyMFA = (totp_code) =>
  client.post('/auth/mfa/verify', { totp_code })

export const logout = () =>
  client.post('/auth/logout')
