import client from './client'

export const getAuditLogs = (params = {}) => {
  const cleanParams = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== '' && v !== null && v !== undefined),
  )
  return client.get('/audit/', { params: cleanParams })
}

export const exportAuditLogs = (params = {}) => {
  const cleanParams = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== '' && v !== null && v !== undefined),
  )
  return client.get('/audit/export', { params: cleanParams, responseType: 'blob' })
}
