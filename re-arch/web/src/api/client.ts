// Thin fetch wrapper around the NetPass JSON API. Parses the standard envelope,
// sends the CSRF header on writes, and redirects to OIDC login on 401.

export interface Meta {
  page: number
  pageSize: number
  total: number
}

export interface ApiError {
  code: string
  message: string
  fields?: Record<string, string>
}

export class ApiException extends Error {
  code: string
  fields?: Record<string, string>
  status: number
  constructor(status: number, err: ApiError) {
    super(err.message || err.code)
    this.code = err.code
    this.fields = err.fields
    this.status = status
  }
}

interface Envelope<T> {
  ok: boolean
  data?: T
  meta?: Meta
  error?: ApiError
}

function loginRedirect() {
  const returnTo = encodeURIComponent(location.pathname + location.search)
  location.href = `/auth/login?returnTo=${returnTo}`
}

async function request<T>(method: string, path: string, body?: unknown): Promise<{ data: T; meta?: Meta }> {
  const headers: Record<string, string> = { 'X-Requested-With': 'fetch' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'

  const res = await fetch(path, {
    method,
    headers,
    credentials: 'include',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })

  if (res.status === 401) {
    loginRedirect()
    throw new ApiException(401, { code: 'UNAUTHENTICATED', message: 'redirecting to login' })
  }
  if (res.status === 204) {
    return { data: undefined as T }
  }

  let env: Envelope<T>
  try {
    env = await res.json()
  } catch {
    throw new ApiException(res.status, { code: 'INTERNAL', message: `HTTP ${res.status}` })
  }
  if (!res.ok || !env.ok) {
    throw new ApiException(res.status, env.error || { code: 'INTERNAL', message: `HTTP ${res.status}` })
  }
  return { data: env.data as T, meta: env.meta }
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, body),
  del: <T>(path: string) => request<T>('DELETE', path),
}
