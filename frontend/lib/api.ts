const API = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';

let token: string | null = null;
export const setToken = (value: string | null) => { token = value; };
export const getToken = () => token;

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  if (token) headers.set('Authorization', `Bearer ${token}`);
  const response = await fetch(`${API}${path}`, { ...options, headers });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(body?.error?.message || body?.detail || response.statusText || `HTTP ${response.status}`);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export const api = {
  login: (email: string, password: string) => request<{ access_token: string }>('/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) }),
  me: () => request<{ id: string; email: string; role: string }>('/auth/me'),
  logout: () => request<void>('/auth/logout', { method: 'POST' }),
  agents: {
    list: () => request<any[]>('/agents'),
    create: (body: any) => request<any>('/agents', { method: 'POST', body: JSON.stringify(body) }),
    revoke: (id: string) => request(`/agents/${id}/revoke`, { method: 'POST' }),
  },
  policies: {
    list: () => request<any[]>('/policies'),
    create: (body: any) => request<any>('/policies', { method: 'POST', body: JSON.stringify(body) }),
    toggle: (id: string) => request<any>(`/policies/${id}/toggle`, { method: 'PATCH' }),
    del: (id: string) => request(`/policies/${id}`, { method: 'DELETE' }),
  },
  requests: {
    list: () => request<any[]>('/requests'),
    get: (id: string) => request<any>(`/requests/${id}`),
  },
  approvals: {
    list: () => request<any[]>('/approvals'),
    approve: (id: string, notes?: string) => request<any>(`/approvals/${id}/approve`, { method: 'POST', body: JSON.stringify({ notes }) }),
    reject: (id: string, notes?: string) => request<any>(`/approvals/${id}/reject`, { method: 'POST', body: JSON.stringify({ notes }) }),
  },
  audit: {
    list: () => request<any[]>('/audit'),
    verify: () => request<any>('/audit/verify'),
  },
  github: {
    list: () => request<any[]>('/tools/github'),
    create: (body: any) => request<any>('/tools/github', { method: 'POST', body: JSON.stringify(body) }),
  },
  execute: (body: { tool: string; action: string; parameters: Record<string, unknown> }, apiKey: string) =>
    request<any>('/v1/execute', { method: 'POST', body: JSON.stringify(body), headers: { 'X-Api-Key': apiKey } }),
};
