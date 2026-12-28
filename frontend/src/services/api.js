import axios from 'axios';
import { readableDetail } from '../lib/errors';

// The same host as the page: a page on 127.0.0.1 would not get the session cookie of "localhost".
const api = axios.create({
  baseURL: `${window.location.protocol}//${window.location.hostname}:8000/api/v1`,
  headers: { 'Content-Type': 'application/json' },
  withCredentials: true,
});

// Only in memory, so nothing that can read the browser's storage finds it. After a reload the cookie gets a new one.
let accessToken = null;
let onSessionEnd = () => {};
let refreshing = null;

export const setAccessToken = (token) => { accessToken = token; };
export const setSessionEndHandler = (handler) => { onSessionEnd = handler; };

const refreshOnce = async () => {
  const { data } = await api.post('/auth/session/refresh');
  setAccessToken(data.access_token);
  return data;
};

// A refresh token works once. If two requests or two tabs used the same one, the server would end the session as stolen,
// so they take turns: in this tab they share one call, and between tabs a lock makes each wait for the new cookie.
export const refreshSession = () => {
  refreshing ??= (navigator.locks ? navigator.locks.request('bankshield-refresh', refreshOnce) : refreshOnce())
    .finally(() => { refreshing = null; });
  return refreshing;
};

api.interceptors.request.use((config) => {
  if (accessToken) {
    config.headers.Authorization = `Bearer ${accessToken}`;
  }
  return config;
});

// Attackers choose user names, paths and more. Characters that hide or rearrange text are shown by their number, so that a
// name cannot look like another one. React already keeps HTML from running.
const showHidden = (value) => {
  if (typeof value === 'string') {
    return value.replace(/(?![\n\t])[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu, (c) => `\u27e8U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}\u27e9`);
  }
  if (Array.isArray(value)) {
    return value.map(showHidden);
  }
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [showHidden(k), showHidden(v)]));
  }
  return value;
};

api.interceptors.response.use((response) => ({ ...response, data: showHidden(response.data) }), async (error) => {
  const { config, response } = error;
  if (response?.data?.detail) {
    response.data.detail = readableDetail(response.data.detail);
  }
  const isLogin = /^\/auth\/(login|mfa|session)/.test(config?.url ?? '');
  if (response?.status !== 401 || isLogin || config.retried) {
    throw error;
  }
  try {
    await refreshSession();
  } catch (refreshError) {
    if (refreshError.response?.status === 401) {
      setAccessToken(null);
      onSessionEnd();
    }
    throw error;
  }
  return api({ ...config, retried: true });
});

export default api;
