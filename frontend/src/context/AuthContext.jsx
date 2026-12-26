import React, { createContext, useContext, useState, useEffect } from 'react';
import api, { refreshSession, setAccessToken, setSessionEndHandler } from '../services/api';

const AuthContext = createContext();

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    localStorage.removeItem('bankshield_token'); // older versions kept the login there
    setSessionEndHandler(() => setUser(null));
    refreshSession()
      .then((data) => setUser({ username: data.username, role: data.role }))
      .catch(() => {}) // not logged in
      .finally(() => setLoading(false));
  }, []);

  // Step 1. Returns { mfa: 'setup' | 'code', mfa_token }
  const checkPassword = async (username, password) => (await api.post('/auth/login', { username, password })).data;

  const setUpMfa = async (mfaToken) => (await api.post('/auth/mfa/setup', { mfa_token: mfaToken })).data;

  // Step 2
  const checkCode = async (mfaToken, code) => {
    const { data } = await api.post('/auth/mfa/verify', { mfa_token: mfaToken, code });
    setAccessToken(data.access_token);
    setUser({ username: data.username, role: data.role });
  };

  const logout = async () => {
    try {
      await api.post('/auth/session/logout');
    } catch {
      // The server cannot be reached; the session ends by itself after an hour without use.
    }
    setAccessToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, checkPassword, setUpMfa, checkCode, logout, loading }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => useContext(AuthContext);
