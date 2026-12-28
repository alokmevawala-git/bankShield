import React, { useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { useAuth } from '../context/AuthContext';
import { AlertCircle } from 'lucide-react';
import { Brand } from './ui';

// For the demo only. backend/seed.py creates these accounts.
const DEMO = [['Analyst', 'analyst', 'AnalystPass123!'], ['Manager', 'manager', 'ManagerPass123!'], ['Admin', 'admin', 'AdminPass123!']];

export default function LoginModal() {
  const { checkPassword, setUpMfa, checkCode } = useAuth();
  const [username, setUsername] = useState('analyst');
  const [password, setPassword] = useState('AnalystPass123!');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [mfaToken, setMfaToken] = useState(''); // set after the password was accepted
  const [setup, setSetup] = useState(null); // only at the first login: { secret, uri }
  const [code, setCode] = useState('');

  const run = async (action) => {
    setError('');
    setLoading(true);
    try {
      await action();
    } catch (err) {
      const detail = err.response?.data?.detail;
      const wait = err.response?.headers?.['retry-after'];
      setError(typeof detail === 'string' ? detail + (wait ? ` (${Math.ceil(wait / 60)} min)` : '') : 'The login failed. Is the server running?');
    } finally {
      setLoading(false);
    }
  };

  const submitPassword = (e) => {
    e.preventDefault();
    run(async () => {
      const step = await checkPassword(username, password);
      setSetup(step.mfa === 'setup' ? await setUpMfa(step.mfa_token) : null);
      setCode('');
      setMfaToken(step.mfa_token);
    });
  };

  const submitCode = (e) => {
    e.preventDefault();
    const digits = code.replace(/\s/g, '');
    if (!/^[0-9]{6}$/.test(digits)) {
      setError('The code has six digits');
      return;
    }
    run(() => checkCode(mfaToken, digits));
  };

  const startAgain = () => {
    setMfaToken('');
    setSetup(null);
    setError('');
  };

  const handleSelectDemoUser = (user, pass) => {
    setUsername(user);
    setPassword(pass);
    setError('');
  };

  return (
    <main className="min-h-screen flex items-center justify-center p-4">
      <div className="card w-full max-w-md overflow-hidden">
        <div className="bg-rail px-6 py-5 sm:px-8"><Brand /></div>
        <div className="p-6 sm:p-8">
          <h1 className="text-xl font-semibold mb-1">{mfaToken ? 'Confirm it is you' : 'Sign in'}</h1>
          <p className="text-muted mb-6">{mfaToken ? `Second step for ${username}` : 'You need your password and the code from your phone.'}</p>

          {error && (
            <div role="alert" className="notice notice-danger mb-4 flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          {mfaToken ? (
            <form onSubmit={submitCode} className="space-y-4">
              {setup && (
                <div className="space-y-3 text-soft">
                  <p>
                    First login: open an authenticator app on your phone (for example Google Authenticator, Microsoft Authenticator or Aegis),
                    choose "Scan a QR code" and point the phone at this one. Delete older BankShield entries of this account first.
                  </p>
                  {/* Drawn in the browser: the code holds the key, so no other server may see it. White with a margin, or phones cannot read it. */}
                  <div className="flex justify-center">
                    <QRCodeSVG value={setup.uri} size={208} level="M" marginSize={4} title="QR code for the authenticator app" className="rounded-lg border border-line" data-testid="setup-qr" />
                  </div>
                  <p>Cannot scan it? Choose "Enter a setup key" and type this key:</p>
                  <dl className="rounded-lg bg-well p-3">
                    <dt className="text-xs text-muted">Account</dt>
                    <dd className="font-mono text-ink">BankShield: {username}</dd>
                    <dt className="text-xs text-muted mt-2">Key (type: time based)</dt>
                    <dd className="font-mono text-ink break-words" data-testid="setup-key">{setup.secret.match(/.{4}/g).join(' ')}</dd>
                  </dl>
                  <p className="text-muted">
                    The code and the key are shown only now. On the phone itself you can also <a href={setup.uri} className="text-brand underline underline-offset-2">open it in the app</a>.
                  </p>
                </div>
              )}
              <div>
                <label htmlFor="code" className="block font-medium mb-1.5">Six-digit code from your app</label>
                <input id="code" type="text" inputMode="numeric" autoComplete="one-time-code" autoFocus maxLength={7} value={code}
                  onChange={(e) => setCode(e.target.value)} className="field min-h-11 text-lg font-mono tracking-widest text-center" required />
              </div>
              <button type="submit" disabled={loading} className="btn btn-primary w-full min-h-11">{loading ? 'Checking...' : 'Sign in'}</button>
              <button type="button" onClick={startAgain} className="w-full min-h-10 text-muted hover:text-ink">Start again</button>
            </form>
          ) : (
            <>
              <form onSubmit={submitPassword} className="space-y-4">
                <div>
                  <label htmlFor="username" className="block font-medium mb-1.5">User name</label>
                  <input id="username" type="text" value={username} onChange={(e) => setUsername(e.target.value)} className="field min-h-11" required />
                </div>
                <div>
                  <label htmlFor="password" className="block font-medium mb-1.5">Password</label>
                  <input id="password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} className="field min-h-11" required />
                </div>
                <button type="submit" disabled={loading} className="btn btn-primary w-full min-h-11">{loading ? 'Checking...' : 'Continue'}</button>
              </form>

              <div className="mt-6 pt-5 border-t border-line">
                <p className="text-muted mb-2">Demo accounts</p>
                <div className="grid grid-cols-3 gap-2">
                  {DEMO.map(([label, name, pass]) => (
                    <button key={name} type="button" aria-pressed={username === name} onClick={() => handleSelectDemoUser(name, pass)}
                      className={`btn ${username === name ? 'border-brand bg-brand-tint text-brand-dark' : ''}`}>{label}</button>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </main>
  );
}
