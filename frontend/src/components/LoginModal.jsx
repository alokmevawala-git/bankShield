import React, { useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { useAuth } from '../context/AuthContext';
import { Shield, Lock, User, AlertCircle } from 'lucide-react';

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
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-xl p-8 shadow-2xl">
        <div className="flex flex-col items-center mb-6">
          <div className="p-3 bg-sky-950 border border-sky-800 rounded-full mb-3">
            <Shield className="h-8 w-8 text-sky-400" />
          </div>
          <h1 className="text-2xl font-bold text-slate-100">BankShield SOC</h1>
          <p className="text-sm text-slate-400 mt-1">Cybersecurity Monitoring & Response</p>
        </div>

        {error && (
          <div className="mb-4 p-3 bg-rose-950/80 border border-rose-800 text-rose-300 text-xs rounded-lg flex items-center space-x-2">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {mfaToken ? (
          <form onSubmit={submitCode} className="space-y-4">
            {setup && (
              <div className="space-y-3 text-sm text-slate-300">
                <p>
                  First login: open an authenticator app on your phone (for example Google Authenticator, Microsoft Authenticator or Aegis),
                  choose "Scan a QR code" and point the phone at this one. Delete older BankShield entries of this account first.
                </p>
                {/* Drawn in the browser: the code holds the key, so no other server may see it. White with a margin, or phones cannot read it. */}
                <div className="flex justify-center">
                  <QRCodeSVG value={setup.uri} size={208} level="M" marginSize={4} title="QR code for the authenticator app" className="rounded-lg" data-testid="setup-qr" />
                </div>
                <p>Cannot scan it? Choose "Enter a setup key" and type this key:</p>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <div className="text-xs text-slate-500">Account</div>
                  <div className="font-mono text-slate-100">BankShield: {username}</div>
                  <div className="text-xs text-slate-500 mt-2">Key (type: time based)</div>
                  <div className="font-mono text-slate-100 break-words" data-testid="setup-key">{setup.secret.match(/.{4}/g).join(' ')}</div>
                </div>
                <p className="text-xs text-slate-500">
                  The code and the key are shown only now. On the phone itself you can also <a href={setup.uri} className="text-sky-400 underline">open it in the app</a>.
                </p>
              </div>
            )}
            <div>
              <label htmlFor="code" className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                Six-digit code from your app
              </label>
              <input
                id="code"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus
                maxLength={7}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-4 py-2.5 text-lg font-mono tracking-widest text-center text-slate-100 focus:outline-none focus:border-sky-500"
                required
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="w-full mt-2 bg-sky-600 hover:bg-sky-500 text-white font-medium py-2.5 rounded-lg text-sm transition shadow-lg shadow-sky-600/20 disabled:opacity-50"
            >
              {loading ? 'Checking...' : 'Sign In to Console'}
            </button>
            <button type="button" onClick={startAgain} className="w-full text-xs text-slate-400 hover:text-slate-200">
              Start again
            </button>
          </form>
        ) : (
          <>
            <form onSubmit={submitPassword} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">Username</label>
                <div className="relative">
                  <User className="h-4 w-4 absolute left-3 top-3 text-slate-500" />
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-10 pr-4 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
                    required
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">Password</label>
                <div className="relative">
                  <Lock className="h-4 w-4 absolute left-3 top-3 text-slate-500" />
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-10 pr-4 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
                    required
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full mt-2 bg-sky-600 hover:bg-sky-500 text-white font-medium py-2.5 rounded-lg text-sm transition shadow-lg shadow-sky-600/20 disabled:opacity-50"
              >
                {loading ? 'Checking...' : 'Continue'}
              </button>
            </form>

            <div className="mt-8 pt-6 border-t border-slate-800">
              <p className="text-xs text-slate-500 text-center mb-3">Quick Demo Role Login</p>
              <div className="grid grid-cols-3 gap-2">
                <button
                  onClick={() => handleSelectDemoUser('analyst', 'AnalystPass123!')}
                  className={`text-xs py-2 px-2 rounded border text-center transition ${
                    username === 'analyst'
                      ? 'border-sky-500 bg-sky-950/60 text-sky-300'
                      : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Analyst
                </button>
                <button
                  onClick={() => handleSelectDemoUser('manager', 'ManagerPass123!')}
                  className={`text-xs py-2 px-2 rounded border text-center transition ${
                    username === 'manager'
                      ? 'border-sky-500 bg-sky-950/60 text-sky-300'
                      : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Manager
                </button>
                <button
                  onClick={() => handleSelectDemoUser('admin', 'AdminPass123!')}
                  className={`text-xs py-2 px-2 rounded border text-center transition ${
                    username === 'admin'
                      ? 'border-sky-500 bg-sky-950/60 text-sky-300'
                      : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Admin
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
