import { FormEvent, useState } from "react";
import { KeyRound, ShieldAlert, UserPlus } from "lucide-react";

import { errorMessage } from "../api/client";
import { login, register, requestPasswordReset } from "../api/cyberhunter";
import { useAuthStore } from "../store/auth";

export function LoginPage() {
  const setSession = useAuthStore((state) => state.setSession);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [registrationEmail, setRegistrationEmail] = useState("");
  const [registrationPassword, setRegistrationPassword] = useState("");
  const [resetEmail, setResetEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setIsSubmitting(true);
    setError(null);
    try {
      const session = await login({ email, password });
      setSession(session.token, session.refreshToken, session.sessionId, session.user);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setIsSubmitting(false);
    }
  }

  async function handleRegister(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await register({
        email: registrationEmail,
        full_name: fullName,
        password: registrationPassword
      });
      setNotice("Account registered with viewer privileges. An administrator can assign SOC roles.");
      setRegistrationEmail("");
      setRegistrationPassword("");
      setFullName("");
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function handleReset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const response = await requestPasswordReset(resetEmail);
      setNotice(response.reset_token ? `${response.message} Token: ${response.reset_token}` : response.message);
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <div className="soc-login">
      <section className="soc-login-grid" aria-labelledby="login-title">
        <div className="space-y-4">
          <div className="flex items-center gap-3 border-b border-line pb-4">
            <div className="flex h-10 w-10 items-center justify-center rounded border border-blue-500/40 bg-blue-950/50 text-cyan-400">
              <ShieldAlert size={20} aria-hidden="true" />
            </div>
            <div>
              <p className="text-[10px] font-bold uppercase tracking-[0.18em] text-cyan-400">
                Security Operations Console
              </p>
              <h1 id="login-title" className="text-lg font-bold tracking-wider text-slate-100">
                CYBERHUNTER
              </h1>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4 rounded border border-line bg-panel p-5">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Analyst Sign In</h2>
              <p className="mt-1 text-xs text-slate-400">
                Authenticate to access live attack telemetry, threat hunting, attribution, and defensive response.
              </p>
            </div>
            <label className="block">
              <span className="text-xs font-medium text-slate-300">Email</span>
              <input
                type="email"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="analyst@cyberhunter.dev"
                className="mt-1 w-full rounded border border-line px-3 py-2 text-sm"
                autoComplete="email"
                required
              />
            </label>
            <label className="block">
              <span className="text-xs font-medium text-slate-300">Password</span>
              <input
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder="Enter password"
                className="mt-1 w-full rounded border border-line px-3 py-2 text-sm"
                autoComplete="current-password"
                required
              />
            </label>
            {error ? (
              <p className="rounded border border-red-700/60 bg-red-950/60 px-3 py-2 text-xs text-red-300" role="alert">
                {error}
              </p>
            ) : null}
            {notice ? (
              <p className="rounded border border-cyan-700/60 bg-cyan-950/50 px-3 py-2 text-xs text-cyan-200" aria-live="polite">
                {notice}
              </p>
            ) : null}
            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full rounded bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-60"
            >
              {isSubmitting ? "Authenticating..." : "Sign In"}
            </button>
          </form>
        </div>

        <div className="space-y-4">
          <form onSubmit={handleRegister} className="rounded border border-line bg-panel p-5">
            <div className="mb-3 flex items-center gap-2">
              <UserPlus className="text-cyan-400" size={16} aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-100">Request Viewer Access</h2>
            </div>
            <label className="mb-3 block">
              <span className="text-xs font-medium text-slate-300">Full name</span>
              <input
                value={fullName}
                onChange={(event) => setFullName(event.target.value)}
                className="mt-1 w-full rounded border border-line px-3 py-1.5 text-sm"
                required
              />
            </label>
            <label className="mb-3 block">
              <span className="text-xs font-medium text-slate-300">Email</span>
              <input
                value={registrationEmail}
                onChange={(event) => setRegistrationEmail(event.target.value)}
                className="mt-1 w-full rounded border border-line px-3 py-1.5 text-sm"
                type="email"
                required
              />
            </label>
            <label className="mb-4 block">
              <span className="text-xs font-medium text-slate-300">Password (min 12 chars)</span>
              <input
                value={registrationPassword}
                onChange={(event) => setRegistrationPassword(event.target.value)}
                className="mt-1 w-full rounded border border-line px-3 py-1.5 text-sm"
                type="password"
                minLength={12}
                required
              />
            </label>
            <button type="submit" className="w-full rounded border border-line bg-surface-alt px-4 py-2 text-xs font-semibold text-slate-100 hover:border-cyan-500/50">
              Create Viewer Account
            </button>
          </form>

          <form onSubmit={handleReset} className="rounded border border-line bg-panel p-5">
            <div className="mb-3 flex items-center gap-2">
              <KeyRound className="text-cyan-400" size={16} aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-100">Password Reset</h2>
            </div>
            <label className="mb-3 block">
              <span className="text-xs font-medium text-slate-300">Account email</span>
              <input
                value={resetEmail}
                onChange={(event) => setResetEmail(event.target.value)}
                className="mt-1 w-full rounded border border-line px-3 py-1.5 text-sm"
                type="email"
                required
              />
            </label>
            <button
              type="submit"
              className="w-full rounded border border-line bg-surface px-4 py-2 text-xs font-semibold text-slate-200 hover:border-blue-500/50"
            >
              Request Reset Token
            </button>
          </form>
        </div>
      </section>
    </div>
  );
}
