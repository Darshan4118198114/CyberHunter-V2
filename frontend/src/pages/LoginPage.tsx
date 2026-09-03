import { FormEvent, useState } from "react";
import { KeyRound, ShieldCheck, UserPlus } from "lucide-react";

import { errorMessage } from "../api/client";
import { login, register, requestPasswordReset } from "../api/cyberhunter";
import { useAuthStore } from "../store/auth";

export function LoginPage() {
  const setSession = useAuthStore((state) => state.setSession);
  const [email, setEmail] = useState("admin@cyberhunter.dev");
  const [password, setPassword] = useState("Cyberhunter!ChangeMe123");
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
      setNotice("Registration created. An administrator can elevate access when needed.");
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
    <div className="cyber-login">
      <section
        className="cyber-login-card"
        aria-labelledby="login-title"
      >
        <div className="cyber-login-brand">
          <div className="cyber-brand-emblem">
            <ShieldCheck size={24} aria-hidden="true" />
          </div>
          <div>
            <p className="cyber-brand-kicker">Secure analyst access</p>
            <h1 id="login-title" className="cyber-brand-title">CYBERHUNTER</h1>
          </div>
        </div>
        <form onSubmit={handleSubmit} className="cyber-login-panel space-y-4 p-5 md:col-start-1">
          <div className="mb-5">
            <p className="cyber-eyebrow">Authentication gateway</p>
            <h2 className="mt-1 text-lg font-semibold text-ink">Enter investigation console</h2>
            <p className="mt-2 text-sm leading-6 text-zinc-600">
              Sign in to access cases, evidence, detections, graph intelligence, and analyst tooling.
            </p>
          </div>
          <label className="block">
            <span className="text-sm font-medium text-zinc-700">Email</span>
            <input
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              className="mt-1 w-full rounded border border-line px-3 py-2 text-ink"
              autoComplete="email"
              required
            />
          </label>
          <label className="block">
            <span className="text-sm font-medium text-zinc-700">Password</span>
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className="mt-1 w-full rounded border border-line px-3 py-2 text-ink"
              autoComplete="current-password"
              required
            />
          </label>
          {error ? (
            <p className="rounded bg-red-50 px-3 py-2 text-sm text-alert" role="alert">
              {error}
            </p>
          ) : null}
          {notice ? (
            <p className="rounded bg-teal-50 px-3 py-2 text-sm text-teal-800" aria-live="polite">
              {notice}
            </p>
          ) : null}
          <button
            type="submit"
            disabled={isSubmitting}
            className="w-full rounded bg-signal px-4 py-2 font-semibold text-white hover:bg-teal-700 disabled:cursor-not-allowed disabled:opacity-70"
          >
            {isSubmitting ? "Signing in..." : "Sign in"}
          </button>
          <div className="flex items-center gap-2 pt-1 text-xs text-zinc-500">
            <span className="cyber-status-dot" aria-hidden="true" />
            <span>Encrypted local development session</span>
          </div>
        </form>
        <div className="cyber-login-divider space-y-4 md:col-start-2 md:row-span-2">
          <form onSubmit={handleRegister} className="cyber-login-panel p-5">
            <div className="mb-3 flex items-center gap-2">
              <UserPlus className="text-signal" size={18} aria-hidden="true" />
              <h2 className="font-semibold text-ink">Registration</h2>
            </div>
            <label className="mb-3 block">
              <span className="text-sm font-medium text-zinc-700">Full name</span>
              <input
                value={fullName}
                onChange={(event) => setFullName(event.target.value)}
                className="mt-1 w-full rounded border border-line px-3 py-2"
                required
              />
            </label>
            <label className="mb-3 block">
              <span className="text-sm font-medium text-zinc-700">Email</span>
              <input
                value={registrationEmail}
                onChange={(event) => setRegistrationEmail(event.target.value)}
                className="mt-1 w-full rounded border border-line px-3 py-2"
                type="email"
                required
              />
            </label>
            <label className="mb-4 block">
              <span className="text-sm font-medium text-zinc-700">Password</span>
              <input
                value={registrationPassword}
                onChange={(event) => setRegistrationPassword(event.target.value)}
                className="mt-1 w-full rounded border border-line px-3 py-2"
                type="password"
                minLength={12}
                required
              />
            </label>
            <button type="submit" className="w-full rounded bg-ink px-4 py-2 font-semibold text-white">
              Create viewer account
            </button>
          </form>
          <form onSubmit={handleReset} className="cyber-login-panel p-5">
            <div className="mb-3 flex items-center gap-2">
              <KeyRound className="text-signal" size={18} aria-hidden="true" />
              <h2 className="font-semibold text-ink">Password reset</h2>
            </div>
            <label className="mb-4 block">
              <span className="text-sm font-medium text-zinc-700">Account email</span>
              <input
                value={resetEmail}
                onChange={(event) => setResetEmail(event.target.value)}
                className="mt-1 w-full rounded border border-line px-3 py-2"
                type="email"
                required
              />
            </label>
            <button
              type="submit"
              className="w-full rounded border border-line bg-white px-4 py-2 font-semibold text-ink"
            >
              Request reset
            </button>
          </form>
        </div>
      </section>
    </div>
  );
}
