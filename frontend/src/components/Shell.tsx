import { useState } from "react";
import { LogOut, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";

import { logout } from "../api/cyberhunter";
import { useAuthStore } from "../store/auth";

interface ShellProps {
  children: ReactNode;
}

export function Shell({ children }: ShellProps) {
  const user = useAuthStore((state) => state.user);
  const refreshToken = useAuthStore((state) => state.refreshToken);
  const clearSession = useAuthStore((state) => state.clearSession);
  const [isSigningOut, setIsSigningOut] = useState(false);

  async function signOut() {
    setIsSigningOut(true);
    try {
      if (refreshToken) {
        await logout(refreshToken);
      }
    } finally {
      clearSession();
      setIsSigningOut(false);
    }
  }

  return (
    <div className="cyber-app">
      <header className="cyber-header" role="banner">
        <div className="cyber-header-inner">
          <div className="cyber-brand">
            <div className="cyber-brand-emblem">
              <ShieldCheck size={22} aria-hidden="true" />
            </div>
            <div>
              <p className="cyber-brand-kicker">Evidence intelligence platform</p>
              <h1 className="cyber-brand-title">CYBERHUNTER</h1>
            </div>
          </div>
          <div className="cyber-header-actions">
            <div className="cyber-system-status" aria-label="Platform connection active">
              <span className="cyber-status-dot" aria-hidden="true" />
              <span>Secure session active</span>
            </div>
            {user ? (
              <div className="cyber-user">
                <p className="cyber-user-name">{user.full_name}</p>
                <p className="cyber-user-role">{user.role.replace("_", " ")}</p>
              </div>
            ) : null}
            <button
              type="button"
              onClick={signOut}
              disabled={isSigningOut}
              className="cyber-signout disabled:cursor-not-allowed disabled:opacity-50"
              title={isSigningOut ? "Signing out" : "Sign out"}
              aria-label="Sign out"
            >
              <LogOut size={18} aria-hidden="true" />
            </button>
          </div>
        </div>
      </header>
      <main className="cyber-main" aria-label="CYBERHUNTER console">
        {children}
      </main>
    </div>
  );
}
