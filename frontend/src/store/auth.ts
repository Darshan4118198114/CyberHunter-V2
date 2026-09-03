import { create } from "zustand";
import { createJSONStorage, persist } from "zustand/middleware";

import type { User } from "../types/cyberhunter";

interface AuthState {
  token: string | null;
  refreshToken: string | null;
  sessionId: string | null;
  user: User | null;
  setSession: (token: string, refreshToken: string, sessionId: string, user: User) => void;
  updateTokens: (token: string, refreshToken: string, sessionId: string) => void;
  setUser: (user: User) => void;
  clearSession: () => void;
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set) => ({
      token: null,
      refreshToken: null,
      sessionId: null,
      user: null,
      setSession: (token, refreshToken, sessionId, user) =>
        set({ token, refreshToken, sessionId, user }),
      updateTokens: (token, refreshToken, sessionId) =>
        set({ token, refreshToken, sessionId }),
      setUser: (user) => set({ user }),
      clearSession: () => set({ token: null, refreshToken: null, sessionId: null, user: null })
    }),
    {
      name: "cyberhunter-auth-v2",
      storage: createJSONStorage(() => sessionStorage)
    }
  )
);

// Remove tokens persisted by versions that used durable localStorage.
localStorage.removeItem("cyberhunter-auth");
