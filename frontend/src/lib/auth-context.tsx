import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  AuthenticatedUser,
  TokenResponse,
  apiFetch,
  clearStoredTokens,
  getStoredTokens,
  setStoredTokens,
} from "./api";

interface AuthContextValue {
  user: AuthenticatedUser | null;
  loading: boolean;
  login: (email: string, password: string, mfaCode?: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<void>;
  hasPermission: (code: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthenticatedUser | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshProfile = useCallback(async () => {
    const { accessToken } = getStoredTokens();
    if (!accessToken) {
      setUser(null);
      setLoading(false);
      return;
    }
    try {
      const me = await apiFetch<AuthenticatedUser>("/auth/me");
      setUser(me);
    } catch {
      clearStoredTokens();
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshProfile();
  }, [refreshProfile]);

  const login = async (email: string, password: string, mfaCode?: string) => {
    const payload: Record<string, string> = { email, password };
    if (mfaCode && mfaCode.trim()) {
      payload.mfa_code = mfaCode.trim();
    }
    const data = await apiFetch<TokenResponse>(
      "/auth/login",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      false
    );
    setStoredTokens(data.access_token, data.refresh_token);
    const me = await apiFetch<AuthenticatedUser>("/auth/me");
    setUser(me);
  };

  const logout = async () => {
    try {
      await apiFetch("/auth/logout", { method: "POST" });
    } catch {
      // ignore logout error if token already expired
    } finally {
      clearStoredTokens();
      setUser(null);
    }
  };

  const hasPermission = (code: string) => {
    if (!user) return false;
    if (user.role === "super_admin") return true;
    return user.permissions.includes(code);
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, logout, refreshProfile, hasPermission }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
