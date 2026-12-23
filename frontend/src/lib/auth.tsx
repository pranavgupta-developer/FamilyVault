import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, createContext, useCallback, useContext, useRef, useState } from "react";
import { Navigate, useLocation } from "react-router-dom";

import { type UserProfile, fetchProfile, logoutUser } from "@/lib/api";
import { InMemoryKeyStore, type UnlockedVaultKey } from "@/lib/crypto/vault";

interface AuthContextValue {
  profile: UserProfile | null;
  isLoading: boolean;
  unlockedKey: UnlockedVaultKey | null;
  setUnlockedVaultKey: (key: UnlockedVaultKey) => void;
  lockVault: () => void;
  refreshAuth: () => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const keyStoreRef = useRef<InMemoryKeyStore>(new InMemoryKeyStore());
  const [unlockedKey, setUnlockedKeyState] = useState<UnlockedVaultKey | null>(null);

  const profileQuery = useQuery({
    queryKey: ["auth", "me"],
    queryFn: fetchProfile,
    retry: false,
    staleTime: 30_000,
  });

  const setUnlockedVaultKey = useCallback((key: UnlockedVaultKey) => {
    keyStoreRef.current.setUnlocked(key);
    setUnlockedKeyState(keyStoreRef.current.getUnlocked());
  }, []);

  const lockVault = useCallback(() => {
    keyStoreRef.current.lock();
    setUnlockedKeyState(null);
  }, []);

  const refreshAuth = useCallback(async () => {
    await queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
  }, [queryClient]);

  const logout = useCallback(async () => {
    lockVault();
    try {
      await logoutUser();
    } finally {
      queryClient.setQueryData(["auth", "me"], null);
      queryClient.clear();
    }
  }, [lockVault, queryClient]);

  return (
    <AuthContext.Provider
      value={{
        profile: profileQuery.isSuccess ? profileQuery.data : null,
        isLoading: profileQuery.isLoading,
        unlockedKey,
        setUnlockedVaultKey,
        lockVault,
        refreshAuth,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}

export function ProtectedRoute({ children }: { children: ReactNode }) {
  const { profile, isLoading } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return (
      <div className="py-12 text-center text-sm text-muted-foreground">
        Checking session...
      </div>
    );
  }

  if (!profile) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  }

  return <>{children}</>;
}

export function GuestOnlyRoute({ children }: { children: ReactNode }) {
  const { profile, isLoading } = useAuth();

  if (isLoading) {
    return (
      <div className="py-12 text-center text-sm text-muted-foreground">
        Checking session...
      </div>
    );
  }

  if (profile) {
    return <Navigate to="/dashboard" replace />;
  }

  return <>{children}</>;
}
