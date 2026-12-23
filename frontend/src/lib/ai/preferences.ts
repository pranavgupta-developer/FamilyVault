/**
 * Opt-in toggle for optional on-device AI helpers (Phase 10).
 * Stores only a boolean UI preference; never stores encryption keys or external AI tokens.
 */

import { useCallback, useState } from "react";

const PREF_KEY = "familyvault_local_ai_enabled";

export function getLocalAiEnabled(): boolean {
  try {
    const raw = window.localStorage.getItem(PREF_KEY);
    return raw === null ? true : raw === "true";
  } catch {
    return true;
  }
}

export function setLocalAiEnabledStorage(enabled: boolean): void {
  try {
    window.localStorage.setItem(PREF_KEY, enabled ? "true" : "false");
  } catch {
    // Ignore storage quota or restricted test environments
  }
}

export function useLocalAiPreference(): {
  aiEnabled: boolean;
  setAiEnabled: (enabled: boolean) => void;
} {
  const [aiEnabled, setState] = useState<boolean>(() => getLocalAiEnabled());

  const setAiEnabled = useCallback((enabled: boolean) => {
    setLocalAiEnabledStorage(enabled);
    setState(enabled);
  }, []);

  return { aiEnabled, setAiEnabled };
}
