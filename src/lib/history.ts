import type { ActivityEntry } from '../types';

const STORAGE_KEY = 'ciphervault_activity_log_v1';
const MAX_ENTRIES = 100;

/**
 * Persists strictly non-sensitive metadata about local operations.
 * Never stores passphrases, keyfiles, raw plaintext, or file contents.
 */
export function loadActivityLog(): ActivityEntry[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed as ActivityEntry[];
  } catch {
    return [];
  }
}

export function saveActivityLog(entries: ActivityEntry[]): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(entries.slice(0, MAX_ENTRIES)));
  } catch {
    // Ignore storage quota errors in private browsing modes
  }
}

export function appendActivityEntry(
  current: ActivityEntry[],
  entry: Omit<ActivityEntry, 'id' | 'timestamp'>
): ActivityEntry[] {
  const newEntry: ActivityEntry = {
    ...entry,
    id: crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`,
    timestamp: new Date().toISOString(),
  };
  const next = [newEntry, ...current].slice(0, MAX_ENTRIES);
  saveActivityLog(next);
  return next;
}

export function clearActivityLog(): void {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore
  }
}
