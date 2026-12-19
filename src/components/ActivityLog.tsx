import { Check, Copy, Search, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { formatBytes, formatDuration, shortHash } from '../lib/crypto';
import { type ActivityEntry, OperationStatus, OperationType } from '../types';

interface ActivityLogProps {
  entries: ActivityEntry[];
  onClear: () => void;
  onGoToVault: () => void;
}

type FilterKind = 'all' | 'encrypt' | 'decrypt' | 'verify' | 'failed';

const OPERATION_LABELS: Record<OperationType, string> = {
  [OperationType.FileEncrypt]: 'File encrypted',
  [OperationType.FileDecrypt]: 'File decrypted',
  [OperationType.TextEncrypt]: 'Text encrypted',
  [OperationType.TextDecrypt]: 'Text decrypted',
  [OperationType.Verify]: 'Checksum verified',
};

export function ActivityLog({ entries, onClear, onGoToVault }: ActivityLogProps) {
  const [filter, setFilter] = useState<FilterKind>('all');
  const [query, setQuery] = useState('');
  const [confirmClear, setConfirmClear] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((entry) => {
      if (filter === 'encrypt') {
        if (
          entry.operation !== OperationType.FileEncrypt &&
          entry.operation !== OperationType.TextEncrypt
        ) {
          return false;
        }
      } else if (filter === 'decrypt') {
        if (
          entry.operation !== OperationType.FileDecrypt &&
          entry.operation !== OperationType.TextDecrypt
        ) {
          return false;
        }
      } else if (filter === 'verify' && entry.operation !== OperationType.Verify) {
        return false;
      } else if (filter === 'failed' && entry.status !== OperationStatus.Failed) {
        return false;
      }

      if (!q) return true;
      return (
        entry.fileName.toLowerCase().includes(q) ||
        (entry.outputName?.toLowerCase().includes(q) ?? false) ||
        (entry.sha256?.toLowerCase().includes(q) ?? false) ||
        (entry.note?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [entries, filter, query]);

  const handleCopyHash = async (entry: ActivityEntry) => {
    if (!entry.sha256) return;
    try {
      await navigator.clipboard.writeText(entry.sha256);
      setCopiedId(entry.id);
      window.setTimeout(() => setCopiedId((prev) => (prev === entry.id ? null : prev)), 1800);
    } catch {
      // Ignore
    }
  };

  return (
    <section className="mx-auto max-w-6xl px-5 pt-10 pb-14 sm:px-8 sm:pt-14">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="max-w-2xl">
          <p className="text-sm font-medium text-accent">Local history</p>
          <h1 className="mt-2 font-display text-[clamp(1.875rem,3vw,2.5rem)] leading-[1.15] font-bold tracking-tight text-ink">
            Session activity log
          </h1>
          <p className="mt-3 text-base leading-relaxed text-ink-secondary">
            Saved locally in your browser. Only metadata (file name, size, timestamp, and SHA-256
            digest) is recorded — never passphrases or file contents.
          </p>
        </div>

        {entries.length > 0 && (
          <div className="flex items-center gap-2 shrink-0">
            {confirmClear ? (
              <>
                <button
                  type="button"
                  onClick={() => {
                    onClear();
                    setConfirmClear(false);
                  }}
                  className="rounded-md bg-red-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-red-800 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Confirm clear
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmClear(false)}
                  className="rounded-md border border-line px-3.5 py-2 text-xs font-medium text-ink-secondary hover:bg-surface-muted whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Cancel
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmClear(true)}
                className="inline-flex items-center gap-1.5 rounded-md border border-line bg-surface px-3.5 py-2 text-xs font-medium text-ink-secondary hover:text-ink whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Clear history
              </button>
            )}
          </div>
        )}
      </div>

      <div className="mt-8 overflow-hidden rounded-xl border border-line bg-surface">
        {/* Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line px-6 py-4">
          <div className="inline-flex flex-wrap items-center gap-1 rounded-lg bg-surface-muted p-1">
            {(
              [
                ['all', 'All'],
                ['encrypt', 'Encrypted'],
                ['decrypt', 'Decrypted'],
                ['verify', 'Verified'],
                ['failed', 'Failed'],
              ] as [FilterKind, string][]
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setFilter(key)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  filter === key
                    ? 'bg-surface text-ink shadow-xs'
                    : 'text-ink-secondary hover:text-ink'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-ink-muted" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search file name or hash…"
              className="w-full rounded-md border border-line-strong bg-surface py-1.5 pr-3 pl-9 text-sm text-ink placeholder:text-ink-muted focus:border-accent"
            />
          </div>
        </div>

        {/* Table / Empty state */}
        {entries.length === 0 ? (
          <div className="px-6 py-16 text-center">
            <p className="font-display text-base font-semibold text-ink">No operations recorded yet</p>
            <p className="mx-auto mt-1.5 max-w-sm text-sm text-ink-secondary">
              Encrypt or decrypt a file in the File Vault to see local verification records here.
            </p>
            <button
              type="button"
              onClick={onGoToVault}
              className="mt-5 inline-flex items-center rounded-md bg-accent px-4 py-2 text-sm font-medium text-white hover:bg-accent-hover cursor-pointer"
            >
              Open File Vault
            </button>
          </div>
        ) : filtered.length === 0 ? (
          <div className="px-6 py-12 text-center text-sm text-ink-muted">
            No matching entries for your current filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-line bg-canvas/60 text-xs font-medium text-ink-muted">
                  <th className="px-6 py-3">Timestamp</th>
                  <th className="px-4 py-3">Action</th>
                  <th className="px-4 py-3">Item</th>
                  <th className="px-4 py-3 text-right">Size</th>
                  <th className="px-4 py-3 text-right">Time</th>
                  <th className="px-4 py-3">SHA-256</th>
                  <th className="px-6 py-3">Result</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {filtered.map((entry) => (
                  <tr key={entry.id} className="hover:bg-canvas/50">
                    <td className="px-6 py-3 font-mono text-xs whitespace-nowrap text-ink-muted tabular-nums">
                      {new Date(entry.timestamp).toLocaleString([], {
                        month: 'short',
                        day: 'numeric',
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </td>
                    <td className="px-4 py-3 text-xs font-medium whitespace-nowrap text-ink">
                      {OPERATION_LABELS[entry.operation]}
                    </td>
                    <td className="max-w-[240px] px-4 py-3">
                      <p className="truncate font-medium text-ink">{entry.fileName}</p>
                      {entry.note && (
                        <p className="truncate text-xs text-ink-muted">{entry.note}</p>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs whitespace-nowrap text-ink-secondary tabular-nums">
                      {formatBytes(entry.sizeBytes)}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs whitespace-nowrap text-ink-secondary tabular-nums">
                      {formatDuration(entry.durationMs)}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs whitespace-nowrap text-ink-secondary">
                      {entry.sha256 ? (
                        <button
                          type="button"
                          onClick={() => handleCopyHash(entry)}
                          className="inline-flex items-center gap-1.5 hover:text-ink cursor-pointer"
                          title="Copy full SHA-256 digest"
                        >
                          <span>{shortHash(entry.sha256, 10)}</span>
                          {copiedId === entry.id ? (
                            <Check className="h-3 w-3 text-emerald-700" />
                          ) : (
                            <Copy className="h-3 w-3 text-ink-muted" />
                          )}
                        </button>
                      ) : (
                        <span className="text-ink-muted">—</span>
                      )}
                    </td>
                    <td className="px-6 py-3 text-xs font-medium whitespace-nowrap">
                      {entry.status === OperationStatus.Success ? (
                        <span className="text-emerald-700">Success</span>
                      ) : (
                        <span className="text-red-700">Failed</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
