import {
  AlertCircle,
  Check,
  Copy,
  FileCheck2,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import { useRef, useState } from 'react';
import { computeFileSha256, formatBytes } from '../lib/crypto';
import { OperationStatus, OperationType } from '../types';

interface IntegrityCheckerProps {
  onLogOperation: (entry: {
    operation: OperationType;
    status: OperationStatus;
    fileName: string;
    sizeBytes: number;
    sha256?: string;
    durationMs: number;
    note?: string;
  }) => void;
}

interface HashedFile {
  file: File;
  sha256: string;
  durationMs: number;
}

export function IntegrityChecker({ onLogOperation }: IntegrityCheckerProps) {
  const primaryInputRef = useRef<HTMLInputElement>(null);
  const secondaryInputRef = useRef<HTMLInputElement>(null);

  const [primary, setPrimary] = useState<HashedFile | null>(null);
  const [secondary, setSecondary] = useState<HashedFile | null>(null);
  const [expectedHash, setExpectedHash] = useState('');
  const [loadingSlot, setLoadingSlot] = useState<'primary' | 'secondary' | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const processFile = async (file: File, slot: 'primary' | 'secondary') => {
    setLoadingSlot(slot);
    const started = performance.now();
    try {
      const sha256 = await computeFileSha256(file);
      const durationMs = performance.now() - started;
      const result: HashedFile = { file, sha256, durationMs };
      if (slot === 'primary') {
        setPrimary(result);
        onLogOperation({
          operation: OperationType.Verify,
          status: OperationStatus.Success,
          fileName: file.name,
          sizeBytes: file.size,
          sha256,
          durationMs,
          note: 'Computed SHA-256 checksum',
        });
      } else {
        setSecondary(result);
      }
    } finally {
      setLoadingSlot(null);
    }
  };

  const normalizedExpected = expectedHash.trim().toLowerCase().replace(/\s+/g, '');
  const expectedMatch =
    primary && normalizedExpected.length > 0
      ? primary.sha256.toLowerCase() === normalizedExpected
      : null;

  const pairMatch =
    primary && secondary ? primary.sha256 === secondary.sha256 : null;

  const handleCopy = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(id);
      window.setTimeout(() => setCopied((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      // Ignore
    }
  };

  return (
    <section className="mx-auto max-w-6xl px-5 pt-10 pb-14 sm:px-8 sm:pt-14">
      <div className="max-w-2xl">
        <p className="text-sm font-medium text-accent">Integrity verification</p>
        <h1 className="mt-2 font-display text-[clamp(1.875rem,3vw,2.5rem)] leading-[1.15] font-bold tracking-tight text-ink">
          Verify SHA-256 file checksums
        </h1>
        <p className="mt-3 text-base leading-relaxed text-ink-secondary">
          Confirm a downloaded or decrypted file matches the original byte for byte without
          exposing the file contents.
        </p>
      </div>

      <div className="mt-8 overflow-hidden rounded-xl border border-line bg-surface">
        <div className="grid grid-cols-1 divide-y divide-line lg:grid-cols-2 lg:divide-x lg:divide-y-0">
          {/* Primary file */}
          <div className="p-6 sm:p-8">
            <h2 className="font-display text-base font-semibold text-ink">Primary file</h2>
            <p className="mt-1 text-sm text-ink-secondary">
              Select any file to generate its SHA-256 fingerprint locally.
            </p>

            <input
              ref={primaryInputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) processFile(file, 'primary');
              }}
            />

            {!primary ? (
              <button
                type="button"
                onClick={() => primaryInputRef.current?.click()}
                className="mt-5 flex w-full flex-col items-center justify-center rounded-lg border border-dashed border-line-strong bg-canvas/60 px-6 py-10 text-center transition-colors hover:border-accent/60 hover:bg-canvas cursor-pointer"
              >
                <Upload className="h-5 w-5 text-ink-secondary" />
                <span className="mt-3 text-sm font-medium text-ink">
                  {loadingSlot === 'primary' ? 'Computing SHA-256…' : 'Choose primary file'}
                </span>
              </button>
            ) : (
              <div className="mt-5 border-t border-line pt-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="truncate font-medium text-ink">{primary.file.name}</p>
                    <p className="mt-0.5 text-xs text-ink-muted tabular-nums">
                      {formatBytes(primary.file.size)} · Hashed in {Math.round(primary.durationMs)} ms
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setPrimary(null);
                      if (primaryInputRef.current) primaryInputRef.current.value = '';
                    }}
                    className="rounded-md p-1.5 text-ink-muted hover:bg-surface-muted hover:text-ink cursor-pointer"
                    aria-label="Clear primary file"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                <div className="mt-4">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-ink-muted">SHA-256 digest</span>
                    <button
                      type="button"
                      onClick={() => handleCopy('primary', primary.sha256)}
                      className="inline-flex items-center gap-1 font-medium text-accent hover:underline cursor-pointer"
                    >
                      {copied === 'primary' ? (
                        <Check className="h-3.5 w-3.5" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {copied === 'primary' ? 'Copied' : 'Copy digest'}
                    </button>
                  </div>
                  <p className="mt-1.5 break-all rounded-md bg-canvas px-3 py-2.5 font-mono text-xs text-ink">
                    {primary.sha256}
                  </p>
                </div>
              </div>
            )}

            {/* Compare against pasted expected checksum */}
            <div className="mt-6 border-t border-line pt-5">
              <label htmlFor="expected-sha" className="text-sm font-medium text-ink">
                Compare against expected SHA-256 (optional)
              </label>
              <input
                id="expected-sha"
                type="text"
                value={expectedHash}
                onChange={(e) => setExpectedHash(e.target.value)}
                placeholder="Paste 64-character hex checksum…"
                spellCheck={false}
                className="mt-2 w-full rounded-md border border-line-strong bg-surface px-3.5 py-2.5 font-mono text-xs text-ink placeholder:font-sans placeholder:text-ink-muted focus:border-accent"
              />
              {expectedMatch === true && (
                <div className="mt-3 flex items-center gap-2 rounded-md bg-emerald-50 px-3.5 py-2.5 text-sm font-medium text-emerald-800">
                  <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-700" />
                  <span>Checksum match confirmed</span>
                </div>
              )}
              {expectedMatch === false && (
                <div className="mt-3 flex items-center gap-2 rounded-md bg-red-50 px-3.5 py-2.5 text-sm font-medium text-red-800">
                  <AlertCircle className="h-4 w-4 shrink-0 text-red-700" />
                  <span>Checksum mismatch — file differs or was altered</span>
                </div>
              )}
            </div>
          </div>

          {/* Secondary file direct comparison */}
          <div className="bg-canvas/45 p-6 sm:p-8">
            <h2 className="font-display text-base font-semibold text-ink">
              Compare with a second file
            </h2>
            <p className="mt-1 text-sm text-ink-secondary">
              Verify an original file against its decrypted copy to confirm zero corruption.
            </p>

            <input
              ref={secondaryInputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) processFile(file, 'secondary');
              }}
            />

            {!secondary ? (
              <button
                type="button"
                onClick={() => secondaryInputRef.current?.click()}
                className="mt-5 flex w-full flex-col items-center justify-center rounded-lg border border-dashed border-line-strong bg-surface px-6 py-10 text-center transition-colors hover:border-accent/60 cursor-pointer"
              >
                <FileCheck2 className="h-5 w-5 text-ink-secondary" />
                <span className="mt-3 text-sm font-medium text-ink">
                  {loadingSlot === 'secondary' ? 'Computing SHA-256…' : 'Choose second file'}
                </span>
              </button>
            ) : (
              <div className="mt-5 border-t border-line pt-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="truncate font-medium text-ink">{secondary.file.name}</p>
                    <p className="mt-0.5 text-xs text-ink-muted tabular-nums">
                      {formatBytes(secondary.file.size)} · Hashed in {Math.round(secondary.durationMs)} ms
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setSecondary(null);
                      if (secondaryInputRef.current) secondaryInputRef.current.value = '';
                    }}
                    className="rounded-md p-1.5 text-ink-muted hover:bg-surface-muted hover:text-ink cursor-pointer"
                    aria-label="Clear second file"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                <div className="mt-4">
                  <span className="text-xs text-ink-muted">SHA-256 digest</span>
                  <p className="mt-1.5 break-all rounded-md bg-surface px-3 py-2.5 font-mono text-xs text-ink border border-line">
                    {secondary.sha256}
                  </p>
                </div>
              </div>
            )}

            {pairMatch === true && (
              <div className="mt-6 flex items-start gap-2.5 rounded-lg bg-emerald-50 px-4 py-3.5 text-sm text-emerald-900">
                <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-700" />
                <div>
                  <p className="font-semibold">Files are byte-for-byte identical</p>
                  <p className="mt-0.5 text-emerald-800">
                    Both files produce the exact same SHA-256 digest.
                  </p>
                </div>
              </div>
            )}

            {pairMatch === false && (
              <div className="mt-6 flex items-start gap-2.5 rounded-lg bg-red-50 px-4 py-3.5 text-sm text-red-900">
                <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-700" />
                <div>
                  <p className="font-semibold">Files do not match</p>
                  <p className="mt-0.5 text-red-800">
                    Their SHA-256 digests differ. One file may have been modified, corrupted, or
                    replaced.
                  </p>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
