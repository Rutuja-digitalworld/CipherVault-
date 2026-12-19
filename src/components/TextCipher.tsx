import {
  AlertCircle,
  ArrowRight,
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  Lock,
  RefreshCw,
  ShieldCheck,
  Unlock,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  calculateEntropy,
  decryptText,
  downloadBlob,
  encryptText,
  formatDuration,
  generatePassphrase,
} from '../lib/crypto';
import { CipherMode, OperationStatus, OperationType } from '../types';

interface TextCipherProps {
  onLogOperation: (entry: {
    operation: OperationType;
    status: OperationStatus;
    fileName: string;
    sizeBytes: number;
    iterations?: number;
    sha256?: string;
    durationMs: number;
    note?: string;
  }) => void;
}

export function TextCipher({ onLogOperation }: TextCipherProps) {
  const [mode, setMode] = useState<CipherMode>(CipherMode.Encrypt);
  const [input, setInput] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [output, setOutput] = useState('');
  const [metaSummary, setMetaSummary] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [copied, setCopied] = useState(false);

  const entropy = useMemo(() => calculateEntropy(passphrase), [passphrase]);

  const switchMode = (nextMode: CipherMode) => {
    setMode(nextMode);
    setOutput('');
    setMetaSummary(null);
    setErrorMessage(null);
  };

  const handleRun = async () => {
    if (!input.trim() || !passphrase) return;
    setIsProcessing(true);
    setErrorMessage(null);
    setOutput('');
    setMetaSummary(null);
    const started = performance.now();

    try {
      if (mode === CipherMode.Encrypt) {
        const result = await encryptText(input, passphrase, 310000);
        setOutput(result.armored);
        setMetaSummary(
          `Sealed ${new TextEncoder().encode(input).byteLength} bytes into ${result.outputBytes} binary bytes in ${formatDuration(result.durationMs)}`
        );
        onLogOperation({
          operation: OperationType.TextEncrypt,
          status: OperationStatus.Success,
          fileName: 'Text snippet',
          sizeBytes: result.outputBytes,
          iterations: 310000,
          sha256: result.sha256,
          durationMs: result.durationMs,
        });
      } else {
        const result = await decryptText(input, passphrase);
        setOutput(result.plaintext);
        setMetaSummary(
          `Verified with ${result.iterations.toLocaleString()} PBKDF2 rounds in ${formatDuration(result.durationMs)}`
        );
        onLogOperation({
          operation: OperationType.TextDecrypt,
          status: OperationStatus.Success,
          fileName: 'Text snippet',
          sizeBytes: new TextEncoder().encode(result.plaintext).byteLength,
          iterations: result.iterations,
          durationMs: result.durationMs,
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to process text.';
      setErrorMessage(msg);
      onLogOperation({
        operation:
          mode === CipherMode.Encrypt ? OperationType.TextEncrypt : OperationType.TextDecrypt,
        status: OperationStatus.Failed,
        fileName: 'Text snippet',
        sizeBytes: new TextEncoder().encode(input).byteLength,
        durationMs: performance.now() - started,
        note: msg,
      });
    } finally {
      setIsProcessing(false);
    }
  };

  const handleCopyOutput = async () => {
    if (!output) return;
    try {
      await navigator.clipboard.writeText(output);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore
    }
  };

  const handleTestDecrypt = () => {
    if (!output.startsWith('CVLT1:')) return;
    const armored = output;
    setMode(CipherMode.Decrypt);
    setInput(armored);
    setOutput('');
    setMetaSummary(null);
    setErrorMessage(null);
  };

  return (
    <section className="mx-auto max-w-6xl px-5 pt-10 pb-14 sm:px-8 sm:pt-14">
      <div className="max-w-2xl">
        <p className="text-sm font-medium text-accent">Text cipher</p>
        <h1 className="mt-2 font-display text-[clamp(1.875rem,3vw,2.5rem)] leading-[1.15] font-bold tracking-tight text-ink">
          Protect sensitive notes and recovery codes
        </h1>
        <p className="mt-3 text-base leading-relaxed text-ink-secondary">
          Turn passwords, API tokens, or private messages into compact{' '}
          <span className="font-mono text-sm text-ink">CVLT1:</span> strings safe to store in a
          document or share separately from the passphrase.
        </p>
      </div>

      <div className="mt-8 overflow-hidden rounded-xl border border-line bg-surface">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line px-6 py-4">
          <div className="inline-flex items-center gap-1 rounded-lg bg-surface-muted p-1" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={mode === CipherMode.Encrypt}
              onClick={() => switchMode(CipherMode.Encrypt)}
              className={`inline-flex items-center gap-2 rounded-md px-4 py-2 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === CipherMode.Encrypt
                  ? 'bg-surface text-ink shadow-xs'
                  : 'text-ink-secondary hover:text-ink'
              }`}
            >
              <Lock className="h-4 w-4" />
              Encrypt text
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === CipherMode.Decrypt}
              onClick={() => switchMode(CipherMode.Decrypt)}
              className={`inline-flex items-center gap-2 rounded-md px-4 py-2 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === CipherMode.Decrypt
                  ? 'bg-surface text-ink shadow-xs'
                  : 'text-ink-secondary hover:text-ink'
              }`}
            >
              <Unlock className="h-4 w-4" />
              Decrypt text
            </button>
          </div>

          {mode === CipherMode.Encrypt && (
            <button
              type="button"
              onClick={() =>
                setInput(
                  'Backup recovery codes (Example)\n1. 4829-1054\n2. 7712-9083\n3. 3190-6447'
                )
              }
              className="text-xs font-medium text-accent hover:underline cursor-pointer"
            >
              Insert sample note
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 divide-y divide-line lg:grid-cols-2 lg:divide-x lg:divide-y-0">
          {/* Input side */}
          <div className="p-6 sm:p-8">
            <label htmlFor="text-cipher-input" className="text-sm font-medium text-ink">
              {mode === CipherMode.Encrypt ? 'Plaintext message' : 'Encrypted CVLT1 string'}
            </label>
            <textarea
              id="text-cipher-input"
              rows={7}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={
                mode === CipherMode.Encrypt
                  ? 'Paste a sensitive note, credential, or private snippet…'
                  : 'Paste a string beginning with CVLT1:…'
              }
              className={`mt-2 w-full resize-y rounded-md border border-line-strong bg-canvas/50 p-3.5 text-sm text-ink placeholder:text-ink-muted focus:border-accent ${
                mode === CipherMode.Decrypt ? 'font-mono text-xs' : ''
              }`}
            />

            <div className="mt-5">
              <div className="flex items-center justify-between">
                <label htmlFor="text-cipher-passphrase" className="text-sm font-medium text-ink">
                  Passphrase
                </label>
                {mode === CipherMode.Encrypt && (
                  <button
                    type="button"
                    onClick={() => {
                      setPassphrase(generatePassphrase('words'));
                      setShowPassphrase(true);
                    }}
                    className="text-xs font-medium text-accent hover:underline cursor-pointer"
                  >
                    Generate passphrase
                  </button>
                )}
              </div>
              <div className="relative mt-2">
                <input
                  id="text-cipher-passphrase"
                  type={showPassphrase ? 'text' : 'password'}
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Enter passphrase"
                  autoComplete="off"
                  className="w-full rounded-md border border-line-strong bg-surface px-3.5 py-2.5 pr-11 text-sm text-ink placeholder:text-ink-muted focus:border-accent"
                />
                <button
                  type="button"
                  onClick={() => setShowPassphrase((prev) => !prev)}
                  className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-ink-muted hover:text-ink cursor-pointer"
                  aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                >
                  {showPassphrase ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              {mode === CipherMode.Encrypt && passphrase && (
                <p className="mt-1.5 text-xs text-ink-muted">
                  Strength: <span className="font-medium text-ink-secondary">{entropy.label}</span>{' '}
                  · ~{entropy.bits} bits of entropy
                </p>
              )}
            </div>

            <button
              type="button"
              disabled={!input.trim() || !passphrase || isProcessing}
              onClick={handleRun}
              className="mt-6 inline-flex w-full items-center justify-center gap-2 rounded-md bg-accent px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-accent-hover disabled:cursor-not-allowed disabled:bg-line-strong disabled:text-ink-muted cursor-pointer"
            >
              {isProcessing ? (
                <>
                  <RefreshCw className="h-4 w-4 animate-spin" />
                  {mode === CipherMode.Encrypt ? 'Encrypting…' : 'Decrypting…'}
                </>
              ) : mode === CipherMode.Encrypt ? (
                'Encrypt text'
              ) : (
                'Decrypt text'
              )}
            </button>
          </div>

          {/* Output side */}
          <div className="flex flex-col bg-canvas/45 p-6 sm:p-8">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-medium text-ink">
                {mode === CipherMode.Encrypt ? 'Armored ciphertext' : 'Decrypted message'}
              </span>
              {output && (
                <div className="flex items-center gap-3 text-xs">
                  <button
                    type="button"
                    onClick={handleCopyOutput}
                    className="inline-flex items-center gap-1.5 font-medium text-accent hover:underline cursor-pointer"
                  >
                    {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      downloadBlob(
                        new Blob([output], { type: 'text/plain;charset=utf-8' }),
                        mode === CipherMode.Encrypt ? 'encrypted-note.txt' : 'decrypted-note.txt'
                      )
                    }
                    className="inline-flex items-center gap-1.5 font-medium text-ink-secondary hover:text-ink cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Save .txt
                  </button>
                </div>
              )}
            </div>

            {errorMessage ? (
              <div
                role="alert"
                className="mt-3 flex items-start gap-2.5 rounded-lg bg-red-50 px-4 py-3.5 text-sm text-red-900"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" />
                <span>{errorMessage}</span>
              </div>
            ) : output ? (
              <>
                <textarea
                  readOnly
                  rows={8}
                  value={output}
                  className={`mt-2 w-full flex-1 resize-none rounded-md border border-line bg-surface p-3.5 text-ink ${
                    mode === CipherMode.Encrypt ? 'font-mono text-xs break-all' : 'text-sm'
                  }`}
                />
                {metaSummary && (
                  <div className="mt-4 flex items-center gap-2 text-xs text-emerald-800">
                    <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-700" />
                    <span>{metaSummary}</span>
                  </div>
                )}
                {mode === CipherMode.Encrypt && (
                  <button
                    type="button"
                    onClick={handleTestDecrypt}
                    className="mt-4 inline-flex items-center gap-1.5 self-start text-xs font-medium text-accent hover:underline cursor-pointer"
                  >
                    Send to Decrypt tab to verify
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                )}
              </>
            ) : (
              <div className="mt-2 flex min-h-[210px] flex-1 items-center justify-center rounded-md border border-dashed border-line-strong bg-surface/60 px-6 text-center text-sm text-ink-muted">
                {mode === CipherMode.Encrypt
                  ? 'Your authenticated CVLT1 string will appear here.'
                  : 'Verified plaintext will appear here once the passphrase matches.'}
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
