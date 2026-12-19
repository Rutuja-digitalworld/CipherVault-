import {
  AlertCircle,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileKey2,
  FileLock2,
  FileText,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  Unlock,
  Upload,
  X,
} from 'lucide-react';
import { type DragEvent, useEffect, useMemo, useRef, useState } from 'react';
import {
  calculateEntropy,
  createSampleSensitiveFile,
  decryptFile,
  downloadBlob,
  encryptFile,
  formatBytes,
  formatDuration,
  generatePassphrase,
  inspectEncryptedFile,
  shortHash,
} from '../lib/crypto';
import {
  CipherMode,
  type ContainerInspection,
  type DecryptionResult,
  type EncryptionResult,
  type KdfIterations,
  OperationStatus,
  OperationType,
} from '../types';

interface FileVaultProps {
  mode: CipherMode;
  onModeChange: (mode: CipherMode) => void;
  onLogOperation: (entry: {
    operation: OperationType;
    status: OperationStatus;
    fileName: string;
    outputName?: string;
    sizeBytes: number;
    iterations?: number;
    sha256?: string;
    durationMs: number;
    note?: string;
    usedKeyfile?: boolean;
  }) => void;
  onOpenIntegrity: () => void;
}

const KDF_OPTIONS: { value: KdfIterations; label: string; detail: string }[] = [
  { value: 100000, label: '100,000 rounds', detail: 'Fast for large files' },
  { value: 310000, label: '310,000 rounds', detail: 'Recommended default' },
  { value: 600000, label: '600,000 rounds', detail: 'Strongest key stretching' },
];

export function FileVault({
  mode,
  onModeChange,
  onLogOperation,
  onOpenIntegrity,
}: FileVaultProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const keyfileInputRef = useRef<HTMLInputElement>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [keyfile, setKeyfile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [iterations, setIterations] = useState<KdfIterations>(310000);
  const [memo, setMemo] = useState('');
  const [showAdvanced, setShowAdvanced] = useState(false);

  const [inspection, setInspection] = useState<ContainerInspection | null>(null);
  const [isInspecting, setIsInspecting] = useState(false);

  const [isProcessing, setIsProcessing] = useState(false);
  const [stageLabel, setStageLabel] = useState('');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [encryptResult, setEncryptResult] = useState<EncryptionResult | null>(null);
  const [decryptResult, setDecryptResult] = useState<DecryptionResult | null>(null);

  const [copiedField, setCopiedField] = useState<string | null>(null);

  const entropy = useMemo(() => calculateEntropy(passphrase), [passphrase]);

  useEffect(() => {
    setErrorMessage(null);
    setEncryptResult(null);
    setDecryptResult(null);
  }, [mode]);

  useEffect(() => {
    let cancelled = false;
    if (mode !== CipherMode.Decrypt || !selectedFile) {
      setInspection(null);
      setIsInspecting(false);
      return;
    }

    setIsInspecting(true);
    inspectEncryptedFile(selectedFile)
      .then((result) => {
        if (!cancelled) setInspection(result);
      })
      .catch(() => {
        if (!cancelled) {
          setInspection({
            isValidContainer: false,
            magic: '',
            version: 0,
            iterations: 0,
            saltHex: '',
            ivHex: '',
            headerBytes: 37,
            payloadBytes: 0,
            totalBytes: selectedFile.size,
            error: 'Could not read file header bytes.',
          });
        }
      })
      .finally(() => {
        if (!cancelled) setIsInspecting(false);
      });

    return () => {
      cancelled = true;
    };
  }, [mode, selectedFile]);

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(key);
      window.setTimeout(() => {
        setCopiedField((prev) => (prev === key ? null : prev));
      }, 1800);
    } catch {
      // Clipboard API may be blocked in restricted contexts
    }
  };

  const handleFileChosen = (file: File | null) => {
    if (!file) return;
    setSelectedFile(file);
    setErrorMessage(null);
    setEncryptResult(null);
    setDecryptResult(null);
    if (file.name.toLowerCase().endsWith('.cvlt') && mode === CipherMode.Encrypt) {
      onModeChange(CipherMode.Decrypt);
    }
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
    const dropped = event.dataTransfer.files?.[0];
    if (dropped) {
      handleFileChosen(dropped);
    }
  };

  const handleGenerate = async (style: 'words' | 'random') => {
    const generated = generatePassphrase(style);
    setPassphrase(generated);
    setConfirmPassphrase(generated);
    setShowPassphrase(true);
    await copyText('passphrase', generated);
  };

  const handleReset = () => {
    setSelectedFile(null);
    setEncryptResult(null);
    setDecryptResult(null);
    setErrorMessage(null);
    setInspection(null);
    setStageLabel('');
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleTestDecryptRoundTrip = () => {
    if (!encryptResult) return;
    const containerFile = new File([encryptResult.blob], encryptResult.outputFileName, {
      type: 'application/octet-stream',
    });
    setEncryptResult(null);
    setDecryptResult(null);
    setErrorMessage(null);
    onModeChange(CipherMode.Decrypt);
    setSelectedFile(containerFile);
  };

  const canSubmit = (() => {
    if (!selectedFile || !passphrase || isProcessing) return false;
    if (mode === CipherMode.Encrypt) {
      return passphrase === confirmPassphrase;
    }
    if (inspection && !inspection.isValidContainer) return false;
    return true;
  })();

  const handleSubmit = async () => {
    if (!selectedFile || !passphrase) return;
    setErrorMessage(null);
    setEncryptResult(null);
    setDecryptResult(null);

    if (mode === CipherMode.Encrypt && passphrase !== confirmPassphrase) {
      setErrorMessage('Passphrases do not match. Confirm the exact same passphrase to continue.');
      return;
    }

    setIsProcessing(true);
    const started = performance.now();

    try {
      if (mode === CipherMode.Encrypt) {
        const result = await encryptFile({
          file: selectedFile,
          passphrase,
          iterations,
          memo,
          keyfile,
          onStage: setStageLabel,
        });
        setEncryptResult(result);
        onLogOperation({
          operation: OperationType.FileEncrypt,
          status: OperationStatus.Success,
          fileName: result.originalName,
          outputName: result.outputFileName,
          sizeBytes: result.encryptedSize,
          iterations: result.iterations,
          sha256: result.outputSha256,
          durationMs: result.durationMs,
          note: result.memo,
          usedKeyfile: result.usedKeyfile,
        });
      } else {
        const result = await decryptFile({
          file: selectedFile,
          passphrase,
          keyfile,
          onStage: setStageLabel,
        });
        setDecryptResult(result);
        onLogOperation({
          operation: OperationType.FileDecrypt,
          status: OperationStatus.Success,
          fileName: selectedFile.name,
          outputName: result.outputFileName,
          sizeBytes: result.originalSize,
          iterations: result.iterations,
          sha256: result.outputSha256,
          durationMs: result.durationMs,
          note: result.memo,
          usedKeyfile: result.usedKeyfile,
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'An unexpected cryptographic error occurred.';
      setErrorMessage(msg);
      onLogOperation({
        operation:
          mode === CipherMode.Encrypt ? OperationType.FileEncrypt : OperationType.FileDecrypt,
        status: OperationStatus.Failed,
        fileName: selectedFile.name,
        sizeBytes: selectedFile.size,
        iterations: mode === CipherMode.Encrypt ? iterations : inspection?.iterations,
        durationMs: performance.now() - started,
        note: msg,
        usedKeyfile: Boolean(keyfile),
      });
    } finally {
      setIsProcessing(false);
      setStageLabel('');
    }
  };

  const entropyColorClass =
    entropy.score === 0
      ? 'bg-line'
      : entropy.score === 1
      ? 'bg-red-600'
      : entropy.score === 2
      ? 'bg-amber-500'
      : entropy.score === 3
      ? 'bg-emerald-600'
      : 'bg-accent';

  return (
    <section className="mx-auto max-w-6xl px-5 pt-10 pb-14 sm:px-8 sm:pt-14">
      {/* Editorial Header */}
      <div className="max-w-3xl">
        <p className="text-sm font-medium text-accent">Data protection</p>
        <h1 className="mt-2 font-display text-[clamp(2rem,3.4vw,2.75rem)] leading-[1.12] font-bold tracking-tight text-ink">
          Encrypt and decrypt sensitive files locally
        </h1>
        <p className="mt-3 max-w-2xl text-base leading-relaxed text-ink-secondary">
          Prevent unauthorized access to confidential documents, financial records, and backups.
          Files are sealed directly inside your browser with authenticated encryption — nothing is
          ever uploaded.
        </p>
        <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-muted">
          <span>AES-256-GCM</span>
          <span aria-hidden="true">·</span>
          <span>PBKDF2-SHA256</span>
          <span aria-hidden="true">·</span>
          <span>Sealed filename metadata</span>
          <span aria-hidden="true">·</span>
          <span>Zero server storage</span>
        </div>
      </div>

      {/* Main Single-Elevation Workbench */}
      <div className="mt-8 overflow-hidden rounded-xl border border-line bg-surface">
        {/* Top segmented mode toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line px-6 py-4">
          <div
            className="inline-flex items-center gap-1 rounded-lg bg-surface-muted p-1"
            role="tablist"
            aria-label="Encryption mode"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === CipherMode.Encrypt}
              onClick={() => onModeChange(CipherMode.Encrypt)}
              className={`inline-flex items-center gap-2 rounded-md px-4 py-2 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === CipherMode.Encrypt
                  ? 'bg-surface text-ink shadow-xs'
                  : 'text-ink-secondary hover:text-ink'
              }`}
            >
              <Lock className="h-4 w-4" />
              Encrypt file
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === CipherMode.Decrypt}
              onClick={() => onModeChange(CipherMode.Decrypt)}
              className={`inline-flex items-center gap-2 rounded-md px-4 py-2 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === CipherMode.Decrypt
                  ? 'bg-surface text-ink shadow-xs'
                  : 'text-ink-secondary hover:text-ink'
              }`}
            >
              <Unlock className="h-4 w-4" />
              Decrypt file
            </button>
          </div>

          <div className="flex items-center gap-4 text-xs text-ink-muted">
            {mode === CipherMode.Encrypt ? (
              <button
                type="button"
                onClick={() => handleFileChosen(createSampleSensitiveFile())}
                className="font-medium text-accent underline-offset-4 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                Load sample file
              </button>
            ) : (
              <button
                type="button"
                onClick={onOpenIntegrity}
                className="font-medium text-accent underline-offset-4 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                Verify file checksum
              </button>
            )}
          </div>
        </div>

        {/* 2-Column Split Grid */}
        <div className="grid grid-cols-1 divide-y divide-line lg:grid-cols-12 lg:divide-x lg:divide-y-0">
          {/* Left Column: File Selection, Container Inspector & Results */}
          <div className="p-6 sm:p-8 lg:col-span-7">
            <input
              ref={fileInputRef}
              type="file"
              accept={mode === CipherMode.Decrypt ? '.cvlt,application/octet-stream,*/*' : '*/*'}
              className="hidden"
              onChange={(event) => handleFileChosen(event.target.files?.[0] || null)}
            />

            {!selectedFile ? (
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleDrop}
                onClick={() => fileInputRef.current?.click()}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    fileInputRef.current?.click();
                  }
                }}
                role="button"
                tabIndex={0}
                className={`flex min-h-[260px] flex-col items-center justify-center rounded-lg border border-dashed px-6 py-12 text-center transition-colors cursor-pointer ${
                  isDragging
                    ? 'border-accent bg-accent-soft'
                    : 'border-line-strong bg-canvas/60 hover:border-accent/60 hover:bg-canvas'
                }`}
              >
                <div className="flex h-12 w-12 items-center justify-center rounded-lg bg-surface text-ink-secondary">
                  <Upload className="h-5 w-5" />
                </div>
                <p className="mt-4 font-display text-base font-semibold text-ink">
                  {mode === CipherMode.Encrypt
                    ? 'Drop a file here to encrypt'
                    : 'Drop a .cvlt container to decrypt'}
                </p>
                <p className="mt-1.5 max-w-sm text-sm text-ink-secondary">
                  {mode === CipherMode.Encrypt
                    ? 'Works with PDFs, spreadsheets, images, archives, or source code. Original filename stays hidden inside the ciphertext.'
                    : 'The unencrypted header will be inspected immediately so you can confirm the format and iteration count.'}
                </p>
                <span className="mt-5 inline-flex items-center rounded-md border border-line bg-surface px-4 py-2 text-sm font-medium text-ink">
                  Choose file from device
                </span>
              </div>
            ) : (
              <div>
                <div className="flex items-start justify-between gap-4 pb-5 border-b border-line">
                  <div className="flex min-w-0 items-start gap-3.5">
                    <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg bg-surface-muted text-ink">
                      {mode === CipherMode.Encrypt ? (
                        <FileText className="h-5 w-5" />
                      ) : (
                        <FileLock2 className="h-5 w-5" />
                      )}
                    </div>
                    <div className="min-w-0">
                      <p className="truncate font-display text-base font-semibold text-ink">
                        {selectedFile.name}
                      </p>
                      <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-xs text-ink-muted tabular-nums">
                        <span>{formatBytes(selectedFile.size)}</span>
                        <span aria-hidden="true">·</span>
                        <span>{selectedFile.type || 'Binary stream'}</span>
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="rounded-md px-3 py-1.5 text-xs font-medium text-ink-secondary hover:bg-surface-muted hover:text-ink cursor-pointer"
                    >
                      Replace
                    </button>
                    <button
                      type="button"
                      onClick={handleReset}
                      className="inline-flex h-8 w-8 items-center justify-center rounded-md text-ink-muted hover:bg-surface-muted hover:text-ink cursor-pointer"
                      aria-label="Remove selected file"
                    >
                      <X className="h-4 w-4" />
                    </button>
                  </div>
                </div>

                {/* Live Container Header Inspector in Decrypt Mode */}
                {mode === CipherMode.Decrypt && (
                  <div className="mt-5">
                    <h3 className="text-xs font-semibold text-ink-secondary">
                      Container header inspection
                    </h3>
                    {isInspecting ? (
                      <p className="mt-2 text-sm text-ink-muted">Reading file header…</p>
                    ) : inspection ? (
                      inspection.isValidContainer ? (
                        <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-3 border-t border-line pt-3 text-sm sm:grid-cols-3">
                          <div>
                            <dt className="text-xs text-ink-muted">Format</dt>
                            <dd className="mt-0.5 font-mono text-xs font-medium text-ink">
                              {inspection.magic} v{inspection.version}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-xs text-ink-muted">Cipher</dt>
                            <dd className="mt-0.5 font-mono text-xs font-medium text-ink">
                              AES-256-GCM
                            </dd>
                          </div>
                          <div>
                            <dt className="text-xs text-ink-muted">PBKDF2 rounds</dt>
                            <dd className="mt-0.5 font-mono text-xs font-medium text-ink tabular-nums">
                              {inspection.iterations.toLocaleString()}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-xs text-ink-muted">Salt (16 bytes)</dt>
                            <dd className="mt-0.5 truncate font-mono text-xs text-ink-secondary">
                              {inspection.saltHex.slice(0, 16)}…
                            </dd>
                          </div>
                          <div>
                            <dt className="text-xs text-ink-muted">IV (12 bytes)</dt>
                            <dd className="mt-0.5 truncate font-mono text-xs text-ink-secondary">
                              {inspection.ivHex}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-xs text-ink-muted">Ciphertext</dt>
                            <dd className="mt-0.5 font-mono text-xs text-ink-secondary tabular-nums">
                              {formatBytes(inspection.payloadBytes)}
                            </dd>
                          </div>
                        </dl>
                      ) : (
                        <div className="mt-3 rounded-lg bg-amber-50 px-4 py-3.5 text-sm text-amber-950">
                          <div className="flex items-start gap-2.5">
                            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
                            <div className="min-w-0 flex-1">
                              <p className="font-medium text-amber-950">
                                {inspection.detectedFormat
                                  ? `Not encrypted with CipherVault (${inspection.detectedFormat})`
                                  : 'Not a CipherVault .cvlt file'}
                              </p>
                              <p className="mt-1 text-amber-900">{inspection.error}</p>
                              <button
                                type="button"
                                onClick={() => onModeChange(CipherMode.Encrypt)}
                                className="mt-3 inline-flex items-center gap-1.5 rounded-md bg-accent px-3.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-accent-hover whitespace-nowrap shrink-0 cursor-pointer"
                              >
                                <Lock className="h-3.5 w-3.5" />
                                Switch to Encrypt file
                              </button>
                            </div>
                          </div>
                        </div>
                      )
                    ) : null}
                  </div>
                )}

                {/* Ready hint when file selected & no result yet */}
                {mode === CipherMode.Encrypt && !encryptResult && !errorMessage && !isProcessing && (
                  <div className="mt-5 text-sm text-ink-secondary">
                    <p>
                      Ready to seal <span className="font-medium text-ink">{selectedFile.name}</span>.
                      Output will be saved as{' '}
                      <span className="font-mono text-xs text-ink">
                        {selectedFile.name.endsWith('.cvlt')
                          ? `${selectedFile.name}.enc.cvlt`
                          : `${selectedFile.name}.cvlt`}
                      </span>
                      .
                    </p>
                  </div>
                )}
              </div>
            )}

            {/* Processing Indicator */}
            {isProcessing && (
              <div className="mt-6 flex items-center gap-3 border-t border-line pt-5 text-sm text-ink-secondary">
                <RefreshCw className="h-4 w-4 animate-spin text-accent shrink-0" />
                <span>{stageLabel || 'Processing cryptographic operation…'}</span>
              </div>
            )}

            {/* Error State */}
            {errorMessage && (
              <div
                role="alert"
                className="mt-6 flex items-start gap-3 rounded-lg bg-red-50 px-4 py-3.5 text-sm text-red-900"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" />
                <div>
                  <p className="font-semibold">Operation failed</p>
                  <p className="mt-0.5 text-red-800">{errorMessage}</p>
                </div>
              </div>
            )}

            {/* Encryption Success Panel */}
            {encryptResult && (
              <div className="mt-6 border-t border-line pt-6">
                <div className="flex items-start gap-3">
                  <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-700" />
                  <div className="min-w-0 flex-1">
                    <p className="font-display text-base font-semibold text-ink">
                      File encrypted successfully
                    </p>
                    <p className="mt-0.5 text-sm text-ink-secondary tabular-nums">
                      Sealed in {formatDuration(encryptResult.durationMs)} ·{' '}
                      {formatBytes(encryptResult.originalSize)} →{' '}
                      {formatBytes(encryptResult.encryptedSize)}
                      {encryptResult.usedKeyfile ? ' · Keyfile required to decrypt' : ''}
                    </p>
                  </div>
                </div>

                <dl className="mt-5 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                  <div>
                    <dt className="text-ink-muted">Encrypted file SHA-256</dt>
                    <dd className="mt-1 flex items-center gap-2 font-mono text-ink">
                      <span className="truncate">{shortHash(encryptResult.outputSha256, 20)}</span>
                      <button
                        type="button"
                        onClick={() => copyText('enc-out-sha', encryptResult.outputSha256)}
                        className="text-ink-muted hover:text-ink cursor-pointer"
                        aria-label="Copy encrypted file SHA-256 hash"
                      >
                        {copiedField === 'enc-out-sha' ? (
                          <Check className="h-3.5 w-3.5 text-emerald-700" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </dd>
                  </div>
                  <div>
                    <dt className="text-ink-muted">Original file SHA-256</dt>
                    <dd className="mt-1 flex items-center gap-2 font-mono text-ink">
                      <span className="truncate">{shortHash(encryptResult.inputSha256, 20)}</span>
                      <button
                        type="button"
                        onClick={() => copyText('enc-in-sha', encryptResult.inputSha256)}
                        className="text-ink-muted hover:text-ink cursor-pointer"
                        aria-label="Copy original file SHA-256 hash"
                      >
                        {copiedField === 'enc-in-sha' ? (
                          <Check className="h-3.5 w-3.5 text-emerald-700" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </dd>
                  </div>
                </dl>

                <div className="mt-5 flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={() => downloadBlob(encryptResult.blob, encryptResult.outputFileName)}
                    className="inline-flex items-center gap-2 rounded-md bg-emerald-700 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-emerald-800 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Download className="h-4 w-4" />
                    Download {encryptResult.outputFileName}
                  </button>
                  <button
                    type="button"
                    onClick={handleTestDecryptRoundTrip}
                    className="inline-flex items-center gap-1.5 rounded-md border border-line px-4 py-2.5 text-sm font-medium text-ink transition-colors hover:bg-surface-muted whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Test decrypt
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            )}

            {/* Decryption Success Panel */}
            {decryptResult && (
              <div className="mt-6 border-t border-line pt-6">
                <div className="flex items-start gap-3">
                  <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-700" />
                  <div className="min-w-0 flex-1">
                    <p className="font-display text-base font-semibold text-ink">
                      Integrity verified and decrypted
                    </p>
                    <p className="mt-0.5 text-sm text-ink-secondary tabular-nums">
                      Restored <span className="font-medium text-ink">{decryptResult.outputFileName}</span>{' '}
                      ({formatBytes(decryptResult.originalSize)}) in{' '}
                      {formatDuration(decryptResult.durationMs)}
                    </p>
                  </div>
                </div>

                {decryptResult.memo && (
                  <div className="mt-4 rounded-lg bg-canvas px-4 py-3 text-sm text-ink-secondary">
                    <span className="font-medium text-ink">Sealed note: </span>
                    {decryptResult.memo}
                  </div>
                )}

                <dl className="mt-4 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                  <div>
                    <dt className="text-ink-muted">Restored file SHA-256</dt>
                    <dd className="mt-1 flex items-center gap-2 font-mono text-ink">
                      <span className="truncate">{shortHash(decryptResult.outputSha256, 20)}</span>
                      <button
                        type="button"
                        onClick={() => copyText('dec-out-sha', decryptResult.outputSha256)}
                        className="text-ink-muted hover:text-ink cursor-pointer"
                        aria-label="Copy restored file SHA-256 hash"
                      >
                        {copiedField === 'dec-out-sha' ? (
                          <Check className="h-3.5 w-3.5 text-emerald-700" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </dd>
                  </div>
                  <div>
                    <dt className="text-ink-muted">Sealed on</dt>
                    <dd className="mt-1 font-mono text-ink tabular-nums">
                      {new Date(decryptResult.encryptedAt).toLocaleString()}
                    </dd>
                  </div>
                </dl>

                <div className="mt-5 flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={() => downloadBlob(decryptResult.blob, decryptResult.outputFileName)}
                    className="inline-flex items-center gap-2 rounded-md bg-emerald-700 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-emerald-800 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Download className="h-4 w-4" />
                    Download {decryptResult.outputFileName}
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Right Column: Passphrase, Strength Meter, Advanced Options & CTA */}
          <div className="flex flex-col justify-between bg-canvas/45 p-6 sm:p-8 lg:col-span-5">
            <div className="space-y-5">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="vault-passphrase" className="text-sm font-medium text-ink">
                    Passphrase
                  </label>
                  {mode === CipherMode.Encrypt && (
                    <div className="flex items-center gap-3 text-xs">
                      <button
                        type="button"
                        onClick={() => handleGenerate('words')}
                        className="font-medium text-accent hover:underline cursor-pointer"
                      >
                        Generate words
                      </button>
                      <button
                        type="button"
                        onClick={() => handleGenerate('random')}
                        className="font-medium text-ink-secondary hover:text-ink cursor-pointer"
                      >
                        Random
                      </button>
                    </div>
                  )}
                </div>

                <div className="relative mt-2">
                  <input
                    id="vault-passphrase"
                    type={showPassphrase ? 'text' : 'password'}
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder={
                      mode === CipherMode.Encrypt
                        ? 'Enter a strong passphrase'
                        : 'Enter the passphrase used to encrypt'
                    }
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

                {copiedField === 'passphrase' && (
                  <p className="mt-1.5 text-xs font-medium text-emerald-700">
                    Generated passphrase copied to clipboard. Store it somewhere safe.
                  </p>
                )}

                {mode === CipherMode.Encrypt && (
                  <div className="mt-3">
                    <div className="grid grid-cols-4 gap-1.5" aria-hidden="true">
                      {[1, 2, 3, 4].map((step) => (
                        <div
                          key={step}
                          className={`h-1.5 rounded-full transition-colors ${
                            entropy.score >= step ? entropyColorClass : 'bg-line'
                          }`}
                        />
                      ))}
                    </div>
                    <div className="mt-1.5 flex items-center justify-between text-xs">
                      <span className="font-medium text-ink-secondary">
                        {entropy.label}
                        {passphrase ? ` · ~${entropy.bits} bits` : ''}
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-ink-muted">{entropy.guidance}</p>
                  </div>
                )}
              </div>

              {mode === CipherMode.Encrypt && (
                <div>
                  <label htmlFor="vault-confirm" className="text-sm font-medium text-ink">
                    Confirm passphrase
                  </label>
                  <input
                    id="vault-confirm"
                    type={showPassphrase ? 'text' : 'password'}
                    value={confirmPassphrase}
                    onChange={(e) => setConfirmPassphrase(e.target.value)}
                    placeholder="Re-enter passphrase"
                    autoComplete="off"
                    className="mt-2 w-full rounded-md border border-line-strong bg-surface px-3.5 py-2.5 text-sm text-ink placeholder:text-ink-muted focus:border-accent"
                  />
                  {confirmPassphrase && passphrase !== confirmPassphrase && (
                    <p className="mt-1.5 text-xs font-medium text-red-700">
                      Passphrases do not match yet.
                    </p>
                  )}
                </div>
              )}

              {/* Advanced Options Disclosure */}
              <div className="border-t border-line pt-4">
                <button
                  type="button"
                  onClick={() => setShowAdvanced((prev) => !prev)}
                  className="flex w-full items-center justify-between text-left text-sm font-medium text-ink-secondary hover:text-ink cursor-pointer"
                  aria-expanded={showAdvanced}
                >
                  <span>Advanced security options</span>
                  {showAdvanced ? (
                    <ChevronUp className="h-4 w-4 shrink-0" />
                  ) : (
                    <ChevronDown className="h-4 w-4 shrink-0" />
                  )}
                </button>

                {showAdvanced && (
                  <div className="mt-4 space-y-4">
                    {mode === CipherMode.Encrypt && (
                      <div>
                        <label htmlFor="kdf-rounds" className="text-xs font-medium text-ink">
                          Key stretching (PBKDF2-SHA256)
                        </label>
                        <select
                          id="kdf-rounds"
                          value={iterations}
                          onChange={(e) => setIterations(Number(e.target.value) as KdfIterations)}
                          className="mt-1.5 w-full rounded-md border border-line-strong bg-surface px-3 py-2 text-sm text-ink"
                        >
                          {KDF_OPTIONS.map((opt) => (
                            <option key={opt.value} value={opt.value}>
                              {opt.label} — {opt.detail}
                            </option>
                          ))}
                        </select>
                      </div>
                    )}

                    <div>
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-ink">
                          Optional keyfile (two-factor unlock)
                        </span>
                        {keyfile && (
                          <button
                            type="button"
                            onClick={() => {
                              setKeyfile(null);
                              if (keyfileInputRef.current) keyfileInputRef.current.value = '';
                            }}
                            className="text-xs text-red-700 hover:underline cursor-pointer"
                          >
                            Remove
                          </button>
                        )}
                      </div>
                      <input
                        ref={keyfileInputRef}
                        type="file"
                        className="hidden"
                        onChange={(e) => setKeyfile(e.target.files?.[0] || null)}
                      />
                      <button
                        type="button"
                        onClick={() => keyfileInputRef.current?.click()}
                        className="mt-1.5 flex w-full items-center gap-2.5 rounded-md border border-line-strong bg-surface px-3 py-2 text-left text-xs text-ink-secondary hover:border-accent/60 hover:text-ink cursor-pointer"
                      >
                        <FileKey2 className="h-4 w-4 shrink-0" />
                        <span className="truncate">
                          {keyfile
                            ? `${keyfile.name} (${formatBytes(keyfile.size)})`
                            : 'Attach a secondary keyfile (its SHA-256 hash mixes into the key)'}
                        </span>
                      </button>
                    </div>

                    {mode === CipherMode.Encrypt && (
                      <div>
                        <label htmlFor="sealed-memo" className="text-xs font-medium text-ink">
                          Sealed note (encrypted inside header)
                        </label>
                        <textarea
                          id="sealed-memo"
                          rows={2}
                          value={memo}
                          onChange={(e) => setMemo(e.target.value)}
                          placeholder="Optional reminder shown only after successful decryption"
                          className="mt-1.5 w-full resize-none rounded-md border border-line-strong bg-surface px-3 py-2 text-sm text-ink placeholder:text-ink-muted"
                        />
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>

            <div className="mt-6 pt-2">
              <button
                type="button"
                disabled={!canSubmit}
                onClick={handleSubmit}
                className="flex w-full items-center justify-center gap-2 rounded-md bg-accent px-5 py-3 text-sm font-medium text-white transition-colors hover:bg-accent-hover disabled:cursor-not-allowed disabled:bg-line-strong disabled:text-ink-muted cursor-pointer"
              >
                {isProcessing ? (
                  <>
                    <RefreshCw className="h-4 w-4 animate-spin" />
                    {mode === CipherMode.Encrypt ? 'Encrypting…' : 'Decrypting…'}
                  </>
                ) : mode === CipherMode.Encrypt ? (
                  <>
                    <KeyRound className="h-4 w-4" />
                    Encrypt and seal file
                  </>
                ) : (
                  <>
                    <Unlock className="h-4 w-4" />
                    Verify and decrypt file
                  </>
                )}
              </button>
              <p className="mt-3 text-center text-xs leading-relaxed text-ink-muted">
                {mode === CipherMode.Encrypt
                  ? 'Passphrases cannot be recovered. Keep a backup copy before deleting originals.'
                  : 'Decryption verifies the 128-bit GCM authentication tag before releasing file bytes.'}
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Concise 3-column security summary row directly supporting the workbench */}
      <div className="mt-10 grid grid-cols-1 gap-8 border-t border-line pt-8 md:grid-cols-3">
        <div>
          <h2 className="font-display text-sm font-semibold text-ink">Zero server exposure</h2>
          <p className="mt-1.5 text-sm leading-relaxed text-ink-secondary">
            Every key derivation and cipher step runs in memory via the browser&apos;s native Web
            Crypto API. Even while offline, encryption continues working.
          </p>
        </div>
        <div>
          <h2 className="font-display text-sm font-semibold text-ink">Tamper detection built in</h2>
          <p className="mt-1.5 text-sm leading-relaxed text-ink-secondary">
            AES-256-GCM attaches a 128-bit authentication tag. Modifying a single byte or entering
            the wrong passphrase immediately halts decryption.
          </p>
        </div>
        <div>
          <h2 className="font-display text-sm font-semibold text-ink">Hidden file metadata</h2>
          <p className="mt-1.5 text-sm leading-relaxed text-ink-secondary">
            Original filename, MIME type, timestamp, and optional notes are sealed inside the
            encrypted payload so directory listings reveal nothing.
          </p>
        </div>
      </div>
    </section>
  );
}
