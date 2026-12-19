import { useState } from 'react';

interface LayoutSegment {
  id: string;
  label: string;
  offset: string;
  size: string;
  flex: number;
  encrypted: boolean;
  description: string;
}

const CONTAINER_SEGMENTS: LayoutSegment[] = [
  {
    id: 'magic',
    label: 'Magic',
    offset: '0–3',
    size: '4 B',
    flex: 1,
    encrypted: false,
    description:
      'ASCII signature "CVLT" so CipherVault immediately recognizes valid encrypted containers and rejects unrelated files before attempting decryption.',
  },
  {
    id: 'version',
    label: 'Ver',
    offset: '4',
    size: '1 B',
    flex: 0.7,
    encrypted: false,
    description:
      'Format version byte (0x01) enabling deterministic container parsing and safe future format upgrades.',
  },
  {
    id: 'iter',
    label: 'Iterations',
    offset: '5–8',
    size: '4 B',
    flex: 1.2,
    encrypted: false,
    description:
      'Unsigned 32-bit big-endian integer storing the PBKDF2-SHA256 work factor (100k, 310k, or 600k rounds) used when deriving the encryption key.',
  },
  {
    id: 'salt',
    label: 'Random salt',
    offset: '9–24',
    size: '16 B',
    flex: 1.8,
    encrypted: false,
    description:
      'Unique cryptographically random salt generated per file. Ensures encrypting the same file with the same passphrase always produces completely different keys.',
  },
  {
    id: 'iv',
    label: 'GCM IV',
    offset: '25–36',
    size: '12 B',
    flex: 1.4,
    encrypted: false,
    description:
      'Fresh 96-bit initialization vector required by AES-256-GCM to preserve semantic security and prevent nonce reuse.',
  },
  {
    id: 'payload',
    label: 'Sealed metadata + file payload',
    offset: '37..N-17',
    size: 'Variable',
    flex: 4.5,
    encrypted: true,
    description:
      'Length-prefixed UTF-8 JSON metadata (original filename, MIME type, timestamp, optional note) concatenated with the raw file bytes, all encrypted under AES-256-GCM.',
  },
  {
    id: 'tag',
    label: 'Auth tag',
    offset: 'Last 16 B',
    size: '16 B',
    flex: 1.6,
    encrypted: true,
    description:
      '128-bit GCM authentication tag verified before any plaintext is released. A single altered bit anywhere in the ciphertext causes immediate rejection.',
  },
];

interface ArchitectureSectionProps {
  onGoToVault: () => void;
}

export function ArchitectureSection({ onGoToVault }: ArchitectureSectionProps) {
  const [selectedId, setSelectedId] = useState<string>('payload');
  const activeSegment =
    CONTAINER_SEGMENTS.find((seg) => seg.id === selectedId) || CONTAINER_SEGMENTS[5];

  return (
    <section className="mx-auto max-w-6xl px-5 pt-10 pb-16 sm:px-8 sm:pt-14">
      <div className="max-w-3xl">
        <p className="text-sm font-medium text-accent">How it works</p>
        <h1 className="mt-2 font-display text-[clamp(1.875rem,3vw,2.5rem)] leading-[1.15] font-bold tracking-tight text-ink">
          Built to protect stored files from unauthorized access
        </h1>
        <p className="mt-3 text-base leading-relaxed text-ink-secondary">
          Sensitive files saved in plaintext on local drives, USB media, or shared cloud folders are
          exposed if a device is lost or accessed without permission. CipherVault seals both file
          contents and filenames inside an authenticated binary container using browser-native
          cryptography.
        </p>
      </div>

      {/* 3-Step Pipeline */}
      <div className="mt-10 grid grid-cols-1 gap-8 border-y border-line py-8 md:grid-cols-3">
        <div>
          <p className="font-mono text-xs font-medium text-ink-muted">01. Key derivation</p>
          <h2 className="mt-2 font-display text-base font-semibold text-ink">
            Stretch your passphrase
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-ink-secondary">
            Your passphrase (and optional keyfile SHA-256 digest) passes through PBKDF2-SHA256 with
            a fresh 16-byte random salt to slow down offline guessing attempts.
          </p>
        </div>

        <div>
          <p className="font-mono text-xs font-medium text-ink-muted">02. Authenticated sealing</p>
          <h2 className="mt-2 font-display text-base font-semibold text-ink">
            Encrypt payload and metadata
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-ink-secondary">
            AES-256-GCM encrypts the original filename, MIME type, optional note, and raw bytes
            together with a unique 12-byte IV, producing ciphertext plus a 128-bit integrity tag.
          </p>
        </div>

        <div>
          <p className="font-mono text-xs font-medium text-ink-muted">03. Verified recovery</p>
          <h2 className="mt-2 font-display text-base font-semibold text-ink">
            Reject tampering before export
          </h2>
          <p className="mt-1.5 text-sm leading-relaxed text-ink-secondary">
            During decryption, the GCM tag is checked first. If the passphrase is wrong, a keyfile
            is missing, or a single byte changed, no corrupted file is emitted.
          </p>
        </div>
      </div>

      {/* Interactive .cvlt Binary Container Layout */}
      <div className="mt-12">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h2 className="font-display text-xl font-bold tracking-tight text-ink">
              Binary .cvlt container layout
            </h2>
            <p className="mt-1 text-sm text-ink-secondary">
              Select any field below to inspect how CipherVault structures an encrypted file.
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs text-ink-muted">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-xs bg-surface-muted border border-line-strong" />
              Unencrypted header (37 bytes)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-xs bg-accent" />
              Encrypted &amp; authenticated
            </span>
          </div>
        </div>

        <div className="mt-5 overflow-hidden rounded-xl border border-line bg-surface p-6">
          <div className="flex flex-col gap-1.5 lg:flex-row">
            {CONTAINER_SEGMENTS.map((seg) => {
              const selected = seg.id === activeSegment.id;
              return (
                <button
                  key={seg.id}
                  type="button"
                  onClick={() => setSelectedId(seg.id)}
                  style={{ flexGrow: seg.flex }}
                  className={`flex min-h-[68px] flex-col justify-between rounded-md border px-3 py-2.5 text-left transition-colors cursor-pointer ${
                    seg.encrypted
                      ? selected
                        ? 'border-accent bg-accent text-white'
                        : 'border-accent/30 bg-accent-soft text-accent hover:border-accent'
                      : selected
                      ? 'border-ink bg-ink text-white'
                      : 'border-line-strong bg-surface-muted text-ink hover:border-ink/50'
                  }`}
                >
                  <span className="text-xs font-semibold leading-tight">{seg.label}</span>
                  <span
                    className={`mt-2 font-mono text-[11px] tabular-nums ${
                      selected
                        ? 'text-white/85'
                        : seg.encrypted
                        ? 'text-accent/80'
                        : 'text-ink-muted'
                    }`}
                  >
                    {seg.size}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="mt-6 flex flex-col justify-between gap-4 border-t border-line pt-5 sm:flex-row sm:items-start">
            <div className="max-w-2xl">
              <div className="flex flex-wrap items-center gap-x-2.5 text-xs text-ink-muted">
                <span className="font-semibold text-ink">{activeSegment.label}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">Byte offset {activeSegment.offset}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">{activeSegment.size}</span>
                <span aria-hidden="true">·</span>
                <span>
                  {activeSegment.encrypted ? 'Protected by AES-256-GCM' : 'Plaintext header'}
                </span>
              </div>
              <p className="mt-2 text-sm leading-relaxed text-ink-secondary">
                {activeSegment.description}
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Honest Limitations & Best Practices */}
      <div className="mt-12 grid grid-cols-1 gap-8 border-t border-line pt-10 md:grid-cols-2">
        <div>
          <h3 className="font-display text-base font-semibold text-ink">
            Best practices for strong protection
          </h3>
          <ul className="mt-3 space-y-2.5 text-sm leading-relaxed text-ink-secondary">
            <li>Use a unique passphrase of at least 4 random words or 16+ mixed characters.</li>
            <li>
              Store the passphrase separately from the encrypted{' '}
              <span className="font-mono text-xs text-ink">.cvlt</span> file (for example in a
              dedicated password manager).
            </li>
            <li>
              When attaching a keyfile, keep a secure backup of that exact keyfile — modifying even
              one byte prevents decryption.
            </li>
            <li>
              Verify round-trip decryption on critical archives before removing the original file.
            </li>
          </ul>
        </div>
        <div>
          <h3 className="font-display text-base font-semibold text-ink">
            What this tool does not do
          </h3>
          <ul className="mt-3 space-y-2.5 text-sm leading-relaxed text-ink-secondary">
            <li>
              No password reset or recovery backdoor exists. If you lose the passphrase, the file
              cannot be decrypted.
            </li>
            <li>
              It does not securely shred original unencrypted files already written to your device
              storage.
            </li>
            <li>
              Browser encryption works best for small-to-medium files (under ~250 MB depending on
              available device memory).
            </li>
          </ul>
          <button
            type="button"
            onClick={onGoToVault}
            className="mt-5 inline-flex items-center rounded-md bg-accent px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-accent-hover cursor-pointer"
          >
            Go to File Vault
          </button>
        </div>
      </div>
    </section>
  );
}
