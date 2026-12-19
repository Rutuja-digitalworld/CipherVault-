import type {
  ContainerInspection,
  ContainerMetadata,
  DecryptionResult,
  EncryptionResult,
  EntropyReport,
  KdfIterations,
} from '../types';

/**
 * Binary container layout (.cvlt format v1):
 *   [0..3]   4 bytes  ASCII magic "CVLT"
 *   [4]      1 byte   Format version (0x01)
 *   [5..8]   4 bytes  PBKDF2 iteration count (uint32 big-endian)
 *   [9..24]  16 bytes Random salt
 *   [25..36] 12 bytes Random AES-GCM IV
 *   [37..]   N bytes  AES-256-GCM ciphertext + 16-byte authentication tag
 *
 * Plaintext layout sealed inside the ciphertext:
 *   [0..3]        4 bytes  Metadata JSON byte length (uint32 big-endian)
 *   [4..4+M-1]    M bytes  UTF-8 JSON ContainerMetadata
 *   [4+M..]       raw      Original file bytes
 */

const MAGIC = 'CVLT';
const FORMAT_VERSION = 1;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const HEADER_LENGTH = 4 + 1 + 4 + SALT_LENGTH + IV_LENGTH; // 37 bytes
const TEXT_ARMOR_PREFIX = 'CVLT1:';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2)} ${units[unitIndex]}`;
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function shortHash(hex: string, length = 12): string {
  if (hex.length <= length) return hex;
  return `${hex.slice(0, length)}…`;
}

export async function computeSha256(data: ArrayBuffer | Uint8Array): Promise<string> {
  const buffer = data instanceof Uint8Array ? toArrayBuffer(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return bytesToHex(new Uint8Array(digest));
}

export async function computeFileSha256(file: File): Promise<string> {
  const buffer = await file.arrayBuffer();
  return computeSha256(buffer);
}

async function buildPasswordMaterial(
  passphrase: string,
  keyfile?: File | null
): Promise<Uint8Array<ArrayBuffer>> {
  const passBytes = encoder.encode(passphrase);
  if (!keyfile) {
    const out = new Uint8Array(passBytes.byteLength);
    out.set(passBytes);
    return out;
  }
  const keyfileBytes = await keyfile.arrayBuffer();
  const keyfileDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', keyfileBytes));
  // Combine passphrase bytes with length-prefixed separator and SHA-256 digest of the keyfile
  const combined = new Uint8Array(passBytes.byteLength + 1 + keyfileDigest.byteLength);
  combined.set(passBytes, 0);
  combined[passBytes.byteLength] = 0x00;
  combined.set(keyfileDigest, passBytes.byteLength + 1);
  return combined;
}

async function deriveAesKey(
  passwordMaterial: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
  usage: KeyUsage[]
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    passwordMaterial,
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    usage
  );
}

function detectUnencryptedFormat(bytes: Uint8Array): string | undefined {
  if (bytes.byteLength >= 4) {
    if (bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
      return 'PDF document';
    }
    if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
      return 'PNG image';
    }
    if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
      return 'JPEG image';
    }
    if (bytes[0] === 0x50 && bytes[1] === 0x4b && (bytes[2] === 0x03 || bytes[2] === 0x05)) {
      return 'ZIP or Office archive';
    }
    if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) {
      return 'GIF image';
    }
    if (bytes[0] === 0x4d && bytes[1] === 0x5a) {
      return 'Windows executable';
    }
  }
  return undefined;
}

export function inspectContainerBytes(bytes: Uint8Array): ContainerInspection {
  if (bytes.byteLength < HEADER_LENGTH) {
    return {
      isValidContainer: false,
      magic: '',
      version: 0,
      iterations: 0,
      saltHex: '',
      ivHex: '',
      headerBytes: HEADER_LENGTH,
      payloadBytes: 0,
      totalBytes: bytes.byteLength,
      error: `File is too small (${bytes.byteLength} bytes). A valid .cvlt container requires at least ${HEADER_LENGTH + AUTH_TAG_LENGTH} bytes.`,
    };
  }

  const magic = decoder.decode(bytes.subarray(0, 4));
  if (magic !== MAGIC) {
    const detectedFormat = detectUnencryptedFormat(bytes);
    return {
      isValidContainer: false,
      magic,
      version: 0,
      iterations: 0,
      saltHex: '',
      ivHex: '',
      headerBytes: HEADER_LENGTH,
      payloadBytes: bytes.byteLength - HEADER_LENGTH,
      totalBytes: bytes.byteLength,
      detectedFormat,
      error: detectedFormat
        ? `This appears to be an unencrypted ${detectedFormat}, not a CipherVault .cvlt container. Encrypt it first to create a .cvlt file before decrypting.`
        : 'This file is not a CipherVault .cvlt container. Encrypt it first, or select the .cvlt file created by CipherVault (files encrypted with other tools cannot be decrypted here).',
    };
  }

  const version = bytes[4];
  if (version !== FORMAT_VERSION) {
    return {
      isValidContainer: false,
      magic,
      version,
      iterations: 0,
      saltHex: '',
      ivHex: '',
      headerBytes: HEADER_LENGTH,
      payloadBytes: bytes.byteLength - HEADER_LENGTH,
      totalBytes: bytes.byteLength,
      error: `Unsupported container version (${version}). Expected version ${FORMAT_VERSION}.`,
    };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const iterations = view.getUint32(5, false);
  const salt = bytes.subarray(9, 25);
  const iv = bytes.subarray(25, 37);
  const payloadBytes = bytes.byteLength - HEADER_LENGTH;

  if (iterations < 10000 || iterations > 5000000) {
    return {
      isValidContainer: false,
      magic,
      version,
      iterations,
      saltHex: bytesToHex(salt),
      ivHex: bytesToHex(iv),
      headerBytes: HEADER_LENGTH,
      payloadBytes,
      totalBytes: bytes.byteLength,
      error: `Unexpected iteration count (${iterations}) in file header.`,
    };
  }

  if (payloadBytes < AUTH_TAG_LENGTH + 4) {
    return {
      isValidContainer: false,
      magic,
      version,
      iterations,
      saltHex: bytesToHex(salt),
      ivHex: bytesToHex(iv),
      headerBytes: HEADER_LENGTH,
      payloadBytes,
      totalBytes: bytes.byteLength,
      error: 'Encrypted payload appears truncated or incomplete.',
    };
  }

  return {
    isValidContainer: true,
    magic,
    version,
    iterations,
    saltHex: bytesToHex(salt),
    ivHex: bytesToHex(iv),
    headerBytes: HEADER_LENGTH,
    payloadBytes,
    totalBytes: bytes.byteLength,
  };
}

export async function inspectEncryptedFile(file: File): Promise<ContainerInspection> {
  const headSlice = await file.slice(0, HEADER_LENGTH).arrayBuffer();
  const fullInspect = inspectContainerBytes(
    headSlice.byteLength < HEADER_LENGTH
      ? new Uint8Array(headSlice)
      : (() => {
          const fakeFull = new Uint8Array(file.size > 0 ? Math.min(file.size, HEADER_LENGTH + 20) : 0);
          if (fakeFull.byteLength >= HEADER_LENGTH) {
            fakeFull.set(new Uint8Array(headSlice), 0);
          }
          return fakeFull;
        })()
  );
  return {
    ...fullInspect,
    payloadBytes: Math.max(0, file.size - HEADER_LENGTH),
    totalBytes: file.size,
  };
}

export async function encryptFile(options: {
  file: File;
  passphrase: string;
  iterations: KdfIterations;
  memo?: string;
  keyfile?: File | null;
  onStage?: (stage: string) => void;
}): Promise<EncryptionResult> {
  const startedAt = performance.now();
  const { file, passphrase, iterations, memo, keyfile, onStage } = options;

  onStage?.('Reading file and computing SHA-256 digest');
  const rawBuffer = await file.arrayBuffer();
  const rawBytes = new Uint8Array(rawBuffer);
  const inputSha256 = await computeSha256(rawBuffer);

  onStage?.(`Deriving 256-bit key (${iterations.toLocaleString()} PBKDF2 rounds)`);
  const salt = new Uint8Array(SALT_LENGTH);
  const iv = new Uint8Array(IV_LENGTH);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);

  const passwordMaterial = await buildPasswordMaterial(passphrase, keyfile);
  const aesKey = await deriveAesKey(passwordMaterial, salt, iterations, ['encrypt']);

  // Wipe password material copy
  passwordMaterial.fill(0);

  onStage?.('Sealing metadata and encrypting payload with AES-256-GCM');
  const metadata: ContainerMetadata = {
    originalName: file.name,
    mimeType: file.type || 'application/octet-stream',
    originalSize: file.size,
    encryptedAt: new Date().toISOString(),
    memo: memo?.trim() ? memo.trim() : undefined,
    usedKeyfile: Boolean(keyfile),
  };

  const metaBytes = encoder.encode(JSON.stringify(metadata));
  const plaintext = new Uint8Array(4 + metaBytes.byteLength + rawBytes.byteLength);
  new DataView(plaintext.buffer).setUint32(0, metaBytes.byteLength, false);
  plaintext.set(metaBytes, 4);
  plaintext.set(rawBytes, 4 + metaBytes.byteLength);

  const ciphertextBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    aesKey,
    plaintext
  );
  const ciphertextBytes = new Uint8Array(ciphertextBuffer);

  // Assemble binary .cvlt container
  const output = new Uint8Array(HEADER_LENGTH + ciphertextBytes.byteLength);
  output.set(encoder.encode(MAGIC), 0);
  output[4] = FORMAT_VERSION;
  new DataView(output.buffer).setUint32(5, iterations, false);
  output.set(salt, 9);
  output.set(iv, 25);
  output.set(ciphertextBytes, HEADER_LENGTH);

  onStage?.('Verifying output digest');
  const outputSha256 = await computeSha256(output);
  const outputFileName = file.name.endsWith('.cvlt')
    ? `${file.name}.enc.cvlt`
    : `${file.name}.cvlt`;

  return {
    blob: new Blob([output], { type: 'application/octet-stream' }),
    outputFileName,
    originalName: file.name,
    originalSize: file.size,
    encryptedSize: output.byteLength,
    inputSha256,
    outputSha256,
    iterations,
    saltHex: bytesToHex(salt),
    ivHex: bytesToHex(iv),
    durationMs: performance.now() - startedAt,
    usedKeyfile: Boolean(keyfile),
    memo: metadata.memo,
  };
}

export async function decryptFile(options: {
  file: File;
  passphrase: string;
  keyfile?: File | null;
  onStage?: (stage: string) => void;
}): Promise<DecryptionResult> {
  const startedAt = performance.now();
  const { file, passphrase, keyfile, onStage } = options;

  onStage?.('Reading encrypted container');
  const rawBuffer = await file.arrayBuffer();
  const bytes = new Uint8Array(rawBuffer);
  const inputSha256 = await computeSha256(rawBuffer);

  const inspection = inspectContainerBytes(bytes);
  if (!inspection.isValidContainer) {
    throw new Error(inspection.error || 'Invalid encrypted container file.');
  }

  const salt = new Uint8Array(bytes.subarray(9, 25));
  const iv = new Uint8Array(bytes.subarray(25, 37));
  const ciphertext = bytes.subarray(HEADER_LENGTH);

  onStage?.(`Deriving key (${inspection.iterations.toLocaleString()} PBKDF2 rounds)`);
  const passwordMaterial = await buildPasswordMaterial(passphrase, keyfile);
  const aesKey = await deriveAesKey(passwordMaterial, salt, inspection.iterations, ['decrypt']);
  passwordMaterial.fill(0);

  onStage?.('Authenticating and decrypting payload');
  let decryptedBuffer: ArrayBuffer;
  try {
    decryptedBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      aesKey,
      ciphertext
    );
  } catch {
    throw new Error(
      keyfile
        ? 'Authentication failed. Check your passphrase, keyfile, and make sure the file has not been modified.'
        : 'Authentication failed. Wrong passphrase, missing keyfile, or the container has been tampered with.'
    );
  }

  const plaintext = new Uint8Array(decryptedBuffer);
  if (plaintext.byteLength < 4) {
    throw new Error('Decrypted payload is malformed.');
  }

  const metaLength = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength).getUint32(0, false);
  if (metaLength <= 0 || 4 + metaLength > plaintext.byteLength) {
    throw new Error('Decrypted metadata header is invalid.');
  }

  const metaBytes = plaintext.subarray(4, 4 + metaLength);
  let metadata: ContainerMetadata;
  try {
    metadata = JSON.parse(decoder.decode(metaBytes)) as ContainerMetadata;
  } catch {
    throw new Error('Unable to read sealed file metadata.');
  }

  const filePayload = plaintext.subarray(4 + metaLength);
  const outputBuffer = toArrayBuffer(filePayload);
  const outputSha256 = await computeSha256(outputBuffer);

  return {
    blob: new Blob([outputBuffer], { type: metadata.mimeType || 'application/octet-stream' }),
    outputFileName: metadata.originalName || file.name.replace(/\.cvlt$/i, '') || 'decrypted-file',
    mimeType: metadata.mimeType || 'application/octet-stream',
    originalSize: filePayload.byteLength,
    encryptedSize: bytes.byteLength,
    inputSha256,
    outputSha256,
    iterations: inspection.iterations,
    encryptedAt: metadata.encryptedAt,
    durationMs: performance.now() - startedAt,
    memo: metadata.memo,
    usedKeyfile: metadata.usedKeyfile,
  };
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const cleaned = b64.replace(/\s+/g, '');
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export async function encryptText(
  plaintext: string,
  passphrase: string,
  iterations: KdfIterations = 310000
): Promise<{ armored: string; outputBytes: number; durationMs: number; sha256: string }> {
  const startedAt = performance.now();
  const salt = new Uint8Array(SALT_LENGTH);
  const iv = new Uint8Array(IV_LENGTH);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);

  const passwordMaterial = await buildPasswordMaterial(passphrase);
  const aesKey = await deriveAesKey(passwordMaterial, salt, iterations, ['encrypt']);
  passwordMaterial.fill(0);

  const dataBytes = encoder.encode(plaintext);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, aesKey, dataBytes)
  );

  const packet = new Uint8Array(4 + SALT_LENGTH + IV_LENGTH + ciphertext.byteLength);
  new DataView(packet.buffer).setUint32(0, iterations, false);
  packet.set(salt, 4);
  packet.set(iv, 4 + SALT_LENGTH);
  packet.set(ciphertext, 4 + SALT_LENGTH + IV_LENGTH);

  const armored = `${TEXT_ARMOR_PREFIX}${bytesToBase64(packet)}`;
  const sha256 = await computeSha256(encoder.encode(armored));

  return {
    armored,
    outputBytes: packet.byteLength,
    durationMs: performance.now() - startedAt,
    sha256,
  };
}

export async function decryptText(
  armored: string,
  passphrase: string
): Promise<{ plaintext: string; iterations: number; durationMs: number }> {
  const startedAt = performance.now();
  const trimmed = armored.trim();
  if (!trimmed.startsWith(TEXT_ARMOR_PREFIX)) {
    throw new Error('Encrypted text must begin with the CVLT1: prefix.');
  }

  let packet: Uint8Array<ArrayBuffer>;
  try {
    packet = base64ToBytes(trimmed.slice(TEXT_ARMOR_PREFIX.length));
  } catch {
    throw new Error('The encrypted text contains invalid Base64 characters.');
  }

  const minLen = 4 + SALT_LENGTH + IV_LENGTH + AUTH_TAG_LENGTH;
  if (packet.byteLength < minLen) {
    throw new Error('Encrypted text payload is truncated or incomplete.');
  }

  const iterations = new DataView(packet.buffer).getUint32(0, false);
  if (iterations < 10000 || iterations > 5000000) {
    throw new Error('Invalid iteration header in encrypted text.');
  }

  const salt = new Uint8Array(packet.subarray(4, 4 + SALT_LENGTH));
  const iv = new Uint8Array(packet.subarray(4 + SALT_LENGTH, 4 + SALT_LENGTH + IV_LENGTH));
  const ciphertext = packet.subarray(4 + SALT_LENGTH + IV_LENGTH);

  const passwordMaterial = await buildPasswordMaterial(passphrase);
  const aesKey = await deriveAesKey(passwordMaterial, salt, iterations, ['decrypt']);
  passwordMaterial.fill(0);

  try {
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      aesKey,
      ciphertext
    );
    return {
      plaintext: decoder.decode(decrypted),
      iterations,
      durationMs: performance.now() - startedAt,
    };
  } catch {
    throw new Error('Authentication failed. The passphrase is incorrect or the text was modified.');
  }
}

export function calculateEntropy(passphrase: string): EntropyReport {
  if (!passphrase) {
    return {
      bits: 0,
      label: 'Empty',
      score: 0,
      guidance: 'Use at least 12 characters mixing words, numbers, or symbols.',
    };
  }

  let charsetSize = 0;
  if (/[a-z]/.test(passphrase)) charsetSize += 26;
  if (/[A-Z]/.test(passphrase)) charsetSize += 26;
  if (/\d/.test(passphrase)) charsetSize += 10;
  if (/[^a-zA-Z0-9\s]/.test(passphrase)) charsetSize += 33;
  if (/\s/.test(passphrase)) charsetSize += 1;

  const uniqueChars = new Set(passphrase).size;
  const repeatPenalty = uniqueChars < passphrase.length * 0.6 ? 0.72 : 1;
  const rawBits = passphrase.length * Math.log2(Math.max(charsetSize, 1)) * repeatPenalty;
  const bits = Math.round(rawBits);

  if (bits < 36) {
    return {
      bits,
      label: 'Weak',
      score: 1,
      guidance: 'Easily guessed offline. Add length or generate a random passphrase.',
    };
  }
  if (bits < 60) {
    return {
      bits,
      label: 'Fair',
      score: 2,
      guidance: 'Acceptable for low-risk notes. Aim for 75+ bits for sensitive files.',
    };
  }
  if (bits < 85) {
    return {
      bits,
      label: 'Strong',
      score: 3,
      guidance: 'Strong resistance against brute-force guessing with PBKDF2.',
    };
  }
  return {
    bits,
    label: 'Very strong',
    score: 4,
    guidance: 'High-entropy passphrase suitable for long-term archival protection.',
  };
}

const WORD_LIST = [
  'anchor', 'alder', 'atlas', 'basalt', 'beacon', 'birch', 'bridge', 'canyon',
  'cedar', 'cinder', 'cipher', 'cobalt', 'compass', 'copper', 'coral', 'crater',
  'drift', 'ember', 'falcon', 'fathom', 'flint', 'forest', 'fossil', 'garnet',
  'glacier', 'granite', 'harbor', 'hazel', 'helium', 'hollow', 'island', 'jasper',
  'juniper', 'kelp', 'lantern', 'larch', 'laurel', 'ledger', 'lichen', 'linden',
  'marble', 'meadow', 'meridian', 'mineral', 'mirror', 'moss', 'nectar', 'north',
  'nutmeg', 'obsidian', 'ochre', 'olive', 'onyx', 'orchid', 'osprey', 'pebble',
  'petrel', 'pillar', 'pine', 'plover', 'quartz', 'quiver', 'raven', 'redwood',
  'ridge', 'ripple', 'river', 'saffron', 'sandstone', 'sequoia', 'shale', 'sierra',
  'silver', 'slate', 'solstice', 'sparrow', 'spruce', 'summit', 'thistle', 'timber',
  'topaz', 'torrent', 'tundra', 'umber', 'valley', 'velvet', 'verge', 'walnut',
  'willow', 'winter', 'wren', 'yarrow', 'zenith', 'zircon',
];

function secureRandomInt(max: number): number {
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let value = 0;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return value % max;
}

export function generatePassphrase(mode: 'words' | 'random' = 'words'): string {
  if (mode === 'words') {
    const picked: string[] = [];
    for (let i = 0; i < 4; i += 1) {
      picked.push(WORD_LIST[secureRandomInt(WORD_LIST.length)]);
    }
    const digit = 10 + secureRandomInt(89);
    return `${picked.join('-')}-${digit}`;
  }

  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%&*-_';
  const chars: string[] = [];
  for (let i = 0; i < 20; i += 1) {
    chars.push(alphabet[secureRandomInt(alphabet.length)]);
  }
  return chars.join('');
}

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function createSampleSensitiveFile(): File {
  const content = [
    'CONFIDENTIAL — SAMPLE FINANCIAL & ACCOUNT RECORD',
    'Created purely for testing CipherVault encryption and decryption.',
    '',
    'Record ID:      DEMO-2026-0418',
    'Account Owner:  Example Organization (Not Real Data)',
    'Purpose:        Verify zero-knowledge AES-256-GCM sealing and recovery',
    '',
    'Checklist after encrypting this file:',
    '1. Download the generated .cvlt container file.',
    '2. Inspect the container header bytes to confirm metadata is sealed.',
    '3. Switch to Decrypt mode and drop the .cvlt file.',
    '4. Try a wrong passphrase first to confirm GCM rejects unauthorized access.',
    '5. Enter the correct passphrase to restore the exact byte-identical document.',
    '',
    'Note: Neither this file nor your passphrase ever leaves your browser.',
  ].join('\n');

  return new File([content], 'sample-confidential-record.txt', {
    type: 'text/plain',
  });
}
