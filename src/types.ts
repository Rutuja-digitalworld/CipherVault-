export enum VaultTab {
  FileVault = 'file-vault',
  TextCipher = 'text-cipher',
  Integrity = 'integrity',
  Activity = 'activity',
  Architecture = 'architecture',
}

export enum CipherMode {
  Encrypt = 'encrypt',
  Decrypt = 'decrypt',
}

export enum OperationType {
  FileEncrypt = 'file-encrypt',
  FileDecrypt = 'file-decrypt',
  TextEncrypt = 'text-encrypt',
  TextDecrypt = 'text-decrypt',
  Verify = 'verify',
}

export enum OperationStatus {
  Success = 'success',
  Failed = 'failed',
}

export type KdfIterations = 100000 | 310000 | 600000;

export interface ContainerMetadata {
  originalName: string;
  mimeType: string;
  originalSize: number;
  encryptedAt: string;
  memo?: string;
  usedKeyfile?: boolean;
}

export interface ContainerInspection {
  isValidContainer: boolean;
  magic: string;
  version: number;
  iterations: number;
  saltHex: string;
  ivHex: string;
  headerBytes: number;
  payloadBytes: number;
  totalBytes: number;
  detectedFormat?: string;
  error?: string;
}

export interface EncryptionResult {
  blob: Blob;
  outputFileName: string;
  originalName: string;
  originalSize: number;
  encryptedSize: number;
  inputSha256: string;
  outputSha256: string;
  iterations: number;
  saltHex: string;
  ivHex: string;
  durationMs: number;
  usedKeyfile: boolean;
  memo?: string;
}

export interface DecryptionResult {
  blob: Blob;
  outputFileName: string;
  mimeType: string;
  originalSize: number;
  encryptedSize: number;
  inputSha256: string;
  outputSha256: string;
  iterations: number;
  encryptedAt: string;
  durationMs: number;
  memo?: string;
  usedKeyfile?: boolean;
}

export interface ActivityEntry {
  id: string;
  timestamp: string;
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
}

export interface EntropyReport {
  bits: number;
  label: 'Empty' | 'Weak' | 'Fair' | 'Strong' | 'Very strong';
  score: 0 | 1 | 2 | 3 | 4;
  guidance: string;
}
