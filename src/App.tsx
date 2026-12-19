import { useState } from 'react';
import { ActivityLog } from './components/ActivityLog';
import { ArchitectureSection } from './components/ArchitectureSection';
import { FileVault } from './components/FileVault';
import { Header } from './components/Header';
import { IntegrityChecker } from './components/IntegrityChecker';
import { TextCipher } from './components/TextCipher';
import { appendActivityEntry, clearActivityLog, loadActivityLog } from './lib/history';
import {
  type ActivityEntry,
  CipherMode,
  type OperationStatus,
  type OperationType,
  VaultTab,
} from './types';

export default function App() {
  const [activeTab, setActiveTab] = useState<VaultTab>(VaultTab.FileVault);
  const [vaultMode, setVaultMode] = useState<CipherMode>(CipherMode.Encrypt);
  const [activity, setActivity] = useState<ActivityEntry[]>(() => loadActivityLog());

  const handleLogOperation = (entry: {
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
  }) => {
    setActivity((prev) => appendActivityEntry(prev, entry));
  };

  const handleClearActivity = () => {
    clearActivityLog();
    setActivity([]);
  };

  const handleStartEncrypt = () => {
    setVaultMode(CipherMode.Encrypt);
    setActiveTab(VaultTab.FileVault);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleSelectTab = (tab: VaultTab) => {
    setActiveTab(tab);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="flex min-h-screen flex-col bg-canvas text-ink">
      <Header
        activeTab={activeTab}
        onSelectTab={handleSelectTab}
        onStartEncrypt={handleStartEncrypt}
      />

      <main className="flex-1">
        {activeTab === VaultTab.FileVault && (
          <FileVault
            mode={vaultMode}
            onModeChange={setVaultMode}
            onLogOperation={handleLogOperation}
            onOpenIntegrity={() => handleSelectTab(VaultTab.Integrity)}
          />
        )}

        {activeTab === VaultTab.TextCipher && (
          <TextCipher onLogOperation={handleLogOperation} />
        )}

        {activeTab === VaultTab.Integrity && (
          <IntegrityChecker onLogOperation={handleLogOperation} />
        )}

        {activeTab === VaultTab.Activity && (
          <ActivityLog
            entries={activity}
            onClear={handleClearActivity}
            onGoToVault={handleStartEncrypt}
          />
        )}

        {activeTab === VaultTab.Architecture && (
          <ArchitectureSection onGoToVault={handleStartEncrypt} />
        )}
      </main>

      <footer className="border-t border-line bg-surface">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 py-6 text-xs text-ink-muted sm:px-8">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <span className="font-display font-semibold text-ink">CipherVault</span>
            <span aria-hidden="true">·</span>
            <span>Local AES-256-GCM file encryption &amp; decryption</span>
          </div>
          <div className="flex flex-wrap items-center gap-5">
            <button
              type="button"
              onClick={() => handleSelectTab(VaultTab.FileVault)}
              className="hover:text-ink cursor-pointer"
            >
              File Vault
            </button>
            <button
              type="button"
              onClick={() => handleSelectTab(VaultTab.Integrity)}
              className="hover:text-ink cursor-pointer"
            >
              Integrity
            </button>
            <button
              type="button"
              onClick={() => handleSelectTab(VaultTab.Architecture)}
              className="hover:text-ink cursor-pointer"
            >
              How It Works
            </button>
            <a
              href="/CS_CipherVault_Rutuja_Umesh_Kadam.pdf"
              download="CS_CipherVault_Rutuja_Umesh_Kadam.pdf"
              className="font-medium text-accent hover:underline"
            >
              Capstone PDF
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
