import type {
  ChecklistState,
  Finding,
  FindingActionId,
  QuarantineEntry,
  RotationInventory,
  ScanProgress,
  ScanResult,
  StepResult,
} from "@worm-fixer/contracts";
import { CircleCheck, TriangleAlert, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";

import { bridge, hasBridge } from "./bridge.ts";
import { Sidebar, type ViewId } from "./components/Sidebar.tsx";
import { cn } from "./lib/utils.ts";
import { CleanView } from "./views/CleanView.tsx";
import { FindView } from "./views/FindView.tsx";
import { ReportView } from "./views/ReportView.tsx";
import { RotateView } from "./views/RotateView.tsx";

interface Toast {
  ok: boolean;
  message: string;
}

export function App() {
  const [view, setView] = useState<ViewId>("find");
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [roots, setRoots] = useState<string[]>([]);
  const [home, setHome] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [quarantine, setQuarantine] = useState<ReadonlyArray<QuarantineEntry>>([]);
  const [inventory, setInventory] = useState<RotationInventory | null>(null);
  const [inventoryLoading, setInventoryLoading] = useState(false);
  const [checklist, setChecklist] = useState<ChecklistState>({});
  const [report, setReport] = useState("");
  const [toast, setToast] = useState<Toast | null>(null);
  const toastTimer = useRef<number | null>(null);

  const showToast = useCallback((result: StepResult<unknown>) => {
    // A cancelled dialog comes back with an empty message: nothing to say.
    if (!result.message) return;
    setToast({ ok: result.ok, message: result.message });
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), result.ok ? 6000 : 12000);
  }, []);

  const refreshQuarantine = useCallback(async () => setQuarantine(await bridge.quarantineList()), []);
  const refreshInventory = useCallback(async () => {
    setInventoryLoading(true);
    try {
      setInventory(await bridge.rotationInventory());
    } finally {
      setInventoryLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!hasBridge) return;
    void (async () => {
      const defaults = await bridge.defaultRoots();
      setRoots([...defaults]);
      setHome(defaults[0] ?? null);
      setScan(await bridge.lastScan());
      setChecklist(await bridge.checklist());
      await refreshQuarantine();
    })();
    return bridge.onScanProgress(setProgress);
  }, [refreshQuarantine]);

  useEffect(() => {
    if (!hasBridge) return;
    if (view === "rotate") void refreshInventory();
    if (view === "report") void bridge.report().then(setReport);
    if (view === "clean") void refreshQuarantine();
  }, [view, scan, refreshInventory, refreshQuarantine]);

  const startScan = async () => {
    setScanning(true);
    setScanError(null);
    setProgress(null);
    try {
      setScan(await bridge.scan(roots));
    } catch (err) {
      setScanError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  };

  const pickRoot = async () => {
    const dir = await bridge.pickFolder();
    if (dir && !roots.includes(dir)) setRoots([...roots, dir]);
  };

  const runAction = async (finding: Finding, action: FindingActionId) => {
    setBusy(true);
    try {
      const res = await bridge.runAction(finding.id, action);
      showToast(res);
      const updated = res.finding;
      if (updated) {
        setScan((prev) => (prev ? { ...prev, findings: prev.findings.map((f) => (f.id === updated.id ? updated : f)) } : prev));
      }
      if (res.ok && action !== "reveal") await refreshQuarantine();
    } finally {
      setBusy(false);
    }
  };

  const restore = async (entry: QuarantineEntry) => {
    setBusy(true);
    try {
      showToast(await bridge.quarantineRestore(entry.id));
      await refreshQuarantine();
    } finally {
      setBusy(false);
    }
  };

  if (!hasBridge) {
    return (
      <div className="flex h-full items-center justify-center p-10 text-center text-muted-foreground">
        Worm Fixer runs inside its desktop app. Start it with <code className="mx-1 font-mono">bun run start</code>.
      </div>
    );
  }

  const open = scan?.findings.filter((f) => f.status === "open") ?? [];
  const cleanable = open.filter((f) => f.actions.some((a) => a.destructive)).length;

  return (
    <div className="flex h-full">
      <Sidebar
        counts={{ find: open.filter((f) => f.severity !== "low").length, clean: cleanable }}
        footer={
          <>
            {scan ? (
              <>
                <div className="truncate">{scan.host}</div>
                <div>Last scan {new Date(scan.finishedAt).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}</div>
              </>
            ) : (
              <div>Not scanned yet</div>
            )}
            <div className="mt-1 font-mono text-[11px] opacity-70">v{bridge.appVersion}</div>
          </>
        }
        macInset={bridge.platform === "darwin"}
        onView={setView}
        view={view}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="drag-region h-[var(--titlebar-height)] shrink-0" />
        <main className="min-h-0 flex-1 overflow-y-auto px-8 pb-12">
          <div className="mx-auto max-w-4xl">
            {view === "find" ? (
              <FindView
                busy={busy}
                error={scanError}
                home={home}
                onAction={runAction}
                onGoClean={() => setView("clean")}
                onPickRoot={pickRoot}
                onRoots={setRoots}
                onScan={startScan}
                progress={progress}
                roots={roots}
                scan={scan}
                scanning={scanning}
              />
            ) : null}
            {view === "clean" ? (
              <CleanView
                busy={busy}
                home={home}
                onAction={runAction}
                onGoFind={() => setView("find")}
                onRestore={restore}
                quarantine={quarantine}
                scan={scan}
              />
            ) : null}
            {view === "rotate" ? (
              <RotateView
                checklist={checklist}
                home={home}
                inventory={inventory}
                loading={inventoryLoading}
                onCheck={(id, done) => void bridge.setChecklistItem(id, done).then(setChecklist)}
                onGoClean={() => setView(scan ? "clean" : "find")}
                onRefresh={() => void refreshInventory()}
                onToast={showToast}
                scan={scan}
              />
            ) : null}
            {view === "report" ? (
              <ReportView
                busy={busy}
                onCopy={() => void bridge.copyText("report").then(showToast)}
                onSave={() => void bridge.saveReport().then(showToast)}
                report={report}
              />
            ) : null}
          </div>
        </main>
      </div>

      {toast ? (
        <div
          className={cn(
            "fixed right-5 bottom-5 z-50 flex max-w-md items-start gap-2.5 rounded-xl border bg-card px-3.5 py-3 shadow-lg",
            toast.ok ? "[&>svg]:text-success" : "[&>svg]:text-warning",
          )}
          role="status"
        >
          {toast.ok ? <CircleCheck className="mt-0.5 size-4 shrink-0" /> : <TriangleAlert className="mt-0.5 size-4 shrink-0" />}
          <span className="selectable flex-1 break-words">{toast.message}</span>
          <button aria-label="Dismiss" className="cursor-pointer rounded-sm p-0.5 text-muted-foreground hover:bg-accent" onClick={() => setToast(null)} type="button">
            <X className="size-3.5" />
          </button>
        </div>
      ) : null}
    </div>
  );
}
