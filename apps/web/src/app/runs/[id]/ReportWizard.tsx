"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { api, type Finding, type Report } from "@/lib/api";
import { Button, SeverityTag } from "@/components/ui";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const SEV_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

function displayTitle(f: Finding): string {
  return (f.enrichment?.human_title || f.title || "").trim();
}

/** A working copy of a finding so wizard edits/enrichment reflect instantly without a reload. */
type Work = Finding & { _busy?: boolean };

export function ReportWizard({
  runId,
  findings,
  onClose,
  onBuilt,
}: {
  runId: string;
  findings: Finding[];
  onClose: () => void;
  onBuilt: (r: Report) => void;
}) {
  const [rows, setRows] = useState<Work[]>(() =>
    [...findings].sort((a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0)),
  );
  const [included, setIncluded] = useState<Set<string>>(() => new Set(findings.map((f) => f.id)));
  const [sevFilter, setSevFilter] = useState<Set<string>>(
    () => new Set(findings.map((f) => f.severity)),
  );
  const [editing, setEditing] = useState<string | null>(null);
  const [editTitle, setEditTitle] = useState("");
  const [editDesc, setEditDesc] = useState("");
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkProgress, setBulkProgress] = useState<{ done: number; total: number } | null>(null);
  const [building, setBuilding] = useState<"build" | "preview" | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Close on Escape.
  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);

  const shown = useMemo(() => rows.filter((f) => sevFilter.has(f.severity)), [rows, sevFilter]);
  const selectedIds = useMemo(
    () => shown.filter((f) => included.has(f.id)).map((f) => f.id),
    [shown, included],
  );

  const sevCounts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const f of rows) c[f.severity] = (c[f.severity] ?? 0) + 1;
    return c;
  }, [rows]);

  function toggleInclude(id: string) {
    setIncluded((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }
  function toggleSev(sev: string) {
    setSevFilter((prev) => {
      const next = new Set(prev);
      next.has(sev) ? next.delete(sev) : next.add(sev);
      return next;
    });
  }
  function selectAllShown(on: boolean) {
    setIncluded((prev) => {
      const next = new Set(prev);
      for (const f of shown) (on ? next.add(f.id) : next.delete(f.id));
      return next;
    });
  }

  function patchRow(id: string, patch: Partial<Work>) {
    setRows((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  }

  const startEdit = useCallback((f: Work) => {
    setEditing(f.id);
    setEditTitle(displayTitle(f));
    setEditDesc(f.enrichment?.description || f.description || "");
  }, []);

  async function saveEdit(id: string) {
    const title = editTitle.trim();
    const desc = editDesc.trim();
    setEditing(null);
    patchRow(id, {
      enrichment: {
        ...(rows.find((r) => r.id === id)?.enrichment ?? ({} as Finding["enrichment"]))!,
        human_title: title,
        description: desc,
        edited: true,
      } as Finding["enrichment"],
      _busy: true,
    });
    try {
      const updated = await api.updateFinding(id, { human_title: title, description: desc });
      patchRow(id, { ...updated, _busy: false });
    } catch (e) {
      setError(String(e));
      patchRow(id, { _busy: false });
    }
  }

  async function regenerateOne(id: string) {
    patchRow(id, { _busy: true });
    try {
      const res = await api.enrichFinding(id, true);
      patchRow(id, { enrichment: res.enrichment, _busy: false });
    } catch (e) {
      setError(String(e));
      patchRow(id, { _busy: false });
    }
  }

  async function regenerateSelected() {
    const ids = [...selectedIds];
    if (ids.length === 0) return;
    setBulkBusy(true);
    setError(null);
    setBulkProgress({ done: 0, total: ids.length });
    for (const id of ids) patchRow(id, { _busy: true });

    // Enrich one finding per request (the pre-existing per-finding endpoint), with a small
    // concurrency pool. A single request that enriched all N findings ran N sequential LLM
    // calls and exceeded the dev proxy's timeout → NetworkError; per-finding requests stay
    // short and the user sees live progress.
    const CONCURRENCY = 3;
    let done = 0;
    let firstError: string | null = null;
    let cursor = 0;

    async function worker() {
      while (cursor < ids.length) {
        const id = ids[cursor++];
        try {
          const res = await api.enrichFinding(id, true);
          patchRow(id, { enrichment: res.enrichment, _busy: false });
        } catch (e) {
          if (!firstError) firstError = String(e);
          patchRow(id, { _busy: false });
        } finally {
          done += 1;
          setBulkProgress({ done, total: ids.length });
        }
      }
    }

    try {
      await Promise.all(Array.from({ length: Math.min(CONCURRENCY, ids.length) }, worker));
      if (firstError) setError(`Some findings failed to regenerate: ${firstError}`);
    } finally {
      setBulkBusy(false);
      setBulkProgress(null);
    }
  }

  async function build(kind: "build" | "preview") {
    if (selectedIds.length === 0) {
      setError("Select at least one finding to include in the report.");
      return;
    }
    setBuilding(kind);
    setError(null);
    try {
      const report = await api.buildReport(runId, {
        include_finding_ids: selectedIds,
        severities: Array.from(sevFilter),
      });
      if (kind === "preview") {
        // Cache-bust so the iframe reloads the freshly-built draft.
        setPreviewUrl(`${api.reportDownloadUrl(runId, "html")}&_t=${Date.now()}`);
      } else {
        onBuilt(report);
        onClose();
      }
    } catch (e) {
      const msg = String(e);
      setError(msg.includes("403") ? "You need the analyst or lead role to build a report." : msg);
    } finally {
      setBuilding(null);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-stretch justify-center bg-black/60 p-0 sm:p-4" onClick={onClose}>
      <div
        className="flex w-full max-w-6xl flex-col rounded-none sm:rounded-lg border border-line bg-surface shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center gap-3 border-b border-line px-4 py-3">
          <div className="min-w-0">
            <div className="text-sm font-semibold text-ink">Report wizard</div>
            <div className="text-2xs text-ink-3">
              Choose findings, refine their titles with the LLM, then build the report.
            </div>
          </div>
          <button
            onClick={onClose}
            className="ml-auto text-ink-3 hover:text-ink text-lg leading-none px-2"
            aria-label="Close"
          >
            ×
          </button>
        </div>

        {/* Toolbar */}
        <div className="flex flex-wrap items-center gap-2 border-b border-line bg-surface-2 px-4 py-2">
          <span className="text-2xs text-ink-3 uppercase tracking-wider">Severity</span>
          {SEVERITIES.filter((s) => (sevCounts[s] ?? 0) > 0).map((s) => (
            <button
              key={s}
              onClick={() => toggleSev(s)}
              className={`flex items-center gap-1 rounded px-1.5 py-0.5 text-2xs border transition-colors ${
                sevFilter.has(s)
                  ? "border-primary/40 bg-primary/10"
                  : "border-line bg-surface opacity-50"
              }`}
            >
              <SeverityTag severity={s} />
              <span className="tnum text-ink-3">{sevCounts[s]}</span>
            </button>
          ))}
          <span className="mx-1 h-4 w-px bg-line" />
          <button onClick={() => selectAllShown(true)} className="text-2xs text-ink-3 hover:text-ink">
            Select all
          </button>
          <button onClick={() => selectAllShown(false)} className="text-2xs text-ink-3 hover:text-ink">
            None
          </button>
          <span className="mx-1 h-4 w-px bg-line" />
          <Button onClick={regenerateSelected} disabled={bulkBusy || selectedIds.length === 0}>
            {bulkBusy
              ? `Regenerating… ${bulkProgress ? `${bulkProgress.done}/${bulkProgress.total}` : ""}`
              : `Regenerate ${selectedIds.length} with LLM`}
          </Button>
          <span className="ml-auto text-2xs text-ink-3 tnum">
            {selectedIds.length} of {shown.length} selected
          </span>
        </div>

        {error && <div className="px-4 py-2 text-xs text-sev-high bg-sev-high/5 border-b border-line">{error}</div>}

        {/* Body: two panes */}
        <div className="flex min-h-0 flex-1">
          {/* Finding list */}
          <div className={`min-h-0 overflow-auto ${previewUrl ? "w-1/2 border-r border-line" : "w-full"}`}>
            {shown.length === 0 ? (
              <div className="p-6 text-center text-sm text-ink-3">No findings match the severity filter.</div>
            ) : (
              shown.map((f) => {
                const sel = included.has(f.id);
                const cve = f.enrichment?.cve_id;
                return (
                  <div
                    key={f.id}
                    className={`border-b border-line px-3 py-2.5 ${sel ? "" : "opacity-55"}`}
                  >
                    <div className="flex items-start gap-2.5">
                      <input
                        type="checkbox"
                        checked={sel}
                        onChange={() => toggleInclude(f.id)}
                        className="mt-1 accent-[var(--primary,#c10230)]"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <SeverityTag severity={f.severity} />
                          {cve && (
                            <span className="text-2xs mono px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-600 border border-amber-500/30">
                              {cve}
                            </span>
                          )}
                          {f.enrichment?.edited && (
                            <span className="text-2xs text-ink-3">edited</span>
                          )}
                          {f._busy && <span className="text-2xs text-primary">working…</span>}
                        </div>

                        {editing === f.id ? (
                          <div className="mt-1.5 space-y-1.5">
                            <input
                              value={editTitle}
                              onChange={(e) => setEditTitle(e.target.value)}
                              className="h-7 w-full rounded bg-surface-2 border border-line text-sm text-ink px-2 focus:outline-none focus:border-primary"
                              placeholder="Finding title"
                            />
                            <textarea
                              value={editDesc}
                              onChange={(e) => setEditDesc(e.target.value)}
                              rows={3}
                              className="w-full rounded bg-surface-2 border border-line text-xs text-ink px-2 py-1 focus:outline-none focus:border-primary"
                              placeholder="Description"
                            />
                            <div className="flex gap-2">
                              <Button variant="primary" onClick={() => saveEdit(f.id)}>Save</Button>
                              <button onClick={() => setEditing(null)} className="text-2xs text-ink-3 hover:text-ink">
                                Cancel
                              </button>
                            </div>
                          </div>
                        ) : (
                          <>
                            <div className="text-sm text-ink mt-0.5 break-words font-medium">{displayTitle(f)}</div>
                            {(f.enrichment?.description || f.description) && (
                              <div className="text-2xs text-ink-3 mt-0.5 line-clamp-2">
                                {f.enrichment?.description || f.description}
                              </div>
                            )}
                            <div className="mt-1 flex items-center gap-3">
                              <button
                                onClick={() => startEdit(f)}
                                className="text-2xs text-ink-3 hover:text-primary"
                              >
                                Edit
                              </button>
                              <button
                                onClick={() => regenerateOne(f.id)}
                                disabled={f._busy}
                                className="text-2xs text-ink-3 hover:text-primary"
                              >
                                Regenerate
                              </button>
                            </div>
                          </>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          {/* Live preview */}
          {previewUrl && (
            <div className="flex w-1/2 min-h-0 flex-col">
              <div className="flex items-center gap-2 border-b border-line bg-surface-2 px-3 py-1.5">
                <span className="text-2xs text-ink-3 uppercase tracking-wider">Live preview</span>
                <button
                  onClick={() => build("preview")}
                  disabled={building !== null}
                  className="text-2xs text-ink-3 hover:text-primary"
                >
                  {building === "preview" ? "Refreshing…" : "Refresh"}
                </button>
                <button onClick={() => setPreviewUrl(null)} className="ml-auto text-2xs text-ink-3 hover:text-ink">
                  Hide
                </button>
              </div>
              <iframe title="Report preview" src={previewUrl} className="flex-1 w-full bg-white" />
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center gap-2 border-t border-line px-4 py-3">
          <Button onClick={() => build("preview")} disabled={building !== null || selectedIds.length === 0}>
            {building === "preview" ? "Building preview…" : previewUrl ? "Refresh preview" : "Preview"}
          </Button>
          <span className="ml-auto" />
          <button onClick={onClose} className="text-xs text-ink-3 hover:text-ink px-2">Cancel</button>
          <Button variant="primary" onClick={() => build("build")} disabled={building !== null || selectedIds.length === 0}>
            {building === "build" ? "Building…" : `Build report (${selectedIds.length})`}
          </Button>
        </div>
      </div>
    </div>
  );
}
