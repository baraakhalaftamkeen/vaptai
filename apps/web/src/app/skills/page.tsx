"use client";

import { useEffect, useState } from "react";
import {
  api,
  type SkillOut,
  type SkillDetailOut,
  type SkillCreateIn,
  type SkillUpdateIn,
} from "@/lib/api";
import { Button, Panel, Empty } from "@/components/ui";

const PHASE_ORDER = ["recon", "scan", "webvuln", "validate", "attack", "report"];

function phaseRank(p: string) {
  const idx = PHASE_ORDER.indexOf(p);
  return idx === -1 ? 99 : idx;
}

function PhaseBadge({ phase }: { phase: string }) {
  const colors: Record<string, string> = {
    recon: "bg-blue-500/15 text-blue-400",
    scan: "bg-amber-500/15 text-amber-400",
    webvuln: "bg-orange-500/15 text-orange-400",
    validate: "bg-emerald-500/15 text-emerald-400",
    attack: "bg-red-500/15 text-red-400",
    report: "bg-purple-500/15 text-purple-400",
  };
  return (
    <span
      className={`inline-block px-2 py-0.5 rounded text-2xs font-medium uppercase tracking-wider ${colors[phase] ?? "bg-ink-3/15 text-ink-3"}`}
    >
      {phase}
    </span>
  );
}

function TagList({ items, label }: { items: string[]; label: string }) {
  if (!items.length) return null;
  return (
    <div>
      <div className="text-2xs text-ink-3 uppercase tracking-wider mb-1">{label}</div>
      <div className="flex flex-wrap gap-1">
        {items.map((t) => (
          <span
            key={t}
            className="inline-block px-1.5 py-0.5 rounded text-2xs mono bg-surface-2 border border-line text-ink-2"
          >
            {t}
          </span>
        ))}
      </div>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/*  Input helpers                                                              */
/* -------------------------------------------------------------------------- */

const inputCls =
  "h-8 w-full rounded bg-surface-2 border border-line text-xs text-ink px-3 placeholder:text-ink-3 focus:outline-none focus:border-primary";
const textareaCls =
  "w-full rounded bg-surface-2 border border-line text-xs text-ink px-3 py-2 placeholder:text-ink-3 focus:outline-none focus:border-primary mono";
const selectCls =
  "h-8 rounded bg-surface-2 border border-line text-xs text-ink px-2 pr-6 appearance-none focus:outline-none focus:border-primary";

function FieldLabel({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="text-2xs text-ink-3 uppercase tracking-wider mb-1 block">{label}</span>
      {children}
    </label>
  );
}

function TagInput({
  value,
  onChange,
  placeholder,
}: {
  value: string[];
  onChange: (v: string[]) => void;
  placeholder?: string;
}) {
  const [text, setText] = useState(value.join(", "));
  return (
    <input
      type="text"
      value={text}
      onChange={(e) => {
        setText(e.target.value);
        onChange(
          e.target.value
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        );
      }}
      placeholder={placeholder}
      className={inputCls}
    />
  );
}

/* -------------------------------------------------------------------------- */
/*  Create / Edit form                                                         */
/* -------------------------------------------------------------------------- */

interface SkillFormData {
  id: string;
  title: string;
  phase: string;
  when_to_use: string;
  tools_available: string[];
  target_kinds: string[];
  auth_sensitive: boolean;
  mitre_attack: string[];
  cwe: string[];
  owasp: string[];
  confidence: string;
  body: string;
}

function emptyForm(): SkillFormData {
  return {
    id: "",
    title: "",
    phase: "recon",
    when_to_use: "",
    tools_available: [],
    target_kinds: [],
    auth_sensitive: false,
    mitre_attack: [],
    cwe: [],
    owasp: [],
    confidence: "medium",
    body: "",
  };
}

function formFromDetail(d: SkillDetailOut): SkillFormData {
  return {
    id: d.id,
    title: d.title,
    phase: d.phase,
    when_to_use: d.when_to_use,
    tools_available: d.tools_available,
    target_kinds: d.target_kinds,
    auth_sensitive: d.auth_sensitive,
    mitre_attack: d.mitre_attack,
    cwe: d.cwe,
    owasp: d.owasp,
    confidence: d.confidence,
    body: d.body,
  };
}

function SkillForm({
  initial,
  isEdit,
  onSave,
  onCancel,
}: {
  initial: SkillFormData;
  isEdit: boolean;
  onSave: (data: SkillFormData) => Promise<void>;
  onCancel: () => void;
}) {
  const [form, setForm] = useState<SkillFormData>(initial);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  function set<K extends keyof SkillFormData>(key: K, value: SkillFormData[K]) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError("");
    try {
      await onSave(form);
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Panel title={isEdit ? `Edit: ${form.title}` : "Create skill"}>
      <form onSubmit={handleSubmit} className="px-4 py-3 space-y-4">
        {error && (
          <div className="bg-sev-critical/10 border border-sev-critical/30 rounded-sm px-3 py-2 text-xs text-sev-critical">
            {error}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <FieldLabel label="ID (kebab-case)">
            <input
              type="text"
              value={form.id}
              onChange={(e) => set("id", e.target.value)}
              disabled={isEdit}
              placeholder="recon-my-skill"
              className={`${inputCls} ${isEdit ? "opacity-60" : ""}`}
              required
            />
          </FieldLabel>

          <FieldLabel label="Title">
            <input
              type="text"
              value={form.title}
              onChange={(e) => set("title", e.target.value)}
              placeholder="My custom skill"
              className={inputCls}
              required
            />
          </FieldLabel>

          <FieldLabel label="Phase">
            <select
              value={form.phase}
              onChange={(e) => set("phase", e.target.value)}
              className={selectCls}
              disabled={isEdit}
            >
              {PHASE_ORDER.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
          </FieldLabel>

          <FieldLabel label="Confidence">
            <select
              value={form.confidence}
              onChange={(e) => set("confidence", e.target.value)}
              className={selectCls}
            >
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
            </select>
          </FieldLabel>
        </div>

        <FieldLabel label="When to use">
          <textarea
            value={form.when_to_use}
            onChange={(e) => set("when_to_use", e.target.value)}
            placeholder="Describe when this skill should be invoked..."
            className={textareaCls}
            rows={3}
            required
          />
        </FieldLabel>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <FieldLabel label="Tools available (comma-separated IDs)">
            <TagInput
              value={form.tools_available}
              onChange={(v) => set("tools_available", v)}
              placeholder="nmap, feroxbuster, katana"
            />
          </FieldLabel>

          <FieldLabel label="Target kinds (comma-separated)">
            <TagInput
              value={form.target_kinds}
              onChange={(v) => set("target_kinds", v)}
              placeholder="web, network, host"
            />
          </FieldLabel>

          <FieldLabel label="MITRE ATT&CK (comma-separated)">
            <TagInput
              value={form.mitre_attack}
              onChange={(v) => set("mitre_attack", v)}
              placeholder="T1595, T1046"
            />
          </FieldLabel>

          <FieldLabel label="CWE (comma-separated)">
            <TagInput
              value={form.cwe}
              onChange={(v) => set("cwe", v)}
              placeholder="CWE-79, CWE-89"
            />
          </FieldLabel>

          <FieldLabel label="OWASP (comma-separated)">
            <TagInput
              value={form.owasp}
              onChange={(v) => set("owasp", v)}
              placeholder="A01:2021, A03:2021"
            />
          </FieldLabel>

          <FieldLabel label="Auth sensitive">
            <label className="flex items-center gap-2 mt-1">
              <input
                type="checkbox"
                checked={form.auth_sensitive}
                onChange={(e) => set("auth_sensitive", e.target.checked)}
                className="rounded"
              />
              <span className="text-xs text-ink-2">Requires authenticated context</span>
            </label>
          </FieldLabel>
        </div>

        <FieldLabel label="Skill body (markdown)">
          <textarea
            value={form.body}
            onChange={(e) => set("body", e.target.value)}
            placeholder="## Workflow&#10;1. First step..."
            className={textareaCls}
            rows={12}
          />
        </FieldLabel>

        <div className="flex gap-2">
          <Button onClick={() => { void handleSubmit({ preventDefault() {} } as React.FormEvent); }} disabled={saving} variant="primary">
            {saving ? "Saving..." : isEdit ? "Update skill" : "Create skill"}
          </Button>
          <Button onClick={onCancel} disabled={saving}>
            Cancel
          </Button>
        </div>
      </form>
    </Panel>
  );
}

/* -------------------------------------------------------------------------- */
/*  Skill detail view                                                          */
/* -------------------------------------------------------------------------- */

function SkillDetail({
  skillId,
  onClose,
  onEdit,
  onDelete,
}: {
  skillId: string;
  onClose: () => void;
  onEdit: (detail: SkillDetailOut) => void;
  onDelete: (skillId: string) => void;
}) {
  const [detail, setDetail] = useState<SkillDetailOut | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [deleting, setDeleting] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  useEffect(() => {
    setLoading(true);
    setError("");
    api
      .getSkill(skillId)
      .then(setDetail)
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, [skillId]);

  async function handleDelete() {
    setDeleting(true);
    try {
      await api.deleteSkill(skillId);
      onDelete(skillId);
    } catch (e) {
      setError(String(e));
      setDeleting(false);
    }
  }

  if (loading) {
    return (
      <Panel title="Skill Detail">
        <div className="px-4 py-6 text-xs text-ink-3">Loading...</div>
      </Panel>
    );
  }
  if (error || !detail) {
    return (
      <Panel title="Skill Detail">
        <div className="px-4 py-4 text-xs text-sev-critical">{error || "Not found"}</div>
      </Panel>
    );
  }

  return (
    <Panel title={detail.title} meta={`v${detail.version}`}>
      <div className="px-4 py-3 space-y-4">
        <div className="flex items-center gap-2 flex-wrap">
          <PhaseBadge phase={detail.phase} />
          <span className="text-2xs text-ink-3">{detail.confidence} confidence</span>
          {detail.auth_sensitive && (
            <span className="inline-block px-2 py-0.5 rounded text-2xs font-medium bg-sev-high/15 text-sev-high">
              Auth Sensitive
            </span>
          )}
          <span className="text-2xs text-ink-3 tnum ml-auto">
            {detail.usage_count} run{detail.usage_count !== 1 ? "s" : ""}
          </span>
        </div>

        <p className="text-xs text-ink-2">{detail.when_to_use}</p>

        <TagList items={detail.tools_available} label="Tools" />
        <TagList items={detail.target_kinds} label="Target Kinds" />
        <TagList items={detail.mitre_attack} label="MITRE ATT&CK" />
        <TagList items={detail.cwe} label="CWE" />
        <TagList items={detail.owasp} label="OWASP" />

        {detail.body && (
          <div>
            <div className="text-2xs text-ink-3 uppercase tracking-wider mb-1">Skill Body</div>
            <pre className="bg-surface-2 border border-line rounded-sm px-3 py-2 text-2xs mono text-ink-2 overflow-x-auto max-h-[400px] whitespace-pre-wrap">
              {detail.body}
            </pre>
          </div>
        )}

        <div className="flex items-center gap-2 pt-2 border-t border-line">
          <button onClick={onClose} className="text-xs text-primary hover:underline">
            Back to list
          </button>
          <button onClick={() => onEdit(detail)} className="text-xs text-primary hover:underline">
            Edit
          </button>
          {!confirmDelete ? (
            <button
              onClick={() => setConfirmDelete(true)}
              className="text-xs text-sev-critical hover:underline ml-auto"
            >
              Delete
            </button>
          ) : (
            <span className="ml-auto flex items-center gap-2">
              <span className="text-xs text-sev-critical">Are you sure?</span>
              <button
                onClick={handleDelete}
                disabled={deleting}
                className="text-xs font-medium text-white bg-sev-critical px-2 py-0.5 rounded hover:opacity-90"
              >
                {deleting ? "Deleting..." : "Yes, delete"}
              </button>
              <button
                onClick={() => setConfirmDelete(false)}
                className="text-xs text-ink-3 hover:text-ink"
              >
                Cancel
              </button>
            </span>
          )}
        </div>
      </div>
    </Panel>
  );
}

/* -------------------------------------------------------------------------- */
/*  Main page                                                                  */
/* -------------------------------------------------------------------------- */

type View = "list" | "detail" | "create" | "edit";

export default function SkillsPage() {
  const [skills, setSkills] = useState<SkillOut[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [filterPhase, setFilterPhase] = useState<string>("");
  const [search, setSearch] = useState("");
  const [view, setView] = useState<View>("list");
  const [editData, setEditData] = useState<SkillFormData | null>(null);

  function reload() {
    setLoading(true);
    api
      .listSkills()
      .then(setSkills)
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }

  useEffect(() => {
    reload();
  }, []);

  if (view === "detail" && selectedId) {
    return (
      <div className="max-w-[1180px]">
        <SkillDetail
          skillId={selectedId}
          onClose={() => {
            setView("list");
            setSelectedId(null);
          }}
          onEdit={(detail) => {
            setEditData(formFromDetail(detail));
            setView("edit");
          }}
          onDelete={() => {
            setView("list");
            setSelectedId(null);
            reload();
          }}
        />
      </div>
    );
  }

  if (view === "create") {
    return (
      <div className="max-w-[1180px]">
        <SkillForm
          initial={emptyForm()}
          isEdit={false}
          onSave={async (data) => {
            const payload: SkillCreateIn = {
              id: data.id,
              title: data.title,
              phase: data.phase,
              when_to_use: data.when_to_use,
              tools_available: data.tools_available,
              target_kinds: data.target_kinds,
              auth_sensitive: data.auth_sensitive,
              mitre_attack: data.mitre_attack,
              cwe: data.cwe,
              owasp: data.owasp,
              confidence: data.confidence,
              body: data.body,
            };
            await api.createSkill(payload);
            setView("list");
            reload();
          }}
          onCancel={() => setView("list")}
        />
      </div>
    );
  }

  if (view === "edit" && editData) {
    return (
      <div className="max-w-[1180px]">
        <SkillForm
          initial={editData}
          isEdit={true}
          onSave={async (data) => {
            const payload: SkillUpdateIn = {
              title: data.title,
              when_to_use: data.when_to_use,
              tools_available: data.tools_available,
              target_kinds: data.target_kinds,
              auth_sensitive: data.auth_sensitive,
              mitre_attack: data.mitre_attack,
              cwe: data.cwe,
              owasp: data.owasp,
              confidence: data.confidence,
              body: data.body,
            };
            await api.updateSkill(data.id, payload);
            setView("list");
            setEditData(null);
            reload();
          }}
          onCancel={() => {
            setView("detail");
            setEditData(null);
          }}
        />
      </div>
    );
  }

  const phases = [...new Set(skills.map((s) => s.phase))].sort(
    (a, b) => phaseRank(a) - phaseRank(b),
  );

  const filtered = skills
    .filter((s) => !filterPhase || s.phase === filterPhase)
    .filter(
      (s) =>
        !search ||
        s.title.toLowerCase().includes(search.toLowerCase()) ||
        s.id.toLowerCase().includes(search.toLowerCase()) ||
        s.when_to_use.toLowerCase().includes(search.toLowerCase()),
    );

  const grouped = filtered.reduce<Record<string, SkillOut[]>>((acc, s) => {
    (acc[s.phase] ??= []).push(s);
    return acc;
  }, {});

  const sortedPhases = Object.keys(grouped).sort(
    (a, b) => phaseRank(a) - phaseRank(b),
  );

  return (
    <div className="max-w-[1180px]">
      <header className="mb-5 flex items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold leading-tight">Skills</h1>
          <p className="text-sm text-ink-2 mt-0.5">
            VAPT skill library — reusable security testing procedures with MITRE,
            CWE, and OWASP mappings.
          </p>
        </div>
        <Button variant="primary" onClick={() => setView("create")}>
          + Add skill
        </Button>
      </header>

      <div className="flex flex-wrap items-center gap-2 mb-4">
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search skills..."
          className="h-8 w-56 rounded bg-surface-2 border border-line text-xs text-ink px-3 placeholder:text-ink-3 focus:outline-none focus:border-primary"
        />
        <select
          value={filterPhase}
          onChange={(e) => setFilterPhase(e.target.value)}
          className="h-8 rounded bg-surface-2 border border-line text-xs text-ink px-2 pr-6 appearance-none bg-[url('data:image/svg+xml;charset=utf-8,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20width%3D%2210%22%20height%3D%226%22%3E%3Cpath%20d%3D%22M0%200l5%206%205-6z%22%20fill%3D%22%236b7c8f%22%2F%3E%3C%2Fsvg%3E')] bg-[length:10px_6px] bg-[right_6px_center] bg-no-repeat focus:outline-none focus:border-primary"
        >
          <option value="">All phases</option>
          {phases.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>
        <span className="text-2xs text-ink-3 tnum ml-auto">
          {filtered.length} skill{filtered.length !== 1 ? "s" : ""}
        </span>
      </div>

      {loading && (
        <div className="text-xs text-ink-3 py-8 text-center">Loading skills...</div>
      )}
      {error && (
        <div className="bg-sev-critical/10 border border-sev-critical/30 rounded-sm px-4 py-3 text-xs text-sev-critical">
          {error}
        </div>
      )}

      {!loading && !error && filtered.length === 0 && (
        <Empty>
          {search || filterPhase ? "No skills match the filter." : "No skills loaded."}
        </Empty>
      )}

      {sortedPhases.map((phase) => (
        <div key={phase} className="mb-6">
          <div className="flex items-center gap-2 mb-2">
            <PhaseBadge phase={phase} />
            <span className="text-2xs text-ink-3 tnum">
              {grouped[phase].length} skill{grouped[phase].length !== 1 ? "s" : ""}
            </span>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {grouped[phase].map((skill) => (
              <button
                key={skill.id}
                onClick={() => {
                  setSelectedId(skill.id);
                  setView("detail");
                }}
                className="text-left bg-surface border border-line rounded-md px-4 py-3 hover:border-primary/50 transition-colors"
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="text-sm font-medium text-ink truncate">
                    {skill.title}
                  </span>
                  <span className="text-2xs text-ink-3 tnum shrink-0">
                    {skill.usage_count} use{skill.usage_count !== 1 ? "s" : ""}
                  </span>
                </div>
                <p className="text-xs text-ink-2 line-clamp-2 mb-2">
                  {skill.when_to_use}
                </p>
                <div className="flex flex-wrap gap-1">
                  {skill.mitre_attack.slice(0, 3).map((t) => (
                    <span
                      key={t}
                      className="inline-block px-1.5 py-0.5 rounded text-2xs mono bg-surface-2 border border-line text-ink-3"
                    >
                      {t}
                    </span>
                  ))}
                  {skill.cwe.slice(0, 2).map((c) => (
                    <span
                      key={c}
                      className="inline-block px-1.5 py-0.5 rounded text-2xs mono bg-surface-2 border border-line text-ink-3"
                    >
                      {c}
                    </span>
                  ))}
                  {skill.mitre_attack.length + skill.cwe.length > 5 && (
                    <span className="text-2xs text-ink-3">
                      +{skill.mitre_attack.length + skill.cwe.length - 5}
                    </span>
                  )}
                </div>
              </button>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}
