/**
 * Copyright (c) 2026 WSO2 LLC. (https://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

import { useEffect, useId, useRef, useState, type FormEvent, type JSX, type RefObject } from "react";
import RequiredMark from "@components/RequiredMark";
import { useABTAlertRules, useTestABTAlertRule, type ABTAlertRuleInput } from "../api/useABTAlertRules";
import type {
  ABTAlertKind,
  ABTAlertOption,
  ABTAlertRule,
  ABTAlertSeverity,
  ABTAlertSLALevel,
  ABTAlertTeam,
} from "../types";
import {
  ALL_ABT_TEAMS,
  CASE_KINDS,
  SECURITY_REPORT_KINDS,
  SEVERITIES,
  SEVERITY_NAMES,
  SLA_LEVELS,
  isSLAKind,
  optionsText,
  spaceTeamName,
  takesSeverities,
  type ABTAlertKindInfo,
} from "../utils/abtAlertRules";
import { useCaseAlertDrafts, type ABTSpaceEdit, type DraftChange } from "../utils/caseAlertDrafts";
import CaseAlertModal from "./CaseAlertModal";
import CaseAlertSection from "./CaseAlertSection";

const WEBHOOK_PREFIX = "https://chat.googleapis.com/";

type SpaceDraft = Extract<DraftChange, { kind: "abtSpace" }>;

/** A row of the table: a saved space, with any change waiting for Submit, or
 *  a new space waiting for Submit. */
interface Row {
  key: string;
  team: ABTAlertTeam | null;
  options: ABTAlertOption[];
  saved?: ABTAlertRule;
  draft?: SpaceDraft;
  removing?: DraftChange;
}

interface Props {
  /** Announces a change just added to the pending changes. */
  onSaved: (what: string) => void;
}

/**
 * CRE settings' "ABT case alerts": extra Google Chat spaces for one ABT's cases
 * or every ABT's. Edits wait for Submit with CRE's other changes; Send test is
 * immediate. Hidden from anyone entity-service refuses (403).
 */
export default function ABTCaseAlertSpaces({ onSaved }: Props): JSX.Element | null {
  const spaces = useABTAlertRules();
  const drafts = useCaseAlertDrafts();
  const test = useTestABTAlertRule();
  // The button that opened the dialog, so closing it puts focus back there.
  const opener = useRef<HTMLElement | null>(null);
  const [editing, setEditing] = useState<Row | "new" | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // The row whose Remove is being confirmed. When the question closes, focus
  // goes to the row's Undo after a removal, or back to its Remove after Cancel.
  const [confirming, setConfirming] = useState<string | null>(null);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const tableRef = useRef<HTMLTableElement>(null);
  const focusAfter = useRef<string | null>(null);
  useEffect(() => {
    if (confirming) {
      confirmRef.current?.focus();
    } else if (focusAfter.current) {
      tableRef.current?.querySelector<HTMLElement>(focusAfter.current)?.focus();
      focusAfter.current = null;
    }
  }, [confirming]);

  if (spaces.data === null) return null;
  const data = spaces.data;
  const busy = drafts.submitting === "CRE";

  const rows: Row[] = [];
  for (const rule of data?.rules ?? []) {
    const draft = drafts.changes.find((c): c is SpaceDraft => c.kind === "abtSpace" && c.ruleId === rule.id);
    const removing = drafts.changes.find((c) => c.kind === "deleteABTSpace" && c.ruleId === rule.id);
    const teamKey = draft?.input.teamKey ?? rule.team?.key ?? "";
    rows.push({
      key: rule.id,
      team: teamKey === "" ? null : (data?.abtTeams.find((t) => t.key === teamKey) ?? rule.team),
      options: draft?.input.options ?? rule.options,
      saved: rule,
      draft,
      removing,
    });
  }
  for (const c of drafts.changes) {
    if (c.kind !== "abtSpace" || c.ruleId) continue;
    rows.push({
      key: c.draftKey,
      team: data?.abtTeams.find((t) => t.key === c.input.teamKey) ?? null,
      options: c.input.options ?? [],
      draft: c,
    });
  }
  // Every ABT's spaces first, then by ABT, so an ABT's spaces sit together.
  rows.sort((a, b) => (a.team ? 1 : 0) - (b.team ? 1 : 0) || (a.team?.name ?? "").localeCompare(b.team?.name ?? ""));

  const sendTest = (rule: ABTAlertRule) => {
    setError(null);
    setNotice(null);
    const name = spaceTeamName(rule.team);
    test.mutate(rule.id, {
      onSuccess: (r) =>
        r.lastTestStatus === "delivered"
          ? setNotice(`Test card sent to the ${name} space.`)
          : setError(`Google Chat did not take the test card for the ${name} space. Check its webhook URL.`),
      onError: (e) => setError(e.message || "Could not send the test card. Try again in a few minutes."),
    });
  };

  const remove = (row: Row) => {
    setConfirming(null);
    if (!row.saved) return;
    // A removed space needs no pending edit: it would be sent first, and could
    // fail and stop the removal. The removal carries it, so Undo brings it
    // back even after the section was closed and opened again.
    let restores: ABTSpaceEdit | undefined;
    if (row.draft) {
      const { family, what, input, ruleId, draftKey } = row.draft;
      restores = { family, what, kind: "abtSpace", input, ruleId, draftKey };
      drafts.drop(row.draft.id);
    }
    const what = `ABT space for ${spaceTeamName(row.saved.team)} removed`;
    drafts.add({ family: "CRE", what, kind: "deleteABTSpace", ruleId: row.saved.id, restores });
    onSaved(what);
  };

  const summary = data
    ? `ABT case alerts · ${data.rules.length} ${data.rules.length === 1 ? "space" : "spaces"}`
    : "ABT case alerts";

  return (
    <CaseAlertSection id="CRE.abt" label="ABT case alerts" summary={summary} defaultOpen>
      <div className="abt-alerts">
        <div className="abt-head">
          <p className="cas-sub">Extra Google Chat spaces for an ABT&apos;s cases.</p>
          {data ? (
            <button
              type="button"
              className="btn sm primary"
              disabled={busy}
              onClick={(e) => {
                opener.current = e.currentTarget;
                setEditing("new");
              }}
            >
              + Add chat space
            </button>
          ) : null}
        </div>
        {spaces.isLoading ? <p className="cas-sub">Loading the ABT case alert spaces…</p> : null}
        {spaces.isError ? (
          <p className="ra-err" role="alert">
            Could not load the ABT case alert spaces. Reload the page to try again.
          </p>
        ) : null}
        {notice ? <Message className="cas-status ok" role="status" text={notice} onClose={() => setNotice(null)} /> : null}
        {error ? <Message className="ra-err" role="alert" text={error} onClose={() => setError(null)} /> : null}
        {data && rows.length === 0 ? (
          <p className="cas-sub cas-empty">No spaces yet. Add one to post an ABT&apos;s cases to a Google Chat space.</p>
        ) : null}
        {data && rows.length > 0 ? (
          <div className="abt-tbl-wrap">
            <table ref={tableRef} className="ra-tbl abt-rules" aria-label="ABT case alert spaces">
              <thead>
                <tr>
                  <th>ABT</th>
                  <th>Alerts</th>
                  <th>Google Chat space</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.key} className={row.removing ? "abt-removing" : undefined}>
                    <td className="abt-name">{spaceTeamName(row.team)}</td>
                    <td>{optionsText(row.options)}</td>
                    <td className="abt-space">
                      {row.saved?.hasWebhook ? <code>{row.saved.webhookHint}</code> : null}
                      {row.draft || row.removing ? (
                        <span className="abt-pending">
                          <span className="cas-chip">
                            {row.removing ? "Removed when you Submit" : row.saved ? "Change waits for Submit" : "New, waits for Submit"}
                          </span>
                          <button
                            type="button"
                            className="cas-link"
                            data-undo={row.key}
                            onClick={() => {
                              if (row.removing) {
                                drafts.drop(row.removing.id);
                                if (row.removing.kind === "deleteABTSpace" && row.removing.restores) {
                                  drafts.add(row.removing.restores);
                                }
                              }
                              if (row.draft) drafts.drop(row.draft.id);
                            }}
                          >
                            Undo
                          </button>
                        </span>
                      ) : null}
                    </td>
                    <td>
                      <div className="abt-acts">
                        {confirming === row.key && row.saved ? (
                          <>
                            <span className="cas-sub">Remove? Its alerts stop when you Submit.</span>
                            <button
                              ref={confirmRef}
                              type="button"
                              className="btn sm danger"
                              disabled={busy}
                              onClick={() => {
                                focusAfter.current = `[data-undo="${row.key}"]`;
                                remove(row);
                              }}
                            >
                              Remove
                            </button>
                            <button
                              type="button"
                              className="btn sm"
                              onClick={() => {
                                focusAfter.current = `[data-remove="${row.key}"]`;
                                setConfirming(null);
                              }}
                            >
                              Cancel
                            </button>
                          </>
                        ) : (
                          <>
                            <button
                              type="button"
                              className="btn sm"
                              disabled={busy || !!row.removing}
                              aria-label={`Edit the ${spaceTeamName(row.team)} space`}
                              onClick={(e) => {
                                opener.current = e.currentTarget;
                                setEditing(row);
                              }}
                            >
                              Edit
                            </button>
                            {row.saved ? (
                              <>
                                <button
                                  type="button"
                                  className="btn sm"
                                  disabled={!row.saved.hasWebhook || !!row.draft?.input.webhookUrl || test.isPending}
                                  title={row.draft?.input.webhookUrl ? "Submit the new webhook URL first" : undefined}
                                  aria-label={`Send a test card to the ${spaceTeamName(row.saved.team)} space`}
                                  onClick={() => row.saved && sendTest(row.saved)}
                                >
                                  {test.isPending && test.variables === row.saved.id ? "Sending…" : "Send test"}
                                </button>
                                <button
                                  type="button"
                                  className="btn sm danger"
                                  disabled={busy || !!row.removing}
                                  aria-label={`Remove the ${spaceTeamName(row.saved.team)} space`}
                                  data-remove={row.key}
                                  onClick={() => setConfirming(row.key)}
                                >
                                  Remove
                                </button>
                              </>
                            ) : null}
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
        {editing && data ? (
          <SpaceDialog
            row={editing === "new" ? undefined : editing}
            abtTeams={data.abtTeams}
            returnFocus={opener}
            onClose={() => setEditing(null)}
            onDone={(input) => {
              const row = editing === "new" ? undefined : editing;
              // Saving the dialog as the space already is adds no change (and
              // drops a pending one), so it never stamps who changed it.
              if (row?.saved && leavesAsSaved(input, row.saved)) {
                if (row.draft) drafts.drop(row.draft.id);
                return;
              }
              // The row's own team covers one that is no longer an ABT.
              const team =
                data.abtTeams.find((t) => t.key === input.teamKey) ??
                (row?.team?.key === input.teamKey ? (row?.team ?? null) : null);
              const name = spaceTeamName(team);
              const what = row?.saved ? `ABT space for ${name} changed` : `ABT space for ${name} added`;
              const draftKey = row?.draft?.draftKey ?? row?.saved?.id ?? nextNewKey(drafts.changes);
              drafts.add({ family: "CRE", what, kind: "abtSpace", input, ruleId: row?.saved?.id, draftKey });
              setNotice(null);
              setError(null);
              onSaved(what);
            }}
          />
        ) : null}
      </div>
    </CaseAlertSection>
  );
}

/** A key for a new space's draft. Drafts outlive this section (it unmounts when
 *  the SRE tab is open), so the key follows the drafts, not a counter here. */
/** Whether input leaves saved as it is: the same ABT, the same alerts with
 *  the same picks, and no new webhook URL. */
function leavesAsSaved(input: ABTAlertRuleInput, saved: ABTAlertRule): boolean {
  if (input.webhookUrl || (input.teamKey ?? "") !== (saved.team?.key ?? "")) return false;
  const key = (o: ABTAlertOption) =>
    `${o.kind}|${[...(o.severities ?? [])].sort().join(",")}|${[...(o.slaLevels ?? [])].sort((a, b) => a - b).join(",")}`;
  const mine = (input.options ?? []).map(key).sort();
  const theirs = saved.options.map(key).sort();
  return mine.length === theirs.length && mine.every((k, i) => k === theirs[i]);
}

function nextNewKey(changes: DraftChange[]): string {
  const used = changes.map((c) => (c.kind === "abtSpace" ? /^new-(\d+)$/.exec(c.draftKey)?.[1] : undefined));
  return `new-${Math.max(0, ...used.map(Number).filter(Number.isFinite)) + 1}`;
}

/** A test card's outcome, until the person closes it or does something else. */
function Message({ className, role, text, onClose }: { className: string; role: "status" | "alert"; text: string; onClose: () => void }): JSX.Element {
  return (
    <p className={`${className} abt-msg`} role={role}>
      <span>{text}</span>
      <button type="button" className="cas-x" aria-label="Dismiss" onClick={onClose}>
        ×
      </button>
    </p>
  );
}

interface SpaceDialogProps {
  /** The space being edited; none for a new one. */
  row?: Row;
  abtTeams: ABTAlertTeam[];
  returnFocus: RefObject<HTMLElement | null>;
  onClose: () => void;
  onDone: (input: ABTAlertRuleInput) => void;
}

/** An alert's picks. They are kept while the alert is off, so switching it
 *  back on restores them. Every severity ticked means every severity. */
interface Picks {
  severities: ABTAlertSeverity[];
  slaLevels: ABTAlertSLALevel[];
}

interface MatrixGroup {
  title: string;
  kinds: ABTAlertKindInfo[];
}

const GROUPS: MatrixGroup[] = [
  { title: "Cases", kinds: CASE_KINDS },
  { title: "Security reports", kinds: SECURITY_REPORT_KINDS },
  { title: "Escalations", kinds: [{ kind: "escalation", label: "Every escalation" }] },
];

const ALL_KINDS: ABTAlertKind[] = GROUPS.flatMap((g) => g.kinds.map((k) => k.kind));

const allPicks = (): Picks => ({ severities: [...SEVERITIES], slaLevels: [...SLA_LEVELS] });

function initialState(options: ABTAlertOption[] | undefined): { on: ABTAlertKind[]; picks: Record<ABTAlertKind, Picks> } {
  const picks = Object.fromEntries(ALL_KINDS.map((k) => [k, allPicks()])) as Record<ABTAlertKind, Picks>;
  if (!options) return { on: ["case_new", "case_wow"], picks };
  for (const o of options) {
    picks[o.kind] = {
      severities: o.severities.length ? o.severities : [...SEVERITIES],
      slaLevels: o.slaLevels.length ? o.slaLevels : [...SLA_LEVELS],
    };
  }
  return { on: options.map((o) => o.kind), picks };
}

const toggle = <T,>(list: T[], v: T): T[] => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);

/** Adds or edits one space as a pending change. The webhook URL is write-only,
 *  so on a saved space an empty box keeps the saved URL. */
function SpaceDialog({ row, abtTeams, returnFocus, onClose, onDone }: SpaceDialogProps): JSX.Element {
  const ids = useId();
  const titleId = `${ids}-title`;
  const [teamKey, setTeamKey] = useState(row?.team?.key ?? "");
  const [state, setState] = useState(() => initialState(row?.options));
  const [url, setUrl] = useState(row?.draft?.input.webhookUrl ?? "");
  const [error, setError] = useState<string | null>(null);
  const savedURL = !!row?.saved?.hasWebhook;

  const switchKind = (kind: ABTAlertKind) => setState((s) => ({ ...s, on: toggle(s.on, kind) }));
  const setPicks = (kind: ABTAlertKind, picks: Picks) => setState((s) => ({ ...s, picks: { ...s.picks, [kind]: picks } }));

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const value = url.trim();
    const options: ABTAlertOption[] = [];
    for (const kind of ALL_KINDS) {
      if (!state.on.includes(kind)) continue;
      const p = state.picks[kind];
      const name = optionName(kind);
      if (takesSeverities(kind) && p.severities.length === 0) return setError(`Pick a severity for ${name}, or switch it off.`);
      if (isSLAKind(kind) && p.slaLevels.length === 0) return setError(`Pick an SLA checkpoint for ${name}, or switch it off.`);
      options.push({
        kind,
        // Every severity is saved as none, so the space also takes cases whose
        // severity is unknown.
        severities:
          takesSeverities(kind) && p.severities.length < SEVERITIES.length
            ? SEVERITIES.filter((sev) => p.severities.includes(sev))
            : [],
        slaLevels: isSLAKind(kind) ? SLA_LEVELS.filter((l) => p.slaLevels.includes(l)) : [],
      });
    }
    if (options.length === 0) return setError("Switch on at least one alert.");
    if (!savedURL && !value) return setError("Paste the space's Google Chat webhook URL.");
    if (value && !value.startsWith(WEBHOOK_PREFIX)) {
      return setError(`That isn't a Google Chat webhook URL. Copy it again from the space: it starts with ${WEBHOOK_PREFIX}`);
    }
    onDone({ teamKey, options, ...(value ? { webhookUrl: value } : {}) });
    onClose();
  };

  return (
    <CaseAlertModal titleId={titleId} returnFocus={returnFocus} onClose={onClose}>
      <form className="cas-edit abt-rule-form" noValidate onSubmit={submit}>
        <h3 id={titleId}>{row ? `Edit the ${spaceTeamName(row.team)} space` : "Add an ABT chat space"}</h3>
        <label>
          <span>
            ABT
            <RequiredMark />
          </span>
          <span className="abt-select">
            <select value={teamKey} onChange={(e) => setTeamKey(e.target.value)}>
              <option value="">{ALL_ABT_TEAMS}</option>
              {abtTeams.map((t) => (
                <option key={t.key} value={t.key}>
                  {t.name}
                </option>
              ))}
              {/* A space keeps its team when a sync stops it being an ABT; without
                  this option the picker would show "All ABT teams" instead. */}
              {row?.team && !abtTeams.some((t) => t.key === row.team?.key) && (
                <option value={row.team.key}>{`${row.team.name} (no longer an ABT)`}</option>
              )}
            </select>
          </span>
        </label>
        <div className="abt-matrix-wrap">
          <table className="abt-matrix" aria-label="Alerts">
            <thead>
              <tr>
                <th scope="col" rowSpan={2} className="abt-col-alert">
                  Alerts
                  <RequiredMark />
                </th>
                <th scope="colgroup" colSpan={SEVERITIES.length}>
                  Severity
                </th>
                <th scope="colgroup" colSpan={SLA_LEVELS.length} className="abt-col-sla">
                  SLA checkpoint
                </th>
              </tr>
              <tr>
                {SEVERITIES.map((sev) => (
                  <th key={sev} scope="col" title={SEVERITY_NAMES[sev]}>
                    {sev}
                  </th>
                ))}
                {SLA_LEVELS.map((l, i) => (
                  <th key={l} scope="col" className={i === 0 ? "abt-col-sla" : undefined}>
                    {l}%
                  </th>
                ))}
              </tr>
            </thead>
            {GROUPS.map((g) => (
              <tbody key={g.title}>
                <tr className="abt-group">
                  <th scope="colgroup" colSpan={1 + SEVERITIES.length + SLA_LEVELS.length}>
                    {g.title}
                  </th>
                </tr>
                {g.kinds.map((k) => (
                  <MatrixRow
                    key={k.kind}
                    info={k}
                    group={g.title}
                    on={state.on.includes(k.kind)}
                    picks={state.picks[k.kind]}
                    onSwitch={() => switchKind(k.kind)}
                    onPicks={(p) => setPicks(k.kind, p)}
                  />
                ))}
              </tbody>
            ))}
          </table>
        </div>
        <div className="abt-field">
          <label>
            <span>
              Google Chat webhook URL
              {savedURL ? null : <RequiredMark />}
            </span>
            <input
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={url}
              aria-describedby={`${ids}-url-help`}
              onChange={(e) => setUrl(e.target.value)}
              placeholder={`${WEBHOOK_PREFIX}v1/spaces/…`}
            />
          </label>
          <p className="cp-help" id={`${ids}-url-help`}>
            {savedURL
              ? `Leave empty to keep the saved URL (${row?.saved?.webhookHint ?? "hidden"}).`
              : "In the space, open Apps & integrations, then Webhooks, and copy the URL. It's hidden once saved."}
          </p>
        </div>
        {error ? (
          <p className="cp-err" role="alert">
            {error}
          </p>
        ) : null}
        <div className="cp-modal-actions">
          <button type="button" className="btn sm" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn sm primary">
            Add to changes
          </button>
        </div>
      </form>
    </CaseAlertModal>
  );
}

/** How an alert is named in a message: "Cases: SLA alerts". */
function optionName(kind: ABTAlertKind): string {
  const g = GROUPS.find((x) => x.kinds.some((k) => k.kind === kind));
  const k = g?.kinds.find((x) => x.kind === kind);
  return g && k && g.title !== "Escalations" ? `${g.title}: ${k.label}` : "Escalations";
}

/** One alert: a switch, then a cell per severity and per SLA checkpoint. A cell
 *  that does not apply is blank; an off alert keeps its cells, disabled, so
 *  nothing moves when it is switched. */
function MatrixRow({
  info,
  group,
  on,
  picks,
  onSwitch,
  onPicks,
}: {
  info: ABTAlertKindInfo;
  group: string;
  on: boolean;
  picks: Picks;
  onSwitch: () => void;
  onPicks: (p: Picks) => void;
}): JSX.Element {
  const name = `${group}: ${info.label}`;
  const blank = (key: string, sla = false) => (
    <td key={key} className={sla ? "abt-col-sla" : undefined} aria-hidden="true" />
  );
  return (
    <tr className={on ? undefined : "abt-off"}>
      <td className="abt-col-alert">
        <label className="abt-switch">
          <input type="checkbox" role="switch" aria-label={name} checked={on} onChange={onSwitch} />
          <span>{info.label}</span>
        </label>
      </td>
      {SEVERITIES.map((sev) =>
        takesSeverities(info.kind) ? (
          <td key={sev}>
            <label className="abt-cell" title={SEVERITY_NAMES[sev]}>
              <input
                type="checkbox"
                aria-label={`${name} ${sev}`}
                disabled={!on}
                checked={picks.severities.includes(sev)}
                onChange={() => onPicks({ ...picks, severities: toggle(picks.severities, sev) })}
              />
            </label>
          </td>
        ) : (
          blank(sev)
        ),
      )}
      {SLA_LEVELS.map((l, i) =>
        isSLAKind(info.kind) ? (
          <td key={l} className={i === 0 ? "abt-col-sla" : undefined}>
            <label className="abt-cell">
              <input
                type="checkbox"
                aria-label={`${name} ${l}%`}
                disabled={!on}
                checked={picks.slaLevels.includes(l)}
                onChange={() => onPicks({ ...picks, slaLevels: toggle(picks.slaLevels, l) })}
              />
            </label>
          </td>
        ) : (
          blank(String(l), i === 0)
        ),
      )}
    </tr>
  );
}
