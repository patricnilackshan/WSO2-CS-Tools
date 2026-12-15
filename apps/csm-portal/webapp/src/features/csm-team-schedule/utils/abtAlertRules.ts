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

import type {
  ABTAlertKind,
  ABTAlertNotifyHours,
  ABTAlertOption,
  ABTAlertSeverity,
  ABTAlertSLALevel,
  ABTAlertTeam,
} from "../types";

export interface ABTAlertKindInfo {
  kind: ABTAlertKind;
  label: string;
}

/** The options under Cases, in the order they are offered. All take
 *  severities (takesSeverities). */
export const CASE_KINDS: ABTAlertKindInfo[] = [
  { kind: "case_new", label: "New" },
  { kind: "case_wow", label: "WoW" },
  { kind: "case_severity_changed", label: "Severity changes" },
  { kind: "case_sla", label: "SLA alerts" },
];

/** The options under Security reports. They carry no severity. */
export const SECURITY_REPORT_KINDS: ABTAlertKindInfo[] = [
  { kind: "security_report_new", label: "New" },
  { kind: "security_report_wow", label: "WoW" },
  { kind: "security_report_sla", label: "SLA alerts" },
];

export const SEVERITIES: ABTAlertSeverity[] = ["S0", "S1", "S2", "S3", "S4"];

/** The checkpoints an SLA alert may pick, in percent of a clock (100 is the
 *  breach). entity-service refuses any other level. */
export const SLA_LEVEL_CHOICES: ABTAlertSLALevel[] = [50, 75, 80, 85, 90, 95, 100];

/** What a newly switched-on SLA alert starts with. */
export const DEFAULT_SLA_LEVELS: ABTAlertSLALevel[] = [50, 75, 100];

/** How many checkpoints one SLA alert may have (entity-service checks it too). */
export const MAX_SLA_LEVELS = 3;
/** MAX_SLA_LEVELS in words, as the dialog says it ("three max"). */
export const MAX_SLA_LEVELS_WORD = "three";

export const isSLALevel = (l: ABTAlertSLALevel): boolean => SLA_LEVEL_CHOICES.includes(l);

/** What each severity is called on a case. */
export const SEVERITY_NAMES: Record<ABTAlertSeverity, string> = {
  S0: "Catastrophic",
  S1: "Critical",
  S2: "High",
  S3: "Medium",
  S4: "Low",
};

/** Case alerts (case_*) take severities; Escalations and Customer frustration do not. */
export const takesSeverities = (kind: ABTAlertKind): boolean => kind.startsWith("case_");
export const isSLAKind = (kind: ABTAlertKind): boolean => kind.endsWith("_sla");

/** What the ABT choice offers for every ABT, and how such a space is named. */
export const ALL_ABT_TEAMS = "All ABT teams";

/** What the ABT choice offers for cases with no ABT team, and how such a
 *  space is named. */
export const NO_ABT = "No ABT assigned";

/** A space's ABT as people read it: its name, "All ABT teams", or "No ABT
 *  assigned". */
export function spaceTeamName(team: ABTAlertTeam | null, noAbt = false): string {
  if (noAbt) return NO_ABT;
  return team ? team.name : ALL_ABT_TEAMS;
}

/** A space in a sentence: "the Draco space", "the All ABT teams space", "the
 *  space for cases with no ABT". */
export function theSpace(team: ABTAlertTeam | null, noAbt = false): string {
  return noAbt ? "the space for cases with no ABT" : `the ${spaceTeamName(team)} space`;
}

/** Whose cases a space gets, after "ABT space for": "Draco", "All ABT teams",
 *  "cases with no ABT". */
export function spaceFor(team: ABTAlertTeam | null, noAbt = false): string {
  return noAbt ? "cases with no ABT" : spaceTeamName(team);
}

/** Where a space sorts in the table: every ABT's, then No ABT's, then each ABT's. */
export function spaceRank(team: ABTAlertTeam | null, noAbt = false): number {
  return noAbt ? 1 : team ? 2 : 0;
}

/** "S0–S2" for a run, "S0, S3" otherwise; "" for every severity. */
export function severitiesText(s: ABTAlertSeverity[]): string {
  if (s.length === 0 || s.length === SEVERITIES.length) return "";
  const idx = s.map((x) => SEVERITIES.indexOf(x)).sort((a, b) => a - b);
  const run = idx.length > 1 && idx.every((v, i) => i === 0 || v === idx[i - 1] + 1);
  return run ? `${SEVERITIES[idx[0]]}–${SEVERITIES[idx[idx.length - 1]]}` : idx.map((i) => SEVERITIES[i]).join(", ");
}

function optionText(o: ABTAlertOption, label: string): string {
  const parts = [label];
  if (takesSeverities(o.kind)) parts.push(severitiesText(o.severities));
  if (isSLAKind(o.kind)) parts.push(`${[...o.slaLevels].sort((a, b) => a - b).join("/")}%`);
  return parts.filter(Boolean).join(" ");
}

/** A space's alerts, one entry per group:
 *  ["Cases: New S0–S2, WoW", "Security reports: New", "Escalations",
 *  "Customer frustration"]. */
export function optionGroups(options: ABTAlertOption[]): string[] {
  const byKind = new Map(options.map((o) => [o.kind, o]));
  const group = (title: string, kinds: ABTAlertKindInfo[]) => {
    const items = kinds.flatMap((k) => {
      const o = byKind.get(k.kind);
      return o ? [optionText(o, k.label)] : [];
    });
    return items.length ? `${title}: ${items.join(", ")}` : "";
  };
  return [
    group("Cases", CASE_KINDS),
    group("Security reports", SECURITY_REPORT_KINDS),
    byKind.has("escalation") ? "Escalations" : "",
    byKind.has("frustration") ? "Customer frustration" : "",
  ].filter(Boolean);
}


/** An alert named on its own, as the coverage warning says it. */
export const KIND_NAMES: Record<ABTAlertKind, string> = {
  case_new: "New cases",
  case_wow: "Case WoW",
  case_severity_changed: "Case severity changes",
  case_sla: "Case SLA alerts",
  frustration: "Customer frustration",
  security_report_new: "New security reports",
  security_report_wow: "Security report WoW",
  security_report_sla: "Security report SLA alerts",
  escalation: "Escalations",
};

/** The time zones a space's hours may be in, as the dialog offers them. */
export const TIME_ZONES: { zone: string; short: string; label: string }[] = [
  { zone: "Asia/Colombo", short: "IST", label: "IST (Asia/Colombo)" },
  { zone: "America/Los_Angeles", short: "PT", label: "PT (America/Los_Angeles)" },
  { zone: "America/New_York", short: "ET", label: "ET (America/New_York)" },
  { zone: "UTC", short: "UTC", label: "UTC" },
  { zone: "Europe/London", short: "UK", label: "UK (Europe/London)" },
];

/** A newly switched-on space's hours: the LK ABTs' working day. */
export const DEFAULT_NOTIFY_HOURS: ABTAlertNotifyHours = { from: "06:00", until: "21:00", timeZone: "Asia/Colombo" };

/** A zone as the list shows it: "IST", "PT"; any other IANA name as itself. */
export function zoneShort(zone: string): string {
  return TIME_ZONES.find((z) => z.zone === zone)?.short ?? zone;
}

/** A space's hours as the list shows them: "06:00–21:00 IST", or "Any time". */
export function hoursText(h: ABTAlertNotifyHours | null | undefined): string {
  return h ? `${h.from}–${h.until} ${zoneShort(h.timeZone)}` : "Any time";
}

/** Whether two spaces' hours are the same (both any time included). */
export function sameHours(a: ABTAlertNotifyHours | null | undefined, b: ABTAlertNotifyHours | null | undefined): boolean {
  if (!a || !b) return !a && !b;
  return a.from === b.from && a.until === b.until && a.timeZone === b.timeZone;
}

/** "HH:MM" as minutes after midnight; NaN when it is not a time. */
function clockMinutes(hhmm: string): number {
  const m = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(hhmm);
  return m ? Number(m[1]) * 60 + Number(m[2]) : NaN;
}

/** Whether a clock time (minutes after midnight) is inside [from, until),
 *  wrapping past midnight when until is before from. */
function inWindow(m: number, from: number, until: number): boolean {
  return from < until ? m >= from && m < until : m >= from || m < until;
}

const MINUTES_PER_DAY = 24 * 60;
/** IST (Asia/Colombo) is UTC+05:30 all year. */
const IST_OFFSET_MINUTES = 330;

/** The IST calendar day that holds now, as its first instant (ms). */
function istDayStart(now: Date): number {
  const ist = new Date(now.getTime() + IST_OFFSET_MINUTES * 60_000);
  return Date.UTC(ist.getUTCFullYear(), ist.getUTCMonth(), ist.getUTCDate()) - IST_OFFSET_MINUTES * 60_000;
}

/** For each minute of the IST day starting at dayStart, the clock time in zone
 *  (minutes after midnight), so a DST change on that day is taken into account.
 *  Null when the zone is not one the browser knows. */
function zoneClock(zone: string, dayStart: number): number[] | null {
  let fmt: Intl.DateTimeFormat;
  try {
    fmt = new Intl.DateTimeFormat("en-GB", { timeZone: zone, hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  } catch {
    return null;
  }
  const out: number[] = new Array<number>(MINUTES_PER_DAY);
  for (let i = 0; i < MINUTES_PER_DAY; i++) {
    const parts = fmt.formatToParts(new Date(dayStart + i * 60_000));
    const hour = Number(parts.find((p) => p.type === "hour")?.value);
    const minute = Number(parts.find((p) => p.type === "minute")?.value);
    out[i] = (hour % 24) * 60 + minute;
  }
  return out;
}

/** A space as the coverage warning reads it. */
export interface CoverageSpace {
  team: ABTAlertTeam | null;
  noAbt?: boolean;
  options: ABTAlertOption[];
  notifyHours?: ABTAlertNotifyHours | null;
}

/** An alert some scope has spaces for, but none on duty in gaps: IST clock
 *  ranges [from, until) in minutes after midnight, one that runs past midnight
 *  kept whole (until < from). */
export interface CoverageGap {
  /** "Draco", "All ABT teams" or "No ABT assigned". */
  scope: string;
  kind: ABTAlertKind;
  gaps: [number, number][];
}

/**
 * Where an alert has no space on duty, in IST on the IST day that holds now.
 * For each ABT with a space of its own taking an alert, the union of the hours
 * of those spaces and of the every-ABT spaces taking it; for every ABT (their
 * spaces alone) and for cases with no ABT likewise. A space with no hours is on
 * duty all day, so only a scope whose every space has hours can have a gap.
 * Severities and SLA checkpoints are not compared. A zone the browser does not
 * know counts as any time, as the alert service treats one it cannot load.
 */
export function coverageGaps(spaces: CoverageSpace[], now: Date): CoverageGap[] {
  const dayStart = istDayStart(now);
  const clocks = new Map<string, number[] | null>();
  const clockOf = (zone: string) => {
    if (!clocks.has(zone)) clocks.set(zone, zoneClock(zone, dayStart));
    return clocks.get(zone) ?? null;
  };
  // The IST minutes of the day a space is on duty; null is all of them.
  const onDuty = (s: CoverageSpace): boolean[] | null => {
    const h = s.notifyHours;
    if (!h) return null;
    const from = clockMinutes(h.from);
    const until = clockMinutes(h.until);
    const clock = clockOf(h.timeZone);
    if (!clock || Number.isNaN(from) || Number.isNaN(until) || from === until) return null;
    return clock.map((m) => inWindow(m, from, until));
  };

  const every = spaces.filter((s) => !s.noAbt && !s.team);
  const scopes: { scope: string; own: CoverageSpace[]; shared: CoverageSpace[] }[] = [];
  if (every.length) scopes.push({ scope: ALL_ABT_TEAMS, own: every, shared: [] });
  const noAbt = spaces.filter((s) => s.noAbt);
  if (noAbt.length) scopes.push({ scope: NO_ABT, own: noAbt, shared: [] });
  const byTeam = new Map<string, { name: string; list: CoverageSpace[] }>();
  for (const s of spaces) {
    if (s.noAbt || !s.team) continue;
    const t = byTeam.get(s.team.key) ?? { name: s.team.name, list: [] };
    t.list.push(s);
    byTeam.set(s.team.key, t);
  }
  for (const t of [...byTeam.values()].sort((a, b) => a.name.localeCompare(b.name))) {
    scopes.push({ scope: t.name, own: t.list, shared: every });
  }

  const kinds = Object.keys(KIND_NAMES) as ABTAlertKind[];
  const out: CoverageGap[] = [];
  for (const { scope, own, shared } of scopes) {
    for (const kind of kinds) {
      const takes = (s: CoverageSpace) => s.options.some((o) => o.kind === kind);
      if (!own.some(takes)) continue;
      const covered = new Array<boolean>(MINUTES_PER_DAY).fill(false);
      let allDay = false;
      for (const s of [...own, ...shared].filter(takes)) {
        const duty = onDuty(s);
        if (!duty) {
          allDay = true;
          break;
        }
        duty.forEach((d, i) => {
          if (d) covered[i] = true;
        });
      }
      if (allDay) continue;
      const gaps = gapRanges(covered);
      if (gaps.length) out.push({ scope, kind, gaps });
    }
  }
  return out;
}

/** The uncovered runs of a day's minutes, a run at the end joined to one at
 *  the start as a single range past midnight. */
function gapRanges(covered: boolean[]): [number, number][] {
  const runs: [number, number][] = [];
  let start = -1;
  covered.forEach((c, i) => {
    if (!c && start < 0) start = i;
    if (c && start >= 0) {
      runs.push([start, i]);
      start = -1;
    }
  });
  if (start >= 0) runs.push([start, MINUTES_PER_DAY]);
  if (runs.length > 1 && runs[0][0] === 0 && runs[runs.length - 1][1] === MINUTES_PER_DAY) {
    const last = runs.pop() as [number, number];
    runs[0] = [last[0], runs[0][1]];
  }
  return runs.map(([a, b]) => [a, b % MINUTES_PER_DAY]);
}

const clockText = (m: number) => `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;

/** A gap as the warning says it: "Draco: Customer frustration has no space on
 *  duty 21:00–06:00 IST." */
export function coverageText(g: CoverageGap): string {
  const ranges = g.gaps.map(([a, b]) => `${clockText(a)}–${clockText(b)}`);
  const list = ranges.length > 1 ? `${ranges.slice(0, -1).join(", ")} and ${ranges[ranges.length - 1]}` : ranges[0];
  return `${g.scope}: ${KIND_NAMES[g.kind]} has no space on duty ${list} IST.`;
}
