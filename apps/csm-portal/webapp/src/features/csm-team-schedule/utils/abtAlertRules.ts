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

import type { ABTAlertKind, ABTAlertOption, ABTAlertSeverity, ABTAlertSLALevel, ABTAlertTeam } from "../types";

export interface ABTAlertKindInfo {
  kind: ABTAlertKind;
  label: string;
}

/** The options under Cases, in the order they are offered. Each takes severities. */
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

/** The SLA checkpoints the alert service tracks, in percent of a clock. */
export const SLA_LEVELS: ABTAlertSLALevel[] = [50, 75, 100];

/** What each severity is called on a case. */
export const SEVERITY_NAMES: Record<ABTAlertSeverity, string> = {
  S0: "Catastrophic",
  S1: "Critical",
  S2: "High",
  S3: "Medium",
  S4: "Low",
};

export const takesSeverities = (kind: ABTAlertKind): boolean => kind.startsWith("case_");
export const isSLAKind = (kind: ABTAlertKind): boolean => kind.endsWith("_sla");

/** What the ABT choice offers for every ABT, and how such a space is named. */
export const ALL_ABT_TEAMS = "All ABT teams";

/** A space's ABT as people read it: its name, or "All ABT teams". */
export function spaceTeamName(team: ABTAlertTeam | null): string {
  return team ? team.name : ALL_ABT_TEAMS;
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
  if (isSLAKind(o.kind)) parts.push(`${o.slaLevels.join("/")}%`);
  return parts.filter(Boolean).join(" ");
}

/** A space's alerts in one line: "Cases: New S0–S2, WoW · Security reports: New · Escalations". */
export function optionsText(options: ABTAlertOption[]): string {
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
  ]
    .filter(Boolean)
    .join(" · ");
}
