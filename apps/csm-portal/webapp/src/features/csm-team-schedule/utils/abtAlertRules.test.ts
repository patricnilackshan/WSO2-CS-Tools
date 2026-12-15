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

import { describe, expect, it } from "vitest";
import type { ABTAlertKind, ABTAlertNotifyHours } from "../types";
import {
  SLA_LEVEL_CHOICES,
  coverageGaps,
  coverageText,
  hoursText,
  optionGroups,
  sameHours,
  spaceFor,
  spaceRank,
  spaceTeamName,
  takesSeverities,
  theSpace,
  type CoverageSpace,
} from "./abtAlertRules";

const draco = { key: "draco", name: "Draco" };

describe("a space's scope as people read it", () => {
  it("names one ABT, every ABT, or cases with no ABT", () => {
    expect(spaceTeamName(draco)).toBe("Draco");
    expect(spaceTeamName(null)).toBe("All ABT teams");
    expect(spaceTeamName(null, true)).toBe("No ABT assigned");
  });

  it("reads naturally in a sentence", () => {
    expect(theSpace(draco)).toBe("the Draco space");
    expect(theSpace(null)).toBe("the All ABT teams space");
    expect(theSpace(null, true)).toBe("the space for cases with no ABT");
    expect(spaceFor(null, true)).toBe("cases with no ABT");
    expect(spaceFor(draco)).toBe("Draco");
  });

  it("sorts every ABT's spaces first, then No ABT's, then each ABT's", () => {
    expect([spaceRank(draco), spaceRank(null, true), spaceRank(null)]).toEqual([2, 1, 0]);
  });
});

describe("alerts and checkpoints a space may take", () => {
  it("offers only the SLA checkpoints 50, 75, 80, 85, 90, 95 and 100", () => {
    expect(SLA_LEVEL_CHOICES).toEqual([50, 75, 80, 85, 90, 95, 100]);
  });

  it("takes no severities for Customer frustration, and lists it as its own group", () => {
    expect(takesSeverities("frustration")).toBe(false);
    expect(takesSeverities("case_new")).toBe(true);
    expect(optionGroups([{ kind: "frustration", severities: [], slaLevels: [] }])).toEqual([
      "Customer frustration",
    ]);
  });
});

describe("a space's hours as people read them", () => {
  it("names the zone, or says any time", () => {
    expect(hoursText({ from: "06:00", until: "21:00", timeZone: "Asia/Colombo" })).toBe("06:00–21:00 IST");
    expect(hoursText({ from: "21:00", until: "06:00", timeZone: "America/Los_Angeles" })).toBe("21:00–06:00 PT");
    expect(hoursText({ from: "09:00", until: "17:00", timeZone: "Asia/Kolkata" })).toBe("09:00–17:00 Asia/Kolkata");
    expect(hoursText(null)).toBe("Any time");
    expect(hoursText(undefined)).toBe("Any time");
  });

  it("compares hours, any time included", () => {
    const h = { from: "06:00", until: "21:00", timeZone: "Asia/Colombo" };
    expect(sameHours(h, { ...h })).toBe(true);
    expect(sameHours(h, { ...h, timeZone: "UTC" })).toBe(false);
    expect(sameHours(null, undefined)).toBe(true);
    expect(sameHours(h, null)).toBe(false);
  });
});

describe("hours with no space on duty", () => {
  const IST = "Asia/Colombo";
  const PT = "America/Los_Angeles";
  const hours = (from: string, until: string, timeZone = IST): ABTAlertNotifyHours => ({ from, until, timeZone });
  const at = (
    team: { key: string; name: string } | null,
    notifyHours: ABTAlertNotifyHours | null,
    kinds: ABTAlertKind[] = ["frustration"],
    noAbt = false,
  ): CoverageSpace => ({
    team,
    noAbt,
    notifyHours,
    options: kinds.map((kind) => ({ kind, severities: [], slaLevels: [] })),
  });
  // Midday in IST on each day; the IST day is what counts.
  const WINTER = new Date("2026-12-15T06:30:00Z");
  const SUMMER = new Date("2026-07-15T06:30:00Z");
  // US clocks go forward at 02:00 PT on 8 March 2026, 15:30 IST that day.
  const US_DST_DAY = new Date("2026-03-08T06:30:00Z");
  const text = (spaces: CoverageSpace[], now = WINTER) => coverageGaps(spaces, now).map(coverageText);

  it("reports a gap in IST, joined across midnight", () => {
    expect(text([at(draco, hours("06:00", "21:00"))])).toEqual([
      "Draco: Customer frustration has no space on duty 21:00–06:00 IST.",
    ]);
  });

  it("reads hours that wrap past midnight", () => {
    expect(text([at(draco, hours("21:00", "06:00"))])).toEqual([
      "Draco: Customer frustration has no space on duty 06:00–21:00 IST.",
    ]);
    expect(text([at(draco, hours("06:00", "21:00")), at(draco, hours("22:00", "02:00"))])).toEqual([
      "Draco: Customer frustration has no space on duty 02:00–06:00 and 21:00–22:00 IST.",
    ]);
  });

  it("warns of nothing when two spaces cover the whole day", () => {
    expect(text([at(draco, hours("06:00", "21:00")), at(draco, hours("21:00", "06:00"))])).toEqual([]);
  });

  it("warns of nothing when a space taking the alert has no hours", () => {
    expect(text([at(draco, hours("06:00", "21:00")), at(draco, null)])).toEqual([]);
    expect(text([at(draco, null)])).toEqual([]);
  });

  it("converts a PT space to IST for the date", () => {
    // In December PT is UTC-8: 07:30–16:30 PT is 21:00–06:00 IST.
    expect(text([at(draco, hours("07:30", "16:30", PT))], WINTER)).toEqual([
      "Draco: Customer frustration has no space on duty 06:00–21:00 IST.",
    ]);
    expect(text([at(draco, hours("06:00", "21:00")), at(draco, hours("07:30", "16:30", PT))], WINTER)).toEqual([]);
  });

  it("follows daylight saving time", () => {
    // In July PT is UTC-7: the same PT hours are 20:00–05:00 IST, an hour early.
    expect(text([at(draco, hours("06:00", "21:00")), at(draco, hours("07:30", "16:30", PT))], SUMMER)).toEqual([
      "Draco: Customer frustration has no space on duty 05:00–06:00 IST.",
    ]);
    // On the day the clocks change: until 06:00 IST it is the night before's
    // PST shift, and from 20:00 IST the first PDT one.
    expect(text([at(draco, hours("07:30", "16:30", PT))], US_DST_DAY)).toEqual([
      "Draco: Customer frustration has no space on duty 06:00–20:00 IST.",
    ]);
  });

  it("counts every-ABT spaces for each ABT, and reports them on their own", () => {
    const everyNight = at(null, hours("21:00", "06:00"));
    expect(text([at(draco, hours("06:00", "21:00")), everyNight])).toEqual([
      "All ABT teams: Customer frustration has no space on duty 06:00–21:00 IST.",
    ]);
  });

  it("keeps cases with no ABT apart from every ABT's", () => {
    expect(text([at(null, null), at(null, hours("06:00", "21:00"), ["frustration"], true)])).toEqual([
      "No ABT assigned: Customer frustration has no space on duty 21:00–06:00 IST.",
    ]);
  });

  it("looks at each alert on its own", () => {
    expect(
      text([at(draco, hours("06:00", "21:00"), ["frustration", "case_new"]), at(draco, null, ["case_new"])]),
    ).toEqual(["Draco: Customer frustration has no space on duty 21:00–06:00 IST."]);
    // An ABT with no space taking an alert is not warned about it.
    expect(text([at(draco, hours("06:00", "21:00"), ["case_new"])])).toEqual([
      "Draco: New cases has no space on duty 21:00–06:00 IST.",
    ]);
  });

  it("counts a zone the browser does not know as any time", () => {
    expect(text([at(draco, hours("06:00", "21:00", "Mars/Olympus_Mons"))])).toEqual([]);
  });
});
