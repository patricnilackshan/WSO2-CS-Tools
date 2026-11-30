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

import { act, fireEvent, render, screen, within } from "@testing-library/react";
import type { JSX } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import "@testing-library/jest-dom/vitest";
import type { ABTAlertOption, ABTAlertRule, ABTAlertRules } from "../types";
import { useCaseAlertDrafts } from "../utils/caseAlertDrafts";
import ABTCaseAlertSpaces from "./ABTCaseAlertSpaces";
import CaseAlertDraftsProvider from "./CaseAlertDraftsProvider";

const state: { data?: ABTAlertRules | null; isLoading: boolean; isError: boolean; testing?: string } = { isLoading: false, isError: false };
const create = vi.fn();
const update = vi.fn();
const remove = vi.fn();
const test = vi.fn();

vi.mock("../api/useABTAlertRules", () => ({
  useABTAlertRules: () => ({ data: state.data, isLoading: state.isLoading, isError: state.isError }),
  useCreateABTAlertRule: () => ({ mutateAsync: create, isPending: false }),
  useUpdateABTAlertRule: () => ({ mutateAsync: update, isPending: false }),
  useDeleteABTAlertRule: () => ({ mutateAsync: remove, isPending: false }),
  useTestABTAlertRule: () => ({ mutate: test, isPending: state.testing !== undefined, variables: state.testing }),
}));

// The provider also saves the other settings; none are changed here.
vi.mock("../api/useCaseAlertSettings", () => {
  const m = () => ({ mutateAsync: vi.fn(), isPending: false });
  return {
    useDeleteCaseAlertRoom: m,
    useDeleteCaseAlertRoute: m,
    useDeleteCaseAlertValue: m,
    useSaveCaseAlertRoom: m,
    useSaveCaseAlertRoute: m,
    useSaveCaseAlertValues: m,
    useSetCaseAlertWebhook: m,
  };
});

const ABTS = ["Atlas", "Castor", "Draco", "Phoenix", "Rigel", "Sirius", "Vega"].map((n) => ({ key: n.toLowerCase(), name: n }));
const WEBHOOK = "https://chat.googleapis.com/v1/spaces/AAAA/messages?key=k&token=t";

const space = (over: Partial<ABTAlertRule>): ABTAlertRule => ({
  id: "r1",
  team: { key: "draco", name: "Draco" },
  options: [
    { kind: "case_new", severities: [], slaLevels: [] },
    { kind: "case_wow", severities: [], slaLevels: [] },
  ],
  hasWebhook: true,
  webhookHint: "spaces/AAAA · …abcd",
  updatedBy: "rota.admin@example.test",
  updatedOn: "2026-11-18T00:00:00Z",
  ...over,
});

function setSpaces(rules: ABTAlertRule[]) {
  state.data = { rules, abtTeams: ABTS };
}

/** CRE settings' pending list and Submit, as the tab shows them. */
function Pending(): JSX.Element {
  const drafts = useCaseAlertDrafts();
  return (
    <div>
      <ul aria-label="Pending changes">
        {drafts.changes.map((c) => (
          <li key={c.id}>{c.what}</li>
        ))}
      </ul>
      <button type="button" onClick={() => void drafts.submit("CRE")}>
        Submit CRE changes
      </button>
    </div>
  );
}

const onSaved = vi.fn();

function renderSection() {
  return render(
    <CaseAlertDraftsProvider>
      <ABTCaseAlertSpaces onSaved={onSaved} />
      <Pending />
    </CaseAlertDraftsProvider>,
  );
}

const pending = () => within(screen.getByRole("list", { name: "Pending changes" })).queryAllByRole("listitem").map((li) => li.textContent);

/** Remove, then the row's own Remove that confirms it. */
function removeSpace(name: string) {
  fireEvent.click(screen.getByRole("button", { name: `Remove the ${name} space` }));
  fireEvent.click(screen.getByRole("button", { name: "Remove" }));
}

async function submit() {
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "Submit CRE changes" }));
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  window.localStorage.clear();
  state.isLoading = false;
  state.isError = false;
  state.testing = undefined;
  setSpaces([]);
});

/** An option with no severities or SLA levels. */
const none = (kind: ABTAlertOption["kind"]): ABTAlertOption => ({ kind, severities: [], slaLevels: [] });

describe("ABTCaseAlertSpaces", () => {
  it("lists every ABT's spaces first, then by ABT, with their alerts in one line and only a hint of the URL", () => {
    setSpaces([
      space({ id: "r1", team: { key: "vega", name: "Vega" } }),
      space({
        id: "r2",
        team: null,
        lastTestStatus: "delivered",
        options: [
          { kind: "case_new", severities: ["S0", "S1", "S2"], slaLevels: [] },
          { kind: "case_sla", severities: ["S0", "S3"], slaLevels: [75, 100] },
          none("security_report_new"),
          none("escalation"),
        ],
      }),
      space({ id: "r3" }),
    ]);
    renderSection();
    const rows = within(screen.getByRole("table", { name: "ABT case alert spaces" })).getAllByRole("row");
    expect(rows.map((r) => within(r).queryAllByRole("cell")[0]?.textContent)).toEqual([undefined, "All ABT teams", "Draco", "Vega"]);
    expect(within(rows[1]).getAllByRole("cell")[1]).toHaveTextContent(
      "Cases: New S0–S2, SLA alerts S0, S3 75/100% · Security reports: New · Escalations",
    );
    expect(within(rows[2]).getAllByRole("cell")[1]).toHaveTextContent(/^Cases: New, WoW$/);
    // A past test's result is not kept on the row: it goes stale.
    expect(rows[1]).not.toHaveTextContent("Test delivered");
    expect(rows[2]).toHaveTextContent("spaces/AAAA · …abcd");
    expect(document.body.textContent).not.toContain("token=");
    expect(document.querySelector("summary")).toHaveTextContent(/ABT case alerts.*3 spaces/);
  });

  it("shows nothing to somebody the server refused", () => {
    state.data = null;
    renderSection();
    expect(screen.queryByText(/ABT case alerts/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "+ Add chat space" })).not.toBeInTheDocument();
  });

  it("offers one ABT or All ABT teams, eight choices in all", () => {
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "+ Add chat space" }));
    const options = within(screen.getByRole("combobox", { name: /ABT/ })).getAllByRole("option");
    expect(options.map((o) => o.textContent)).toEqual(["All ABT teams", ...ABTS.map((t) => t.name)]);
  });

  it("lays every alert out in one grid: a switch per alert, its choices always shown and disabled while it is off", () => {
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "+ Add chat space" }));
    const dialog = screen.getByRole("dialog");
    const grid = within(dialog).getByRole("table", { name: "Alerts" });
    expect(within(grid).getAllByRole("switch").map((s) => s.getAttribute("aria-label"))).toEqual([
      "Cases: New",
      "Cases: WoW",
      "Cases: Severity changes",
      "Cases: SLA alerts",
      "Security reports: New",
      "Security reports: WoW",
      "Security reports: SLA alerts",
      "Escalations: Every escalation",
    ]);
    expect(within(grid).getByRole("switch", { name: "Cases: New" })).toBeChecked();
    expect(within(grid).getByLabelText("Cases: New S2")).toBeEnabled();
    // An off alert keeps its cells in place, disabled: nothing moves when it is switched on.
    expect(within(grid).getByLabelText("Cases: SLA alerts S0")).toBeDisabled();
    expect(within(grid).getByLabelText("Cases: SLA alerts 75%")).toBeDisabled();
    fireEvent.click(within(grid).getByRole("switch", { name: "Cases: SLA alerts" }));
    expect(within(grid).getByLabelText("Cases: SLA alerts 75%")).toBeEnabled();
    // Security reports and escalations have no severity cells; only SLA alerts have checkpoints.
    expect(within(grid).queryByLabelText("Security reports: New S0")).not.toBeInTheDocument();
    expect(within(grid).queryByLabelText("Security reports: New 50%")).not.toBeInTheDocument();
    expect(within(grid).getByLabelText("Security reports: SLA alerts 50%")).toBeInTheDocument();
    expect(within(grid).queryByLabelText("Escalations: Every escalation S0")).not.toBeInTheDocument();
  });

  it("keeps an alert's picks while it is switched off", () => {
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "+ Add chat space" }));
    const dialog = screen.getByRole("dialog");
    fireEvent.click(within(dialog).getByLabelText("Cases: New S4"));
    const newCases = within(dialog).getByRole("switch", { name: "Cases: New" });
    fireEvent.click(newCases);
    fireEvent.click(newCases);
    expect(within(dialog).getByLabelText("Cases: New S4")).not.toBeChecked();
    expect(within(dialog).getByLabelText("Cases: New S3")).toBeChecked();
  });

  it("adds a space as a pending change, saved with its options only on Submit CRE changes", async () => {
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "+ Add chat space" }));
    const dialog = screen.getByRole("dialog");
    fireEvent.change(within(dialog).getByRole("combobox", { name: /ABT/ }), { target: { value: "draco" } });
    for (const s of ["S3", "S4"]) fireEvent.click(within(dialog).getByLabelText(`Cases: New ${s}`));
    fireEvent.click(within(dialog).getByLabelText("Cases: Severity changes"));
    fireEvent.click(within(dialog).getByLabelText("Cases: SLA alerts"));
    fireEvent.click(within(dialog).getByLabelText("Cases: SLA alerts 50%"));
    fireEvent.click(within(dialog).getByLabelText("Security reports: New"));
    fireEvent.click(within(dialog).getByLabelText("Security reports: SLA alerts"));
    for (const l of ["50%", "75%"]) fireEvent.click(within(dialog).getByLabelText(`Security reports: SLA alerts ${l}`));
    fireEvent.click(within(dialog).getByLabelText("Escalations: Every escalation"));
    fireEvent.change(within(dialog).getByPlaceholderText(/v1\/spaces/), { target: { value: WEBHOOK } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Add to changes" }));

    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(pending()).toEqual(["ABT space for Draco added"]);
    expect(onSaved).toHaveBeenCalledWith("ABT space for Draco added");
    const row = within(screen.getByRole("table")).getAllByRole("row")[1];
    expect(row).toHaveTextContent("Draco");
    expect(row).toHaveTextContent("New, waits for Submit");
    expect(create).not.toHaveBeenCalled();

    await submit();
    expect(create).toHaveBeenCalledWith({
      teamKey: "draco",
      options: [
        { kind: "case_new", severities: ["S0", "S1", "S2"], slaLevels: [] },
        { kind: "case_wow", severities: [], slaLevels: [] },
        { kind: "case_severity_changed", severities: [], slaLevels: [] },
        { kind: "case_sla", severities: [], slaLevels: [75, 100] },
        { kind: "security_report_new", severities: [], slaLevels: [] },
        { kind: "security_report_sla", severities: [], slaLevels: [100] },
        { kind: "escalation", severities: [], slaLevels: [] },
      ],
      webhookUrl: WEBHOOK,
    });
    expect(pending()).toEqual([]);
  });

  it("keeps two new spaces for the same choice apart", async () => {
    renderSection();
    for (const hook of [WEBHOOK, WEBHOOK.replace("AAAA", "BBBB")]) {
      fireEvent.click(screen.getByRole("button", { name: "+ Add chat space" }));
      const dialog = screen.getByRole("dialog");
      fireEvent.change(within(dialog).getByPlaceholderText(/v1\/spaces/), { target: { value: hook } });
      fireEvent.click(within(dialog).getByRole("button", { name: "Add to changes" }));
    }
    expect(pending()).toEqual(["ABT space for All ABT teams added", "ABT space for All ABT teams added"]);
    await submit();
    expect(create).toHaveBeenCalledTimes(2);
    expect(create.mock.calls.map(([input]) => input.teamKey)).toEqual(["", ""]);
  });

  it("keeps new spaces apart when the section is closed and opened between them", async () => {
    const tree = (shown: boolean) => (
      <CaseAlertDraftsProvider>
        {shown ? <ABTCaseAlertSpaces onSaved={onSaved} /> : null}
        <Pending />
      </CaseAlertDraftsProvider>
    );
    const { rerender } = render(tree(true));
    const addSpace = (hook: string) => {
      fireEvent.click(screen.getByRole("button", { name: "+ Add chat space" }));
      const dialog = screen.getByRole("dialog");
      fireEvent.change(within(dialog).getByPlaceholderText(/v1\/spaces/), { target: { value: hook } });
      fireEvent.click(within(dialog).getByRole("button", { name: "Add to changes" }));
    };
    addSpace(WEBHOOK);
    rerender(tree(false));
    rerender(tree(true));
    addSpace(WEBHOOK.replace("AAAA", "BBBB"));
    expect(pending()).toHaveLength(2);
    await submit();
    expect(create).toHaveBeenCalledTimes(2);
  });

  it("shows a saved space's team that is no longer an ABT, and keeps it", async () => {
    setSpaces([space({ team: { key: "orion", name: "Orion" } })]);
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "Edit the Orion space" }));
    const picker = within(screen.getByRole("dialog")).getByRole("combobox", { name: /ABT/ });
    expect(picker).toHaveValue("orion");
    expect(within(picker).getByRole("option", { selected: true })).toHaveTextContent("Orion (no longer an ABT)");
    fireEvent.click(within(screen.getByRole("dialog")).getByLabelText("Cases: WoW"));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Add to changes" }));
    expect(pending()).toEqual(["ABT space for Orion changed"]);
  });

  it("changes a saved space, keeping its URL when the box is left empty", async () => {
    setSpaces([space({ options: [{ kind: "case_new", severities: ["S0"], slaLevels: [] }, none("case_wow")] })]);
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "Edit the Draco space" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Leave empty to keep the saved URL \(spaces\/AAAA/)).toBeInTheDocument();
    expect(within(dialog).getByLabelText("Cases: New S0")).toBeChecked();
    expect(within(dialog).getByLabelText("Cases: New S1")).not.toBeChecked();
    fireEvent.change(within(dialog).getByRole("combobox", { name: /ABT/ }), { target: { value: "" } });
    for (const s of ["S1", "S2", "S3", "S4"]) fireEvent.click(within(dialog).getByLabelText(`Cases: New ${s}`));
    fireEvent.click(within(dialog).getByLabelText("Cases: WoW"));
    fireEvent.click(within(dialog).getByRole("button", { name: "Add to changes" }));

    expect(pending()).toEqual(["ABT space for All ABT teams changed"]);
    const row = within(screen.getByRole("table")).getAllByRole("row")[1];
    expect(row).toHaveTextContent("All ABT teams");
    expect(row).toHaveTextContent("Change waits for Submit");

    await submit();
    expect(update).toHaveBeenCalledWith({
      id: "r1",
      input: { teamKey: "", options: [{ kind: "case_new", severities: [], slaLevels: [] }] },
    });
  });

  it("removes a saved space on Submit, and Undo takes the removal back", async () => {
    setSpaces([space({})]);
    renderSection();
    removeSpace("Draco");
    expect(pending()).toEqual(["ABT space for Draco removed"]);
    expect(screen.getByText("Removed when you Submit")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Undo" })).toHaveFocus();
    fireEvent.click(screen.getByRole("button", { name: "Undo" }));
    expect(pending()).toEqual([]);

    removeSpace("Draco");
    await submit();
    expect(remove).toHaveBeenCalledWith("r1");
  });

  it("brings back a pending edit when a removal is undone", () => {
    setSpaces([space({})]);
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "Edit the Draco space" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByLabelText("Cases: WoW"));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Add to changes" }));
    expect(pending()).toEqual(["ABT space for Draco changed"]);

    removeSpace("Draco");
    expect(pending()).toEqual(["ABT space for Draco removed"]);
    fireEvent.click(screen.getByRole("button", { name: "Undo" }));
    expect(pending()).toEqual(["ABT space for Draco changed"]);
  });

  it("brings back a pending edit on Undo after the section was closed and opened again", () => {
    setSpaces([space({})]);
    const view = renderSection();
    fireEvent.click(screen.getByRole("button", { name: "Edit the Draco space" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByLabelText("Cases: WoW"));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Add to changes" }));
    removeSpace("Draco");

    // Switching to SRE or the paging view unmounts the section; the pending
    // changes live above it and stay.
    view.rerender(
      <CaseAlertDraftsProvider>
        <Pending />
      </CaseAlertDraftsProvider>,
    );
    view.rerender(
      <CaseAlertDraftsProvider>
        <ABTCaseAlertSpaces onSaved={onSaved} />
        <Pending />
      </CaseAlertDraftsProvider>,
    );
    expect(pending()).toEqual(["ABT space for Draco removed"]);
    fireEvent.click(screen.getByRole("button", { name: "Undo" }));
    expect(pending()).toEqual(["ABT space for Draco changed"]);
  });

  it("adds no change when the dialog is saved as the space already is", () => {
    setSpaces([space({})]);
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "Edit the Draco space" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Add to changes" }));
    expect(pending()).toEqual([]);

    // Changing it and changing it back drops the pending change too.
    fireEvent.click(screen.getByRole("button", { name: "Edit the Draco space" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByLabelText("Cases: WoW"));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Add to changes" }));
    expect(pending()).toEqual(["ABT space for Draco changed"]);
    fireEvent.click(screen.getByRole("button", { name: "Edit the Draco space" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByLabelText("Cases: WoW"));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Add to changes" }));
    expect(pending()).toEqual([]);
  });

  it("asks before removing a space, and Cancel leaves it as it was", () => {
    setSpaces([space({})]);
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "Remove the Draco space" }));
    expect(screen.getByText("Remove? Its alerts stop when you Submit.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Remove" })).toHaveFocus();
    expect(pending()).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText("Remove? Its alerts stop when you Submit.")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Remove the Draco space" })).toHaveFocus();
    expect(pending()).toEqual([]);
  });

  it("drops a pending change to a space that is then removed", async () => {
    setSpaces([space({})]);
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "Edit the Draco space" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByLabelText("Cases: WoW"));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Add to changes" }));
    expect(screen.getByRole("button", { name: "Edit the Draco space" })).toHaveFocus();

    removeSpace("Draco");
    expect(pending()).toEqual(["ABT space for Draco removed"]);
    await submit();
    expect(update).not.toHaveBeenCalled();
    expect(remove).toHaveBeenCalledWith("r1");
  });

  it("holds Send test while a new webhook URL waits for Submit", () => {
    setSpaces([space({})]);
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "Edit the Draco space" }));
    const dialog = screen.getByRole("dialog");
    fireEvent.change(within(dialog).getByPlaceholderText(/v1\/spaces/), { target: { value: WEBHOOK.replace("AAAA", "BBBB") } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Add to changes" }));
    expect(screen.getByRole("button", { name: "Send a test card to the Draco space" })).toBeDisabled();
  });

  it("sends a test card to a saved space at once, and says how it went", () => {
    setSpaces([space({})]);
    renderSection();
    test.mockImplementationOnce((_id, opts) => opts.onSuccess({ lastTestStatus: "delivered" }));
    fireEvent.click(screen.getByRole("button", { name: "Send a test card to the Draco space" }));
    expect(test).toHaveBeenCalledWith("r1", expect.anything());
    expect(screen.getByRole("status")).toHaveTextContent("Test card sent to the Draco space.");
    expect(pending()).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();

    test.mockImplementationOnce((_id, opts) => opts.onSuccess({ lastTestStatus: "failed" }));
    fireEvent.click(screen.getByRole("button", { name: "Send a test card to the Draco space" }));
    expect(screen.getByRole("alert")).toHaveTextContent("Google Chat did not take the test card for the Draco space.");
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("says when a test card is on its way", () => {
    setSpaces([space({}), space({ id: "r2", team: { key: "vega", name: "Vega" } })]);
    state.testing = "r1";
    renderSection();
    expect(screen.getByRole("button", { name: "Send a test card to the Draco space" })).toHaveTextContent("Sending…");
    expect(screen.getByRole("button", { name: "Send a test card to the Vega space" })).toHaveTextContent("Send test");
  });

  it("says when the spaces are loading or could not be loaded", () => {
    state.data = undefined;
    state.isLoading = true;
    const { rerender } = renderSection();
    expect(screen.getByText("Loading the ABT case alert spaces…")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "+ Add chat space" })).not.toBeInTheDocument();

    state.isLoading = false;
    state.isError = true;
    rerender(
      <CaseAlertDraftsProvider>
        <ABTCaseAlertSpaces onSaved={onSaved} />
        <Pending />
      </CaseAlertDraftsProvider>,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Could not load the ABT case alert spaces. Reload the page to try again.");
  });

  it("says how to add the first space", () => {
    renderSection();
    expect(screen.getByText(/No spaces yet\. Add one/)).toBeInTheDocument();
  });

  it("refuses a space without an alert, an alert with nothing picked, or a bad URL", () => {
    renderSection();
    fireEvent.click(screen.getByRole("button", { name: "+ Add chat space" }));
    const dialog = screen.getByRole("dialog");
    const add = () => fireEvent.click(within(dialog).getByRole("button", { name: "Add to changes" }));
    add();
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Paste the space's Google Chat webhook URL");
    fireEvent.change(within(dialog).getByPlaceholderText(/v1\/spaces/), { target: { value: "https://example.com/hook" } });
    add();
    expect(within(dialog).getByRole("alert")).toHaveTextContent("isn't a Google Chat webhook URL");
    fireEvent.change(within(dialog).getByPlaceholderText(/v1\/spaces/), { target: { value: WEBHOOK } });

    for (const s of ["S0", "S1", "S2", "S3", "S4"]) fireEvent.click(within(dialog).getByLabelText(`Cases: New ${s}`));
    add();
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Pick a severity for Cases: New, or switch it off.");
    fireEvent.click(within(dialog).getByLabelText("Cases: New"));

    fireEvent.click(within(dialog).getByLabelText("Security reports: SLA alerts"));
    for (const l of ["50%", "75%", "100%"]) fireEvent.click(within(dialog).getByLabelText(`Security reports: SLA alerts ${l}`));
    add();
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Pick an SLA checkpoint for Security reports: SLA alerts, or switch it off.");
    fireEvent.click(within(dialog).getByLabelText("Security reports: SLA alerts"));

    fireEvent.click(within(dialog).getByLabelText("Cases: WoW"));
    add();
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Switch on at least one alert.");
    expect(pending()).toEqual([]);
  });
});
