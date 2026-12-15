// Copyright (c) 2026 WSO2 LLC. (https://www.wso2.com).
//
// WSO2 LLC. licenses this file to you under the Apache License,
// Version 2.0 (the "License"); you may not use this file except
// in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package dispatch

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/abtalerts"
	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/apierror"
	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/chataudience"
	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/escalation"
	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/eventbus"
	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/notifications"
)

// The frustration test spaces: Draco's LK space 06:00-21:00 IST, an
// every-ABT America space 21:00-06:00 IST, a Vega space at any time, a Draco
// space that does not take frustration, and the No ABT assigned space.
var (
	frustLK      = abtalerts.AudienceFor("https://chat.googleapis.com/v1/spaces/frust-lk")
	frustAmerica = abtalerts.AudienceFor("https://chat.googleapis.com/v1/spaces/frust-america")
	frustVega    = abtalerts.AudienceFor("https://chat.googleapis.com/v1/spaces/frust-vega")
	frustNoABT   = abtalerts.AudienceFor("https://chat.googleapis.com/v1/spaces/frust-noabt")
)

// istDay (11:00 IST, a Wednesday) and istNight (22:00 IST, the same
// Wednesday: inside the Americas coverage window, not a weekend).
var (
	istDay   = weekdayDaytime
	istNight = time.Date(2026, time.October, 14, 16, 30, 0, 0, time.UTC)
)

func frustrationRules() *abtalerts.Store {
	frust := []abtalerts.Option{{Kind: "frustration"}}
	var st abtalerts.Store
	st.Replace(abtalerts.NewSet([]abtalerts.Rule{
		{ID: "f-lk", Teams: []string{"Draco"}, WebhookURL: "https://chat.googleapis.com/v1/spaces/frust-lk",
			Options: frust, NotifyHours: &abtalerts.NotifyHours{From: "06:00", Until: "21:00", TimeZone: "Asia/Colombo"}},
		{ID: "f-america", Teams: []string{"Atlas", "Draco", "Vega"}, WebhookURL: "https://chat.googleapis.com/v1/spaces/frust-america",
			Options: frust, NotifyHours: &abtalerts.NotifyHours{From: "21:00", Until: "06:00", TimeZone: "Asia/Colombo"}},
		{ID: "f-vega", Teams: []string{"Vega"}, WebhookURL: "https://chat.googleapis.com/v1/spaces/frust-vega", Options: frust},
		{ID: "f-draco-new", Teams: []string{"Draco"}, WebhookURL: "https://chat.googleapis.com/v1/spaces/draco",
			Options: []abtalerts.Option{{Kind: "case_new"}, {Kind: "case_wow"}}},
		{ID: "f-noabt", NoABT: true, WebhookURL: "https://chat.googleapis.com/v1/spaces/frust-noabt", Options: frust},
	}))
	return &st
}

const frustrationComment = "this is unacceptable, still no update"

// frustrationRecord is a customer's comment on CASE-1; extra is appended to
// the payload (`,"abtTeam":"Draco"`).
func frustrationRecord(extra string) eventbus.Record {
	value := `{"type":"case.comment_added","entityId":"CASE-1","payload":{"name":"Commenter","projectId":"PROJ-1",` +
		`"caseId":"CASE-1","caseNumber":"CS0001","wso2CaseId":"WSO2-1","caseTitle":"Gateway down",` +
		`"caseComment":"` + frustrationComment + `","commentId":"C-1","recipients":["test-recipient@example.com"],` +
		`"authorEmail":"customer@acme.com","product":"WSO2 API Manager"` + extra + `}}`
	return eventbus.Record{Topic: "case-events", Partition: 1, Offset: 9, Value: []byte(value)}
}

type frustrationSetup struct {
	d        *Dispatcher
	chat     *mockGoogleChatSender
	email    *mockEmailSender
	detector *mockEscalationDetector
}

// newFrustrationDispatcher wires frustration detection (flagging every
// comment unless shouldAlert is false) at time at, with every team space
// configured, and ABT cards on when abt is set.
func newFrustrationDispatcher(t *testing.T, at time.Time, abt, shouldAlert bool) frustrationSetup {
	t.Helper()
	s := frustrationSetup{
		chat:  &mockGoogleChatSender{hasAudienceSpace: func(string) bool { return true }},
		email: &mockEmailSender{},
		detector: &mockEscalationDetector{result: escalation.Result{
			IsFrustrated: shouldAlert, FrustratedLevel: 0.91, Reason: "Repeated unanswered follow-ups", ShouldAlert: shouldAlert,
		}},
	}
	s.d = NewDispatcher(s.email, s.chat, &mockCallSender{}, &mockLinkResolver{isCustomer: true}, true, false, nil, true, "", nil).
		WithFrustrationDetection(s.detector)
	s.d.now = func() time.Time { return at }
	if abt {
		s.d.WithABTAlerts(frustrationRules())
		t.Cleanup(func() { s.d.StopABTPosts(context.Background()) })
	}
	return s
}

func (s frustrationSetup) frustrationCalls() []sentFrustrationAlert {
	s.chat.mu.Lock()
	defer s.chat.mu.Unlock()
	return append([]sentFrustrationAlert(nil), s.chat.frustrationCalls...)
}

// A flagged comment posts the "Customer frustration" card to the case ABT's
// spaces that take it and are on duty (LK by day, America by night), never
// to another ABT's space or one without the option, and the existing
// frustration alerts are exactly what they are with ABT cards off.
func TestDispatcher_Handle_CommentAdded_FrustrationABTCard(t *testing.T) {
	tests := []struct {
		name  string
		at    time.Time
		extra string
		want  []string
	}{
		{"Draco by day reaches the LK space", istDay, `,"team":"Draco","abtTeam":"Draco"`, []string{frustLK}},
		{"Draco by night reaches the America space", istNight, `,"team":"Draco","abtTeam":"Draco"`, []string{frustAmerica}},
		{"abtTeam wins over team", istDay, `,"team":"Castor","abtTeam":"Draco"`, []string{frustLK}},
		{"team is used without abtTeam (older entity-service)", istDay, `,"team":"Draco"`, []string{frustLK}},
		{"Vega by day reaches only its any-time space", istDay, `,"team":"Vega","abtTeam":"Vega"`, []string{frustVega}},
		{"Vega by night adds America", istNight, `,"team":"Vega","abtTeam":"Vega"`, []string{frustAmerica, frustVega}},
		{"confirmed no ABT reaches the No ABT space", istDay, `,"noAbt":true`, []string{frustNoABT}},
		{"unknown team reaches nothing", istDay, ``, nil},
		{"a security report is a case", istDay, `,"abtTeam":"Draco","caseType":"SECURITY_REPORT_ANALYSIS"`, []string{frustLK}},
		{"an explicit CASE type", istDay, `,"abtTeam":"Draco","caseType":"CASE"`, []string{frustLK}},
		{"an engagement gets none", istDay, `,"abtTeam":"Draco","caseType":"ENGAGEMENT","engagementType":"consultancy"`, nil},
		{"a migration engagement gets none", istDay, `,"abtTeam":"Draco","caseType":"ENGAGEMENT","engagementType":"migration"`, nil},
		{"a lowercase engagement gets none", istDay, `,"abtTeam":"Draco","caseType":" engagement "`, nil},
		{"a service request gets none", istDay, `,"abtTeam":"Draco","caseType":"SERVICE_REQUEST"`, nil},
		{"an announcement gets none", istDay, `,"abtTeam":"Draco","caseType":"ANNOUNCEMENT"`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			record := frustrationRecord(tt.extra)
			with := newFrustrationDispatcher(t, tt.at, true, true)
			if err := with.d.handleAndWait(context.Background(), record); err != nil {
				t.Fatalf("Handle: %v", err)
			}
			if got := abtAudiences(with.chat); !sameAudiences(got, tt.want) {
				t.Errorf("ABT cards = %v, want %v", got, tt.want)
			}

			// The existing frustration alerts: identical calls to a
			// dispatcher with ABT cards off.
			without := newFrustrationDispatcher(t, tt.at, false, true)
			if err := without.d.Handle(context.Background(), record); err != nil {
				t.Fatalf("Handle without ABT: %v", err)
			}
			got, want := with.frustrationCalls(), without.frustrationCalls()
			if len(want) == 0 {
				t.Fatal("the existing frustration path sent nothing; the test is not exercising it")
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("frustration alerts with ABT on = %+v, want exactly %+v", got, want)
			}
		})
	}
}

// The existing routing is still exercised by the cases above: by night the
// Americas coverage audience is there, and a migration engagement adds
// Migration, with or without ABT cards.
func TestDispatcher_Handle_CommentAdded_FrustrationAudiencesUnchanged(t *testing.T) {
	night := newFrustrationDispatcher(t, istNight, true, true)
	if err := night.d.handleAndWait(context.Background(), frustrationRecord(`,"team":"Draco","abtTeam":"Draco"`)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	var americas bool
	for _, c := range night.frustrationCalls() {
		americas = americas || c.audience == chataudience.Americas
	}
	if !americas {
		t.Errorf("night frustration alerts = %+v, want the Americas coverage audience", night.frustrationCalls())
	}
	migration := newFrustrationDispatcher(t, istDay, true, true)
	if err := migration.d.handleAndWait(context.Background(),
		frustrationRecord(`,"team":"Draco","abtTeam":"Draco","caseType":"ENGAGEMENT","engagementType":"migration"`)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	var migrationSent bool
	for _, c := range migration.frustrationCalls() {
		migrationSent = migrationSent || c.audience == chataudience.Migration
	}
	if !migrationSent {
		t.Errorf("migration frustration alerts = %+v, want the Migration audience", migration.frustrationCalls())
	}
}

// The card: amber "Customer frustration" heading, team, product, the linked
// case reference and title; no severity or project (the event has neither),
// and never the comment or the detector's reason.
func TestDispatcher_Handle_CommentAdded_FrustrationABTCardFields(t *testing.T) {
	s := newFrustrationDispatcher(t, istDay, true, true)
	if err := s.d.handleAndWait(context.Background(), frustrationRecord(`,"abtTeam":"Draco"`)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	s.chat.mu.Lock()
	calls := append([]sentABTAlert(nil), s.chat.abtCalls...)
	s.chat.mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("ABT cards = %d, want 1", len(calls))
	}
	want := notifications.ABTCaseAlert{
		Heading: "Customer frustration", HeadingColor: abtWoWColor, Team: "Draco",
		ProductName: "WSO2 API Manager", CaseNumber: "CS0001", WSO2CaseID: "WSO2-1",
		CaseTitle: "Gateway down", CaseLink: "https://csm.example/cases/CASE-1",
	}
	if calls[0].alert != want {
		t.Errorf("card = %+v, want %+v", calls[0].alert, want)
	}
	if dump := fmt.Sprintf("%+v", calls[0].alert); strings.Contains(dump, frustrationComment) ||
		strings.Contains(dump, "Repeated unanswered") {
		t.Errorf("card %s carries the comment or the detector's reason", dump)
	}
}

// No card when the detector does not flag the comment, it fails, or the
// author is not a customer; nor with ABT cards off.
func TestDispatcher_Handle_CommentAdded_NoFrustrationABTCardWhenNotFlagged(t *testing.T) {
	notFlagged := newFrustrationDispatcher(t, istDay, true, false)
	if err := notFlagged.d.handleAndWait(context.Background(), frustrationRecord(`,"abtTeam":"Draco"`)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if got := abtAudiences(notFlagged.chat); len(got) != 0 {
		t.Errorf("not flagged: ABT cards = %v, want none", got)
	}

	failed := newFrustrationDispatcher(t, istDay, true, true)
	failed.detector.err = errors.New("detector down")
	if err := failed.d.handleAndWait(context.Background(), frustrationRecord(`,"abtTeam":"Draco"`)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if got := abtAudiences(failed.chat); len(got) != 0 {
		t.Errorf("detector failed: ABT cards = %v, want none", got)
	}

	staff := newFrustrationDispatcher(t, istDay, true, true)
	staff.d.links = &mockLinkResolver{isCustomer: false}
	if err := staff.d.handleAndWait(context.Background(), frustrationRecord(`,"abtTeam":"Draco"`)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if got := abtAudiences(staff.chat); len(got) != 0 {
		t.Errorf("staff author: ABT cards = %v, want none", got)
	}
}

// A failed card never fails the record, and its email is unaffected.
func TestDispatcher_Handle_CommentAdded_FailedFrustrationABTCardDoesNotFailTheRecord(t *testing.T) {
	s := newFrustrationDispatcher(t, istDay, true, true)
	s.chat.abtErr = map[string]error{frustLK: &apierror.Error{StatusCode: 503}}
	if err := s.d.handleAndWait(context.Background(), frustrationRecord(`,"abtTeam":"Draco"`)); err != nil {
		t.Fatalf("Handle = %v, want nil with a failing ABT space", err)
	}
	s.email.mu.Lock()
	emails := len(s.email.calls)
	s.email.mu.Unlock()
	if emails != 1 {
		t.Errorf("emails = %d, want 1", emails)
	}
}

// abtKeysHeld counts the dispatcher's ABT bookkeeping: claimed keys under
// abt-alert audiences, in-flight posts and per-record key sets.
func abtKeysHeld(d *Dispatcher) (claims, inFlight, records int) {
	d.abtMu.Lock()
	defer d.abtMu.Unlock()
	d.doneMu.Lock()
	defer d.doneMu.Unlock()
	for key := range d.done {
		if strings.Contains(key, abtalerts.AudiencePrefix) {
			claims++
		}
	}
	return claims, len(d.abtInFlight), len(d.abtRecordKeys)
}

// A record whose email keeps failing is retried: detection and the card run
// once, the card's claim is held until the last attempt, and nothing is left
// claimed after it (NoMoreRetries).
func TestDispatcher_Handle_CommentAdded_FrustrationABTClaimsAcrossRetries(t *testing.T) {
	s := newFrustrationDispatcher(t, istDay, true, true)
	s.email.err = errors.New("email service unreachable")
	record := frustrationRecord(`,"abtTeam":"Draco"`)
	for attempt := 1; attempt <= 3; attempt++ {
		record.NoMoreRetries = attempt == 3
		if err := s.d.handleAndWait(context.Background(), record); err == nil {
			t.Fatalf("attempt %d: want the email error", attempt)
		}
		if attempt < 3 {
			if claims, _, records := abtKeysHeld(s.d); claims != 1 || records != 1 {
				t.Errorf("attempt %d: %d claims over %d records held, want the card's 1 while retries remain", attempt, claims, records)
			}
		}
	}
	if n := s.detector.callCount(); n != 1 {
		t.Errorf("detector calls = %d, want 1", n)
	}
	if got := abtAudiences(s.chat); !sameAudiences(got, []string{frustLK}) {
		t.Errorf("ABT cards = %v, want one to the LK space", got)
	}
	if claims, inFlight, records := abtKeysHeld(s.d); claims+inFlight+records != 0 {
		t.Errorf("after the last attempt: claims %d, in flight %d, records %d; want none", claims, inFlight, records)
	}
	if n := len(s.d.done); n != 0 {
		t.Errorf("%d keys still claimed after NoMoreRetries, want 0", n)
	}
}

// A record that succeeds releases the card's claim at once (the frustration
// claim alone stops a redelivery), and a redelivery posts nothing again.
func TestDispatcher_Handle_CommentAdded_FrustrationABTReleasedOnSuccess(t *testing.T) {
	s := newFrustrationDispatcher(t, istDay, true, true)
	record := frustrationRecord(`,"abtTeam":"Draco"`)
	if err := s.d.handleAndWait(context.Background(), record); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if claims, inFlight, records := abtKeysHeld(s.d); claims+inFlight+records != 0 {
		t.Errorf("after success: claims %d, in flight %d, records %d; want none", claims, inFlight, records)
	}
	if err := s.d.handleAndWait(context.Background(), record); err != nil {
		t.Fatalf("redelivery: %v", err)
	}
	if got := abtAudiences(s.chat); len(got) != 1 {
		t.Errorf("ABT cards = %v after a redelivery, want 1", got)
	}
	if n := s.detector.callCount(); n != 1 {
		t.Errorf("detector calls = %d, want 1", n)
	}
}

// A redelivery while the card is still posting neither posts it again nor
// lets go of its claim before the post ends; afterwards nothing is held.
func TestDispatcher_Handle_CommentAdded_FrustrationABTRedeliveryDuringPost(t *testing.T) {
	email := &mockEmailSender{err: errors.New("email service unreachable")}
	chat := newBlockingABTChat()
	chat.hasAudienceSpace = func(string) bool { return true }
	detector := &mockEscalationDetector{result: escalation.Result{ShouldAlert: true, Reason: "r", FrustratedLevel: 0.9}}
	d := NewDispatcher(email, chat, &mockCallSender{}, &mockLinkResolver{isCustomer: true}, true, false, nil, true, "", nil).
		WithFrustrationDetection(detector).WithABTAlerts(frustrationRules())
	t.Cleanup(func() { d.StopABTPosts(context.Background()) })
	d.now = func() time.Time { return istDay }
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(chat.release) }) }
	t.Cleanup(release)

	record := frustrationRecord(`,"abtTeam":"Draco"`)
	if err := handleWithin(t, d, record); err == nil {
		t.Fatal("first attempt: want the email error")
	}
	select {
	case <-chat.started:
	case <-time.After(5 * time.Second):
		t.Fatal("no frustration ABT card was posted")
	}
	email.mu.Lock()
	email.err = nil
	email.mu.Unlock()
	record.NoMoreRetries = true
	if err := handleWithin(t, d, record); err != nil {
		t.Fatalf("redelivery: %v", err)
	}
	if !claimed(d, frustrationKeyFor(recordBaseKey(record))+"/"+frustLK) {
		t.Error("the in-flight card's claim was let go before its post ended")
	}
	release()
	d.waitABTPosts()
	if got := abtAudiences(chat.mockGoogleChatSender); !sameAudiences(got, []string{frustLK}) {
		t.Errorf("ABT cards = %v, want one", got)
	}
	if n := len(d.done); n != 0 {
		t.Errorf("%d keys still claimed after the post ended, want 0", n)
	}
}
