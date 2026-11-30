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

package service

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/wso2-open-operations/cs-tools/entity-service/internal/apierror"
	"github.com/wso2-open-operations/cs-tools/entity-service/internal/auth"
	"github.com/wso2-open-operations/cs-tools/entity-service/internal/domain"
	"github.com/wso2-open-operations/cs-tools/entity-service/internal/repository"
)

// ABTAlertRuleService manages ABT case alert spaces, Google Chat spaces that
// get one CRE ABT's cases (or every ABT's) of the chosen kinds and severities.
// Only the people who manage CRE's alert settings may see or change them;
// csm-notification-service reads them through Runtime.
type ABTAlertRuleService interface {
	List(ctx context.Context) (domain.ABTAlertRulesResponse, error)
	Create(ctx context.Context, req domain.SaveABTAlertRuleRequest) (domain.ABTAlertRule, error)
	Update(ctx context.Context, ruleID string, req domain.SaveABTAlertRuleRequest) (domain.ABTAlertRule, error)
	Delete(ctx context.Context, ruleID string) error
	SendTestCard(ctx context.Context, ruleID string) (domain.ABTAlertTestCardResponse, error)
	Runtime(ctx context.Context) (domain.ABTAlertRuntime, error)
}

// ABTAlertRuleConfig is the deployment's settings for the service.
type ABTAlertRuleConfig struct {
	AdminRoles []string // AUTH_ADMIN_ROLES
	// RuntimeClientIDs narrows which service clients may read the spaces with
	// their URLs (empty allows any). Shares CASE_ALERTS_RUNTIME_CLIENT_IDS with
	// Case Alerts, since both hand webhook URLs to csm-notification-service.
	RuntimeClientIDs []string
}

// abtAlertAllTeamsName names a space that gets every ABT's cases.
const abtAlertAllTeamsName = "All ABT teams"

var abtAlertSeverities = []string{"S0", "S1", "S2", "S3", "S4"}

type abtAlertRuleService struct {
	repo     repository.ABTAlertRuleRepository
	people   repository.PagingChainRepository
	access   AccessService
	cfg      ABTAlertRuleConfig
	poster   chatPoster
	runtimes map[string]bool
	now      func() time.Time
}

// NewABTAlertRuleService constructs the service.
func NewABTAlertRuleService(repo repository.ABTAlertRuleRepository, people repository.PagingChainRepository, access AccessService, cfg ABTAlertRuleConfig) ABTAlertRuleService {
	runtimes := map[string]bool{}
	for _, id := range cfg.RuntimeClientIDs {
		if id = strings.TrimSpace(id); id != "" {
			runtimes[id] = true
		}
	}
	return &abtAlertRuleService{repo: repo, people: people, access: access, cfg: cfg,
		poster: newHTTPChatPoster(), runtimes: runtimes, now: time.Now}
}

// whoIsAsking returns the caller's email when they may manage CRE's alert
// settings (pagingAuthority.managesCREAlerts, shared with Case Alerts).
func (s *abtAlertRuleService) whoIsAsking(ctx context.Context) (string, error) {
	if err := RequireInternalCaller(ctx, s.access, "the ABT case alert spaces are only available to internal staff"); err != nil {
		return "", err
	}
	id := auth.IdentityFromContext(ctx)
	if id.UserEmail == "" {
		return "", &apierror.ForbiddenError{Msg: "the ABT case alert spaces need a user token, not a service credential"}
	}
	if holdsAnyRole(id.Roles, s.cfg.AdminRoles) {
		return id.UserEmail, nil
	}
	who, err := s.people.CallerAuthority(ctx, id.UserEmail)
	if err != nil {
		return "", err
	}
	if authorityOf(who).managesCREAlerts() {
		return id.UserEmail, nil
	}
	return "", &apierror.ForbiddenError{Msg: "only a CRE rota admin, the CRE or CS head, or an admin can see the ABT case alert spaces"}
}

// abtTeams is the CRE ABTs, in name order and by key.
type abtTeams struct {
	list  []domain.ABTAlertTeam
	byKey map[string]domain.ABTAlertTeam
}

func (s *abtAlertRuleService) abtTeams(ctx context.Context) (abtTeams, error) {
	rows, err := s.repo.ABTTeams(ctx)
	if err != nil {
		return abtTeams{}, err
	}
	t := abtTeams{list: rows, byKey: map[string]domain.ABTAlertTeam{}}
	for _, r := range rows {
		t.byKey[r.Key] = r
	}
	return t, nil
}

func ruleView(r repository.ABTAlertRuleRow) domain.ABTAlertRule {
	v := domain.ABTAlertRule{
		ID: r.ID, Options: optionViews(r.Options),
		WebhookSetAt: r.WebhookSetAt, LastTestAt: r.LastTestAt,
		UpdatedBy: r.UpdatedBy, UpdatedOn: r.UpdatedOn,
	}
	if r.TeamKey != "" {
		v.Team = &domain.ABTAlertTeam{Key: r.TeamKey, Name: r.TeamName}
	}
	if r.WebhookHint != nil && *r.WebhookHint != "" {
		v.HasWebhook, v.WebhookHint = true, *r.WebhookHint
	}
	if r.WebhookSetBy != nil {
		v.WebhookSetBy = *r.WebhookSetBy
	}
	if r.LastTestStatus != nil {
		v.LastTestStatus = *r.LastTestStatus
	}
	return v
}

func optionViews(rows []domain.ABTAlertOption) []domain.ABTAlertOption {
	out := make([]domain.ABTAlertOption, 0, len(rows))
	for _, o := range rows {
		out = append(out, domain.ABTAlertOption{Kind: o.Kind, Severities: nonNilList(o.Severities), SLALevels: nonNilList(o.SLALevels)})
	}
	return out
}

func nonNilList[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// spaceName names a space in its test card and in the alert service's logs.
func spaceName(r repository.ABTAlertRuleRow) string {
	if r.TeamKey == "" {
		return abtAlertAllTeamsName
	}
	return r.TeamName
}

// List implements ABTAlertRuleService.
func (s *abtAlertRuleService) List(ctx context.Context) (domain.ABTAlertRulesResponse, error) {
	if _, err := s.whoIsAsking(ctx); err != nil {
		return domain.ABTAlertRulesResponse{}, err
	}
	teams, err := s.abtTeams(ctx)
	if err != nil {
		return domain.ABTAlertRulesResponse{}, err
	}
	rows, err := s.repo.ListRules(ctx)
	if err != nil {
		return domain.ABTAlertRulesResponse{}, err
	}
	out := domain.ABTAlertRulesResponse{Rules: []domain.ABTAlertRule{}, ABTTeams: nonNilList(teams.list)}
	for _, r := range rows {
		out.Rules = append(out.Rules, ruleView(r))
	}
	return out, nil
}

// normalizeRuleWrite validates a space's fields and puts its options and
// their lists in a fixed, de-duplicated order, so the stored space does not
// depend on click order.
// A space keeps its saved team even if that team is no longer a CRE ABT, so it
// can still be edited; savedTeam is "" for a new space.
func normalizeRuleWrite(w repository.ABTAlertRuleWrite, teams abtTeams, savedTeam string) (repository.ABTAlertRuleWrite, error) {
	w.TeamKey = strings.TrimSpace(w.TeamKey)
	if _, ok := teams.byKey[w.TeamKey]; w.TeamKey != "" && w.TeamKey != savedTeam && !ok {
		return w, &apierror.ValidationError{Msg: "teamKey must be a CRE ABT, or empty for every ABT"}
	}
	byKind := map[string]domain.ABTAlertOption{}
	for _, o := range w.Options {
		kind := strings.ToLower(strings.TrimSpace(o.Kind))
		if !slices.Contains(domain.ABTAlertKinds, kind) {
			return w, &apierror.ValidationError{Msg: "an option's kind may only be one of " + strings.Join(domain.ABTAlertKinds, ", ")}
		}
		if _, dup := byKind[kind]; dup {
			return w, &apierror.ValidationError{Msg: fmt.Sprintf("%s is listed twice", kind)}
		}
		opt, err := normalizeOption(kind, o)
		if err != nil {
			return w, err
		}
		byKind[kind] = opt
	}
	if len(byKind) == 0 {
		return w, &apierror.ValidationError{Msg: "pick at least one alert"}
	}
	w.Options = nil
	for _, kind := range domain.ABTAlertKinds {
		if o, ok := byKind[kind]; ok {
			w.Options = append(w.Options, o)
		}
	}
	return w, nil
}

// normalizeOption checks that only case alerts carry severities and that an
// SLA alert, and only an SLA alert, carries SLA levels.
func normalizeOption(kind string, o domain.ABTAlertOption) (domain.ABTAlertOption, error) {
	out := domain.ABTAlertOption{Kind: kind, Severities: []string{}, SLALevels: []int{}}
	if len(o.Severities) > 0 && !strings.HasPrefix(kind, "case_") {
		return out, &apierror.ValidationError{Msg: kind + " takes no severities"}
	}
	sevs, err := pickKnown(kind+" severities", o.Severities, abtAlertSeverities, strings.ToUpper)
	if err != nil {
		return out, err
	}
	out.Severities = sevs
	isSLA := strings.HasSuffix(kind, "_sla")
	if !isSLA && len(o.SLALevels) > 0 {
		return out, &apierror.ValidationError{Msg: kind + " takes no SLA levels"}
	}
	for _, level := range domain.ABTAlertSLALevels {
		if slices.Contains(o.SLALevels, level) {
			out.SLALevels = append(out.SLALevels, level)
		}
	}
	for _, level := range o.SLALevels {
		if !slices.Contains(domain.ABTAlertSLALevels, level) {
			return out, &apierror.ValidationError{Msg: "SLA levels may only be 50, 75 and 100"}
		}
	}
	if isSLA && len(out.SLALevels) == 0 {
		return out, &apierror.ValidationError{Msg: kind + " needs at least one SLA level"}
	}
	return out, nil
}

// pickKnown returns the values of got that are in known, normalized by norm,
// de-duplicated and in known's order; an unknown value is an error.
func pickKnown(field string, got, known []string, norm func(string) string) ([]string, error) {
	seen := map[string]bool{}
	for _, v := range got {
		v = norm(strings.TrimSpace(v))
		if !slices.Contains(known, v) {
			return nil, &apierror.ValidationError{Msg: fmt.Sprintf("%s may only contain %s", field, strings.Join(known, ", "))}
		}
		seen[v] = true
	}
	out := []string{}
	for _, k := range known {
		if seen[k] {
			out = append(out, k)
		}
	}
	return out, nil
}

// Create implements ABTAlertRuleService.
func (s *abtAlertRuleService) Create(ctx context.Context, req domain.SaveABTAlertRuleRequest) (domain.ABTAlertRule, error) {
	actor, err := s.whoIsAsking(ctx)
	if err != nil {
		return domain.ABTAlertRule{}, err
	}
	teams, err := s.abtTeams(ctx)
	if err != nil {
		return domain.ABTAlertRule{}, err
	}
	// Every ABT is a choice, never the default: a create that leaves out the
	// team would otherwise send every ABT's cases to the space.
	if req.TeamKey == nil {
		return domain.ABTAlertRule{}, &apierror.ValidationError{Msg: `teamKey is required: an ABT's key, or "" for every ABT`}
	}
	w := repository.ABTAlertRuleWrite{TeamKey: *req.TeamKey}
	if req.Options != nil {
		w.Options = *req.Options
	}
	if w, err = normalizeRuleWrite(w, teams, ""); err != nil {
		return domain.ABTAlertRule{}, err
	}
	webhook, hint, err := parseChatWebhook(derefString(req.WebhookURL))
	if err != nil {
		return domain.ABTAlertRule{}, &apierror.ValidationError{Msg: err.Error()}
	}
	id, err := s.repo.CreateRule(ctx, actor, w, webhook, hint)
	if err != nil {
		return domain.ABTAlertRule{}, err
	}
	slog.InfoContext(ctx, "abt alert spaces: space created", "ruleId", id, "teamKey", w.TeamKey)
	return s.view(ctx, id)
}

// rule is a space by id.
func (s *abtAlertRuleService) rule(ctx context.Context, ruleID string) (repository.ABTAlertRuleRow, error) {
	if err := validateUUIDs("ruleId", []string{ruleID}); err != nil {
		return repository.ABTAlertRuleRow{}, err
	}
	r, err := s.repo.GetRule(ctx, ruleID)
	if err != nil {
		return repository.ABTAlertRuleRow{}, err
	}
	if r == nil {
		return repository.ABTAlertRuleRow{}, &apierror.NotFoundError{Msg: "no such ABT case alert space"}
	}
	return *r, nil
}

func (s *abtAlertRuleService) view(ctx context.Context, id string) (domain.ABTAlertRule, error) {
	r, err := s.rule(ctx, id)
	if err != nil {
		return domain.ABTAlertRule{}, err
	}
	return ruleView(r), nil
}

// Update implements ABTAlertRuleService. Absent fields keep their value; an
// absent or blank webhook keeps the saved URL.
func (s *abtAlertRuleService) Update(ctx context.Context, ruleID string, req domain.SaveABTAlertRuleRequest) (domain.ABTAlertRule, error) {
	actor, err := s.whoIsAsking(ctx)
	if err != nil {
		return domain.ABTAlertRule{}, err
	}
	cur, err := s.rule(ctx, ruleID)
	if err != nil {
		return domain.ABTAlertRule{}, err
	}
	// A change with nothing in it would still stamp who changed the space.
	if req.TeamKey == nil && req.Options == nil && strings.TrimSpace(derefString(req.WebhookURL)) == "" {
		return domain.ABTAlertRule{}, &apierror.ValidationError{Msg: "nothing to change: send teamKey, options or webhookUrl"}
	}
	teams, err := s.abtTeams(ctx)
	if err != nil {
		return domain.ABTAlertRule{}, err
	}
	w := repository.ABTAlertRuleWrite{TeamKey: cur.TeamKey, Options: cur.Options}
	if req.TeamKey != nil {
		w.TeamKey = *req.TeamKey
	}
	if req.Options != nil {
		w.Options = *req.Options
	}
	if w, err = normalizeRuleWrite(w, teams, cur.TeamKey); err != nil {
		return domain.ABTAlertRule{}, err
	}
	var webhook, hint string
	if url := strings.TrimSpace(derefString(req.WebhookURL)); url != "" {
		if webhook, hint, err = parseChatWebhook(url); err != nil {
			return domain.ABTAlertRule{}, &apierror.ValidationError{Msg: err.Error()}
		}
	}
	found, err := s.repo.UpdateRule(ctx, actor, cur.ID, w, webhook, hint)
	if err != nil {
		return domain.ABTAlertRule{}, err
	}
	if !found {
		return domain.ABTAlertRule{}, &apierror.NotFoundError{Msg: "no such ABT case alert space"}
	}
	slog.InfoContext(ctx, "abt alert spaces: space changed", "ruleId", cur.ID, "teamKey", w.TeamKey, "webhookChanged", webhook != "")
	return s.view(ctx, cur.ID)
}

// Delete implements ABTAlertRuleService.
func (s *abtAlertRuleService) Delete(ctx context.Context, ruleID string) error {
	actor, err := s.whoIsAsking(ctx)
	if err != nil {
		return err
	}
	r, err := s.rule(ctx, ruleID)
	if err != nil {
		return err
	}
	found, err := s.repo.DeleteRule(ctx, actor, r.ID)
	if err != nil {
		return err
	}
	if !found {
		return &apierror.NotFoundError{Msg: "no such ABT case alert space"}
	}
	slog.InfoContext(ctx, "abt alert spaces: space deleted", "ruleId", r.ID)
	return nil
}

// SendTestCard implements ABTAlertRuleService. It shares Case Alerts' rooms'
// two-minute cooldown per space and records whether Google Chat took the card.
func (s *abtAlertRuleService) SendTestCard(ctx context.Context, ruleID string) (domain.ABTAlertTestCardResponse, error) {
	actor, err := s.whoIsAsking(ctx)
	if err != nil {
		return domain.ABTAlertTestCardResponse{}, err
	}
	r, err := s.rule(ctx, ruleID)
	if err != nil {
		return domain.ABTAlertTestCardResponse{}, err
	}
	webhook, err := s.repo.Webhook(ctx, r.ID)
	if err != nil {
		return domain.ABTAlertTestCardResponse{}, err
	}
	if webhook == "" {
		return domain.ABTAlertTestCardResponse{}, &apierror.ConflictError{Msg: "this space has no webhook URL saved to test"}
	}
	now := s.now().UTC().Truncate(time.Second)
	if r.LastTestAt != nil && now.Sub(*r.LastTestAt) < caseAlertTestCooldown {
		return domain.ABTAlertTestCardResponse{}, caseAlertCooldownError(now, *r.LastTestAt)
	}
	claimed, err := s.repo.ClaimTest(ctx, actor, r.ID, now, now.Add(-caseAlertTestCooldown))
	if err != nil {
		return domain.ABTAlertTestCardResponse{}, err
	}
	if !claimed {
		return domain.ABTAlertTestCardResponse{}, &apierror.TooManyRequestsError{Msg: "a test card was sent less than two minutes ago"}
	}
	text := fmt.Sprintf("Test card for the ABT case alerts of %s, sent from CSM Portal by %s. No action needed.", spaceName(r), actor)
	status := caseAlertTestDelivered
	if perr := s.poster.Post(ctx, webhook, text); perr != nil {
		status = caseAlertTestFailed
		// perr never carries the URL (httpChatPoster).
		slog.WarnContext(ctx, "abt alert spaces: test card not delivered", "ruleId", r.ID, "reason", perr.Error())
	}
	if err := s.repo.RecordTest(ctx, actor, r.ID, status, now); err != nil {
		return domain.ABTAlertTestCardResponse{}, err
	}
	return domain.ABTAlertTestCardResponse{LastTestStatus: status, LastTestAt: now}, nil
}

// Runtime implements ABTAlertRuleService for csm-notification-service. An
// every-ABT space is expanded at read time, so a new ABT is included.
func (s *abtAlertRuleService) Runtime(ctx context.Context) (domain.ABTAlertRuntime, error) {
	if err := RequireInternalCaller(ctx, s.access, "the ABT case alert spaces are only for internal services"); err != nil {
		return domain.ABTAlertRuntime{}, err
	}
	id := auth.IdentityFromContext(ctx)
	if id.UserEmail != "" {
		return domain.ABTAlertRuntime{}, &apierror.ForbiddenError{Msg: "the ABT case alert spaces with their webhook URLs are read by csm-notification-service, not by a person"}
	}
	if id.ClientID == "" || (len(s.runtimes) > 0 && !s.runtimes[id.ClientID]) {
		return domain.ABTAlertRuntime{}, &apierror.ForbiddenError{Msg: "this client may not read the ABT case alert spaces (CASE_ALERTS_RUNTIME_CLIENT_IDS)"}
	}
	rows, err := s.repo.ListRules(ctx)
	if err != nil {
		return domain.ABTAlertRuntime{}, err
	}
	webhooks, err := s.repo.Webhooks(ctx)
	if err != nil {
		return domain.ABTAlertRuntime{}, err
	}
	teams, err := s.abtTeams(ctx)
	if err != nil {
		return domain.ABTAlertRuntime{}, err
	}
	every := []string{}
	for _, t := range teams.list {
		every = append(every, t.Name)
	}
	out := domain.ABTAlertRuntime{Rules: []domain.ABTAlertRuntimeRule{}}
	for _, r := range rows {
		url := webhooks[r.ID]
		names := []string{r.TeamName}
		if r.TeamKey == "" {
			names = every
		}
		if url == "" {
			slog.WarnContext(ctx, "abt alert spaces: space left out of the runtime read: no webhook URL stored", "ruleId", r.ID)
			continue
		}
		if len(names) == 0 {
			continue
		}
		out.Rules = append(out.Rules, domain.ABTAlertRuntimeRule{
			ID: r.ID, Name: spaceName(r), Teams: names, Options: optionViews(r.Options), WebhookURL: url,
		})
	}
	return out, nil
}
