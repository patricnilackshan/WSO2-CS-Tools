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

package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/wso2-open-operations/cs-tools/apps/csm-portal/backend/internal/middleware"
)

// entityABTAlertRuleClient is the entity-service calls the ABT case alert
// spaces (Alert Settings, CRE) need.
type entityABTAlertRuleClient interface {
	ListABTAlertRules(ctx context.Context) ([]byte, error)
	CreateABTAlertRule(ctx context.Context, body []byte) ([]byte, error)
	UpdateABTAlertRule(ctx context.Context, ruleID string, body []byte) ([]byte, error)
	DeleteABTAlertRule(ctx context.Context, ruleID string) ([]byte, error)
	TestABTAlertRule(ctx context.Context, ruleID string) ([]byte, error)
}

// ABTAlertRulesHandler proxies the ABT case alert spaces, the Google Chat
// spaces that get one CRE ABT's cases or every ABT's. entity-service decides
// who may, so this only checks each request's shape and forwards known fields.
//
// A space's webhook URL is never logged here and never returned (entity-service
// returns a hint).
type ABTAlertRulesHandler struct {
	entity entityABTAlertRuleClient
	// forwarder shares the Case Alerts settings' error mapping, which passes
	// entity-service's reason through for the statuses a person can act on.
	forwarder *CaseAlertSettingsHandler
}

// NewABTAlertRulesHandler creates an ABTAlertRulesHandler.
func NewABTAlertRulesHandler(entity entityABTAlertRuleClient) *ABTAlertRulesHandler {
	return &ABTAlertRulesHandler{entity: entity, forwarder: &CaseAlertSettingsHandler{}}
}

const (
	maxABTAlertOptions = 8
	maxABTAlertSevs    = 5
	maxABTAlertLevels  = 3
)

// abtAlertOption is one alert a space takes.
type abtAlertOption struct {
	Kind       string   `json:"kind"`
	Severities []string `json:"severities"`
	SLALevels  []int    `json:"slaLevels"`
}

// abtAlertRuleBody is the fields a space's create or change may carry,
// re-encoded as the forwarded body. Pointers keep an absent field absent on a
// change. TeamKey "" is every ABT.
type abtAlertRuleBody struct {
	TeamKey    *string           `json:"teamKey,omitempty"`
	Options    *[]abtAlertOption `json:"options,omitempty"`
	WebhookURL *string           `json:"webhookUrl,omitempty"`
}

// valid checks only b's shape; entity-service checks the values.
func (b abtAlertRuleBody) valid() bool {
	if b.TeamKey != nil && *b.TeamKey != "" && !rotaTeamKeyRe.MatchString(*b.TeamKey) {
		return false
	}
	if b.Options != nil {
		if len(*b.Options) > maxABTAlertOptions {
			return false
		}
		for _, o := range *b.Options {
			if o.Kind == "" || len(o.Kind) > 32 || len(o.Severities) > maxABTAlertSevs || len(o.SLALevels) > maxABTAlertLevels {
				return false
			}
			for _, sev := range o.Severities {
				if sev == "" || len(sev) > 8 {
					return false
				}
			}
		}
	}
	return b.WebhookURL == nil || len(*b.WebhookURL) <= maxCaseAlertWebhookLen
}

func readABTAlertRuleBody(w http.ResponseWriter, r *http.Request) (abtAlertRuleBody, string, bool) {
	body, callerID, ok := readScheduleBody(w, r)
	if !ok {
		return abtAlertRuleBody{}, "", false
	}
	var b abtAlertRuleBody
	if err := json.Unmarshal(body, &b); err != nil || !b.valid() {
		writeError(w, http.StatusBadRequest, "Send a space's ABT, alerts and webhook URL.")
		return abtAlertRuleBody{}, "", false
	}
	return b, callerID, true
}

// ListABTAlertRules handles GET /team-schedule/abt-alerts/rules.
func (h *ABTAlertRulesHandler) ListABTAlertRules(w http.ResponseWriter, r *http.Request) {
	user := middleware.UserInfoFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, ErrMsgUnauthorized)
		return
	}
	h.forwarder.forward(w, r, user.UserID, "ListABTAlertRules", "Failed to load the ABT case alert spaces.", http.StatusOK,
		h.entity.ListABTAlertRules)
}

// CreateABTAlertRule handles POST /team-schedule/abt-alerts/rules.
func (h *ABTAlertRulesHandler) CreateABTAlertRule(w http.ResponseWriter, r *http.Request) {
	b, callerID, ok := readABTAlertRuleBody(w, r)
	if !ok {
		return
	}
	if b.TeamKey == nil || b.Options == nil || len(*b.Options) == 0 || b.WebhookURL == nil || strings.TrimSpace(*b.WebhookURL) == "" {
		writeError(w, http.StatusBadRequest, "A new space needs an ABT (or every ABT), at least one alert and a webhook URL.")
		return
	}
	h.forwarder.forward(w, r, callerID, "CreateABTAlertRule", "Failed to save the space.", http.StatusCreated,
		func(ctx context.Context) ([]byte, error) { return h.entity.CreateABTAlertRule(ctx, mustJSON(b)) })
}

// UpdateABTAlertRule handles PATCH /team-schedule/abt-alerts/rules/{ruleId}.
func (h *ABTAlertRulesHandler) UpdateABTAlertRule(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("ruleId")
	if !uuidRe.MatchString(ruleID) {
		writeError(w, http.StatusBadRequest, ErrMsgBadRequest)
		return
	}
	b, callerID, ok := readABTAlertRuleBody(w, r)
	if !ok {
		return
	}
	h.forwarder.forward(w, r, callerID, "UpdateABTAlertRule", "Failed to save the space.", http.StatusOK,
		func(ctx context.Context) ([]byte, error) {
			return h.entity.UpdateABTAlertRule(ctx, ruleID, mustJSON(b))
		})
}

// DeleteABTAlertRule handles DELETE /team-schedule/abt-alerts/rules/{ruleId}.
func (h *ABTAlertRulesHandler) DeleteABTAlertRule(w http.ResponseWriter, r *http.Request) {
	h.forwarder.byID(w, r, "ruleId", "DeleteABTAlertRule", "Failed to remove the space.", http.StatusNoContent, h.entity.DeleteABTAlertRule)
}

// TestABTAlertRule handles POST /team-schedule/abt-alerts/rules/{ruleId}/test.
func (h *ABTAlertRulesHandler) TestABTAlertRule(w http.ResponseWriter, r *http.Request) {
	h.forwarder.byID(w, r, "ruleId", "TestABTAlertRule", "Failed to send the test card.", http.StatusOK, h.entity.TestABTAlertRule)
}
