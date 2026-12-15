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

package entity

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/abtalerts"
)

func TestGetABTAlertRules(t *testing.T) {
	var gotAuthorization, gotPath, gotMethod string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthorization, gotPath, gotMethod = r.Header.Get("Authorization"), r.URL.Path, r.Method
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"rules":[{"id":"r1","name":"America","teams":["Draco","Vega"],` +
			`"options":[{"kind":"case_new","severities":["S0","S1"],"slaLevels":[]},{"kind":"case_sla",` +
			`"severities":[],"slaLevels":[75,100]}],` +
			`"webhookUrl":"https://chat.googleapis.com/v1/spaces/A/messages?key=k&token=t"}]}`))
	}))
	defer apiSrv.Close()
	tokenSrv := newCustomerTokenServer(t)
	defer tokenSrv.Close()

	got, err := newTestCustomerClient(t, tokenSrv, apiSrv).GetABTAlertRules(context.Background())
	if err != nil {
		t.Fatalf("GetABTAlertRules: %v", err)
	}
	want := []abtalerts.Rule{{
		ID: "r1", Name: "America", Teams: []string{"Draco", "Vega"},
		Options: []abtalerts.Option{
			{Kind: "case_new", Severities: []string{"S0", "S1"}, SLALevels: []int{}},
			{Kind: "case_sla", Severities: []string{}, SLALevels: []int{75, 100}},
		},
		WebhookURL: "https://chat.googleapis.com/v1/spaces/A/messages?key=k&token=t",
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("GetABTAlertRules() = %+v, want %+v", got, want)
	}
	if gotMethod != http.MethodGet || gotPath != ABTAlertRulesPath {
		t.Errorf("request = %s %s, want GET %s", gotMethod, gotPath, ABTAlertRulesPath)
	}
	if gotAuthorization != "Bearer test-token" {
		t.Errorf("Authorization = %q, want the service's bearer token", gotAuthorization)
	}
}

// TestGetABTAlertRules_ErrorsDoNotCarryURLs: a refused or malformed response
// fails the refresh without putting a webhook URL into the error (which the
// caller logs).
func TestGetABTAlertRules_ErrorsDoNotCarryURLs(t *testing.T) {
	const secret = "token=SECRET"
	for name, handler := range map[string]http.HandlerFunc{
		"401": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"webhookUrl":"https://chat.googleapis.com/x?` + secret + `"}`))
		},
		"malformed": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"rules":[{"webhookUrl":"https://chat.googleapis.com/x?` + secret + `"`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			apiSrv := httptest.NewServer(handler)
			defer apiSrv.Close()
			tokenSrv := newCustomerTokenServer(t)
			defer tokenSrv.Close()
			_, err := newTestCustomerClient(t, tokenSrv, apiSrv).GetABTAlertRules(context.Background())
			if err == nil {
				t.Fatal("want an error")
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error %q carries the webhook token", err)
			}
		})
	}
}

// A "No ABT assigned" rule comes with noAbt true and no teams; noAbt false,
// or absent (an older entity-service, as in TestGetABTAlertRules), is an
// ordinary rule.
func TestGetABTAlertRules_NoABT(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"rules":[` +
			`{"id":"r1","name":"","teams":[],"noAbt":true,"options":[{"kind":"case_new"}],` +
			`"webhookUrl":"https://chat.googleapis.com/v1/spaces/N/messages?key=k&token=t"},` +
			`{"id":"r2","name":"Draco","teams":["Draco"],"noAbt":false,"options":[{"kind":"case_new"}],` +
			`"webhookUrl":"https://chat.googleapis.com/v1/spaces/D/messages?key=k&token=t"}]}`))
	}))
	defer apiSrv.Close()
	tokenSrv := newCustomerTokenServer(t)
	defer tokenSrv.Close()

	got, err := newTestCustomerClient(t, tokenSrv, apiSrv).GetABTAlertRules(context.Background())
	if err != nil {
		t.Fatalf("GetABTAlertRules: %v", err)
	}
	if len(got) != 2 || !got[0].NoABT || len(got[0].Teams) != 0 || got[1].NoABT {
		t.Errorf("GetABTAlertRules() = %+v, want r1 no-ABT with no teams and r2 not", got)
	}
}

// notifyHours decodes per rule: an object sets the hours, absent or null is
// any time, and a malformed value gives hours NewSet cannot parse (any time,
// with a warning) without failing the other rules.
func TestGetABTAlertRules_NotifyHours(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		const opts = `"options":[{"kind":"case_new"}],"webhookUrl":"https://chat.googleapis.com/v1/spaces/A/messages"`
		_, _ = w.Write([]byte(`{"rules":[` +
			`{"id":"r1","teams":["Draco"],` + opts + `,"notifyHours":{"from":"06:00","until":"21:00","timeZone":"Asia/Colombo"}},` +
			`{"id":"r2","teams":["Draco"],` + opts + `,"notifyHours":null},` +
			`{"id":"r3","teams":["Draco"],` + opts + `},` +
			`{"id":"r4","teams":["Draco"],` + opts + `,"notifyHours":{"from":6}}]}`))
	}))
	defer apiSrv.Close()
	tokenSrv := newCustomerTokenServer(t)
	defer tokenSrv.Close()

	got, err := newTestCustomerClient(t, tokenSrv, apiSrv).GetABTAlertRules(context.Background())
	if err != nil {
		t.Fatalf("GetABTAlertRules: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("got %d rules, want 4", len(got))
	}
	want := &abtalerts.NotifyHours{From: "06:00", Until: "21:00", TimeZone: "Asia/Colombo"}
	if !reflect.DeepEqual(got[0].NotifyHours, want) {
		t.Errorf("r1 hours = %+v, want %+v", got[0].NotifyHours, want)
	}
	if got[1].NotifyHours != nil || got[2].NotifyHours != nil {
		t.Errorf("r2/r3 hours = %+v / %+v, want nil (any time)", got[1].NotifyHours, got[2].NotifyHours)
	}
	if got[3].NotifyHours == nil || *got[3].NotifyHours != (abtalerts.NotifyHours{}) {
		t.Errorf("r4 hours = %+v, want empty (unparseable, any time)", got[3].NotifyHours)
	}
}
