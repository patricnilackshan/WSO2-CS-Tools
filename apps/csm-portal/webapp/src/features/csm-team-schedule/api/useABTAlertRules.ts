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

import {
  useMutation,
  useQuery,
  useQueryClient,
  type UseMutationResult,
  type UseQueryResult,
} from "@tanstack/react-query";
import { BackendApiError, useBackendApi } from "@api/backend/client";
import type { ABTAlertOption, ABTAlertRule, ABTAlertRules } from "../types";

const RULES_KEY = ["team-schedule", "abt-alerts", "rules"] as const;
const BASE = "/team-schedule/abt-alerts/rules";

/**
 * The ABT case alert spaces, or null when entity-service answers 403 (the
 * caller does not manage CRE's alert settings), which hides the section.
 */
export function useABTAlertRules(): UseQueryResult<ABTAlertRules | null, Error> {
  const api = useBackendApi();
  return useQuery<ABTAlertRules | null, Error>({
    queryKey: RULES_KEY,
    queryFn: async () => {
      try {
        return await api.get<ABTAlertRules>(BASE);
      } catch (err) {
        if (err instanceof BackendApiError && err.status === 403) return null;
        throw err;
      }
    },
    staleTime: 60 * 1000,
  });
}

/** A space's fields on create or change. On a change, an absent field keeps
 *  its value and an absent or empty webhookUrl keeps the saved URL. */
export interface ABTAlertRuleInput {
  /** One ABT's key; "" is every ABT. */
  teamKey?: string;
  options?: ABTAlertOption[];
  webhookUrl?: string;
}

/** Every change reads the spaces again, so the table stays current. */
function useRulesMutation<TVars, TResult>(
  fn: (vars: TVars) => Promise<TResult>,
): UseMutationResult<TResult, Error, TVars> {
  const qc = useQueryClient();
  return useMutation<TResult, Error, TVars>({
    mutationFn: fn,
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: RULES_KEY });
    },
  });
}

export function useCreateABTAlertRule(): UseMutationResult<ABTAlertRule, Error, ABTAlertRuleInput> {
  const api = useBackendApi();
  return useRulesMutation((input: ABTAlertRuleInput) => api.post<ABTAlertRuleInput, ABTAlertRule>(BASE, input));
}

export function useUpdateABTAlertRule(): UseMutationResult<ABTAlertRule, Error, { id: string; input: ABTAlertRuleInput }> {
  const api = useBackendApi();
  return useRulesMutation(({ id, input }: { id: string; input: ABTAlertRuleInput }) =>
    api.patch<ABTAlertRuleInput, ABTAlertRule>(`${BASE}/${encodeURIComponent(id)}`, input),
  );
}

export function useDeleteABTAlertRule(): UseMutationResult<unknown, Error, string> {
  const api = useBackendApi();
  return useRulesMutation((id: string) => api.del(`${BASE}/${encodeURIComponent(id)}`));
}

export interface ABTAlertTestResult {
  lastTestStatus: "delivered" | "failed";
  lastTestAt: string;
}

export function useTestABTAlertRule(): UseMutationResult<ABTAlertTestResult, Error, string> {
  const api = useBackendApi();
  return useRulesMutation((id: string) => api.postEmpty<ABTAlertTestResult>(`${BASE}/${encodeURIComponent(id)}/test`));
}
