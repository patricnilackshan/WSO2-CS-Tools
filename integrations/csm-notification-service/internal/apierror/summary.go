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

package apierror

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
)

// StatusSummary describes err without an Error's Body: the status code, a
// timeout, a cancellation, or the error's type for any other failure. A
// Google Chat error body can quote the card's text, so a failed Chat post is
// logged with this, never with err.
func StatusSummary(err error) string {
	var apiErr *Error
	var netErr net.Error
	switch {
	case errors.As(err, &apiErr):
		return fmt.Sprintf("upstream returned %d", apiErr.StatusCode)
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return fmt.Sprintf("request failed (%T)", err)
	}
}

// Permanent reports whether err is an upstream 4xx that a retry cannot fix,
// such as a deleted Chat space (404) or a revoked webhook (403). A timeout
// (408), a rate limit (429), a 5xx and any error without a status are worth
// retrying.
func Permanent(err error) bool {
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		return false
	}
	c := apiErr.StatusCode
	return c >= 400 && c < 500 && c != http.StatusRequestTimeout && c != http.StatusTooManyRequests
}
