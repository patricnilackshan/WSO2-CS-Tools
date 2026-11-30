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

package abtalerts

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Spaces are posted at once: every post starts before any ends (posted one
// after another, the first would wait here until the safety timeout). Each
// space's error is its own.
func TestPostAll_PostsAtOnce(t *testing.T) {
	audiences := []string{"a", "b", "c", "d"}
	var wg sync.WaitGroup
	wg.Add(len(audiences))
	allStarted := make(chan struct{})
	go func() { wg.Wait(); close(allStarted) }()
	errs := PostAll(context.Background(), audiences, func(_ context.Context, audience string) error {
		wg.Done()
		select {
		case <-allStarted:
		case <-time.After(5 * time.Second):
			return errors.New("posts were not in flight together")
		}
		if audience == "c" {
			return errors.New("chat 500")
		}
		return nil
	})
	for _, a := range audiences {
		if (errs[a] != nil) != (a == "c") {
			t.Errorf("errs[%s] = %v", a, errs[a])
		}
	}
}

// Exactly postConcurrency posts run at once: each holds until that many have
// started (posted one at a time, the first would wait out the safety
// timeout), and none beyond the cap ever starts alongside them.
func TestPostAll_CapsPostsInFlight(t *testing.T) {
	var now, peak atomic.Int32
	var audiences []string
	for i := range 3 * postConcurrency {
		audiences = append(audiences, fmt.Sprint(i))
	}
	full := make(chan struct{})
	var once sync.Once
	errs := PostAll(context.Background(), audiences, func(context.Context, string) error {
		n := now.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		if n == postConcurrency {
			once.Do(func() { close(full) })
		}
		select {
		case <-full:
		case <-time.After(5 * time.Second):
			return errors.New("the posts never reached the cap together")
		}
		now.Add(-1)
		return nil
	})
	for a, err := range errs {
		if err != nil {
			t.Fatalf("errs[%s] = %v", a, err)
		}
	}
	if p := peak.Load(); p != postConcurrency {
		t.Errorf("%d posts in flight at most, want exactly %d", p, postConcurrency)
	}
}

// A post still waiting when the deadline passes fails with the context's
// error, which callers treat as temporary.
func TestPostAll_DeadlineFailsTheRest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	errs := PostAll(ctx, []string{"slow"}, func(ctx context.Context, _ string) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(errs["slow"], context.DeadlineExceeded) {
		t.Errorf("err = %v, want the deadline", errs["slow"])
	}
	if got := PostAll(context.Background(), nil, nil); len(got) != 0 {
		t.Errorf("no audiences: %v", got)
	}
}

// A space still waiting for a free slot at the deadline is never posted and
// fails with the deadline too.
func TestPostAll_DeadlineFailsAWaitingSpace(t *testing.T) {
	var audiences []string
	for i := range postConcurrency + 1 {
		audiences = append(audiences, fmt.Sprint(i))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var calls atomic.Int32
	errs := PostAll(ctx, audiences, func(ctx context.Context, _ string) error {
		calls.Add(1)
		<-ctx.Done()
		return ctx.Err()
	})
	if n := calls.Load(); n != postConcurrency {
		t.Errorf("%d posts started, want %d (one waits for a slot)", n, postConcurrency)
	}
	for _, a := range audiences {
		if !errors.Is(errs[a], context.DeadlineExceeded) {
			t.Errorf("errs[%s] = %v, want the deadline", a, errs[a])
		}
	}
}
