package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestRunScanTasksBoundsConcurrencyAndDeduplicates(t *testing.T) {
	var mu sync.Mutex
	active, peak, runs := 0, 0, 0
	tasks := make([]scanTask, 0, 5)
	for i := range 4 {
		i := i
		tasks = append(tasks, scanTask{key: string(rune('a' + i)), run: func(context.Context) []finding {
			mu.Lock()
			active++
			runs++
			if active > peak {
				peak = active
			}
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
			active--
			mu.Unlock()
			return []finding{{Target: string(rune('a' + i))}}
		}})
	}
	tasks = append(tasks, tasks[0])
	findings, stats := runScanTasks(context.Background(), scanConfig{MaxConcurrency: 2}, tasks)
	if runs != 4 || peak > 2 || len(findings) != 4 {
		t.Fatalf("runs=%d peak=%d findings=%d", runs, peak, len(findings))
	}
	if stats.Deduped != 1 || stats.Completed != 4 {
		t.Fatalf("unexpected stats: %#v", stats)
	}
}

func TestRunScanTasksStopsQueueingAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	tasks := []scanTask{
		{key: "first", run: func(context.Context) []finding { close(started); <-release; return nil }},
		{key: "second", run: func(context.Context) []finding { return []finding{{Target: "unexpected"}} }},
	}
	done := make(chan scanStats, 1)
	go func() { _, stats := runScanTasks(ctx, scanConfig{MaxConcurrency: 1}, tasks); done <- stats }()
	<-started
	cancel()
	close(release)
	stats := <-done
	if stats.Canceled != 1 || stats.Completed != 1 {
		t.Fatalf("unexpected stats: %#v", stats)
	}
}
