package main

import (
	"context"
	"sync"
	"sync/atomic"
)

const defaultMaxConcurrency = 8

type scanConfig struct {
	ClusterDomain  string
	IncludeSecrets bool
	UpdatePolicy   bool
	MaxConcurrency int
	RetryAttempts  int
}

func (c scanConfig) normalized() scanConfig {
	if c.MaxConcurrency < 1 {
		c.MaxConcurrency = defaultMaxConcurrency
	}
	if c.RetryAttempts < 0 {
		c.RetryAttempts = 0
	}
	return c
}

type scanTask struct {
	// key identifies one network operation. Duplicates are deliberately
	// suppressed before any traffic is sent.
	key string
	run func(context.Context) []finding
}

type scanIssue struct {
	Resource  string `json:"resource"`
	Reason    string `json:"reason"`
	Namespace string `json:"namespace,omitempty"`
}

type scanStats struct {
	workloads       *workloadReview
	nodes           *nodeReview
	CertificateGaps []certificateGap `json:"certificateGaps,omitempty"`
	Unavailable     []string         `json:"unavailable,omitempty"`
	Issues          []scanIssue      `json:"issues,omitempty"`
	Listed          map[string]int   `json:"listed,omitempty"`
	Scheduled       int              `json:"scheduled"`
	Completed       int              `json:"completed"`
	Deduped         int              `json:"deduped"`
	Canceled        int              `json:"canceled"`
}

// runScanTasks bounds active network work, stops queuing work after
// cancellation, and returns only completed evidence. A canceled scan is
// explicitly represented in scanStats, rather than inventing endpoint data.
func runScanTasks(ctx context.Context, cfg scanConfig, tasks []scanTask) ([]finding, scanStats) {
	cfg = cfg.normalized()
	unique := make([]scanTask, 0, len(tasks))
	seen := make(map[string]struct{}, len(tasks))
	stats := scanStats{Scheduled: len(tasks)}
	for _, task := range tasks {
		if _, ok := seen[task.key]; ok {
			stats.Deduped++
			continue
		}
		seen[task.key] = struct{}{}
		unique = append(unique, task)
	}

	jobs := make(chan scanTask)
	results := make(chan []finding, len(unique))
	var skipped atomic.Int64
	var workers sync.WaitGroup
	for range min(cfg.MaxConcurrency, len(unique)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for task := range jobs {
				if ctx.Err() != nil {
					skipped.Add(1)
					continue
				}
				result := task.run(ctx)
				if ctx.Err() != nil && len(result) == 0 {
					skipped.Add(1)
					continue
				}
				results <- result
			}
		}()
	}
	queued := 0
	for _, task := range unique {
		select {
		case <-ctx.Done():
			stats.Canceled = len(unique) - queued
			close(jobs)
			workers.Wait()
			close(results)
			stats.Canceled += int(skipped.Load())
			return collectFindings(results, &stats), stats
		case jobs <- task:
			queued++
		}
	}
	close(jobs)
	workers.Wait()
	close(results)
	stats.Canceled += int(skipped.Load())
	return collectFindings(results, &stats), stats
}

func collectFindings(results <-chan []finding, stats *scanStats) []finding {
	findings := make([]finding, 0)
	for result := range results {
		stats.Completed++
		findings = append(findings, result...)
	}
	return findings
}
