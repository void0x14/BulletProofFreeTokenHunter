package scheduler

import (
	"context"
	"log"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/acquire"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/agent"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/collector"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/config"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/pipeline"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/push"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/store"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/verify"
)

type Result struct {
	Job        string `json:"job"`
	Created    int    `json:"created"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	At         string `json:"at"`
}

type Job struct {
	Name     string
	Interval time.Duration
	Run      func(ctx context.Context) (int, error)
}

type Scheduler struct {
	Cfg    config.Config
	Store  *store.Store
	HTTP   *httpclient.Client
	Proc   *pipeline.Processor
	Prober *verify.Prober
	Push   *push.Service
	Acq    *acquire.Acquirer
	Agent  *agent.Runner
	Log    *log.Logger
	Jobs   map[string]*Job
	order  []string
	mu     sync.Mutex
}

func New(cfg config.Config, st *store.Store, client *httpclient.Client, proc *pipeline.Processor, prober *verify.Prober, pushSvc *push.Service, acq *acquire.Acquirer, logger *log.Logger) *Scheduler {
	s := &Scheduler{Cfg: cfg, Store: st, HTTP: client, Proc: proc, Prober: prober, Push: pushSvc, Acq: acq, Log: logger, Jobs: map[string]*Job{}}
	s.register()
	return s
}

func (s *Scheduler) add(name string, interval time.Duration, fn func(ctx context.Context) (int, error)) {
	s.Jobs[name] = &Job{Name: name, Interval: interval, Run: fn}
	s.order = append(s.order, name)
}

func (s *Scheduler) register() {
	cfg := s.Cfg
	sink := s.Proc
	linuxOpt := func(feed, fallback string) collector.LinuxDoOptions {
		return collector.LinuxDoOptions{
			FeedURL: feed, FallbackURL: fallback,
			Cookie: cfg.LinuxDoCookie, APIKey: cfg.LinuxDoAPIKey, APIUsername: cfg.LinuxDoAPIUsername,
		}
	}
	s.add("linuxdo", cfg.LinuxDoInterval, func(ctx context.Context) (int, error) {
		return collector.CollectLinuxDo(ctx, s.HTTP, sink, linuxOpt(cfg.LinuxDoFeedURL, cfg.LinuxDoFallbackURL))
	})
	if len(cfg.LinuxDoExtraFeeds) > 0 {
		s.add("linuxdo-extra", cfg.LinuxDoExtraInt, func(ctx context.Context) (int, error) {
			total := 0
			var firstErr error
			for _, feed := range cfg.LinuxDoExtraFeeds {
				n, err := collector.CollectLinuxDo(ctx, s.HTTP, sink, linuxOpt(feed, ""))
				total += n
				if err != nil && firstErr == nil {
					firstErr = err
				}
			}
			return total, firstErr
		})
	}
	s.add("nodeloc", cfg.NodeLocInterval, func(ctx context.Context) (int, error) {
		return collector.CollectNodeLoc(ctx, s.HTTP, sink, cfg.NodeLocNodes, cfg.MaxDetailPerNode)
	})
	s.add("telegram", cfg.TelegramInterval, func(ctx context.Context) (int, error) {
		return collector.CollectTelegram(ctx, s.HTTP, sink, cfg.TelegramChannels)
	})
	s.add("catalogs", cfg.CatalogInterval, func(ctx context.Context) (int, error) {
		return collector.CollectCatalogs(ctx, s.HTTP, sink, cfg.CatalogURLs, cfg.BypassedAPIKey)
	})
	s.add("github", cfg.GitHubInterval, func(ctx context.Context) (int, error) {
		return collector.CollectGitHub(ctx, s.HTTP, sink, cfg.GitHubToken, cfg.GitHubQueries, cfg.GitHubWatchRepos)
	})
	s.add("litellm", cfg.LiteLLMInterval, func(ctx context.Context) (int, error) {
		return collector.CollectLiteLLM(ctx, s.HTTP, sink, cfg.LiteLLMURL)
	})
	if len(cfg.RedditSubs) > 0 {
		s.add("reddit", cfg.RedditInterval, func(ctx context.Context) (int, error) {
			return collector.CollectReddit(ctx, s.HTTP, sink, cfg.RedditSubs, cfg.RedditURLFormat)
		})
	}
	if len(cfg.RSSFeeds) > 0 {
		s.add("rss", cfg.RSSInterval, func(ctx context.Context) (int, error) {
			total := 0
			var firstErr error
			for _, feed := range cfg.RSSFeeds {
				n, err := collector.CollectRSS(ctx, s.HTTP, sink, feed)
				total += n
				if err != nil && firstErr == nil {
					firstErr = err
				}
			}
			return total, firstErr
		})
	}
	s.add("urlscan", cfg.URLScanInterval, func(ctx context.Context) (int, error) {
		return collector.CollectURLScan(ctx, s.HTTP, sink, cfg.URLScanQueries, cfg.URLScanAPIKey, cfg.ScannerMaxItems)
	})
	s.add("scanners", cfg.ScannerInterval, func(ctx context.Context) (int, error) {
		total := 0
		var firstErr error
		if n, err := collector.CollectShodan(ctx, s.HTTP, sink, cfg.ShodanAPIKey, cfg.ShodanQueries, cfg.ScannerMaxItems); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		} else {
			total += n
		}
		if n, err := collector.CollectCensys(ctx, s.HTTP, sink, cfg.CensysAPIID, cfg.CensysAPISecret, cfg.CensysQueries, cfg.ScannerMaxItems); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		} else {
			total += n
		}
		if n, err := collector.CollectFOFA(ctx, s.HTTP, sink, cfg.FOFAEmail, cfg.FOFAKey, cfg.FOFAQueries, cfg.ScannerMaxItems); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		} else {
			total += n
		}
		return total, firstErr
	})
	if cfg.EnableCertStream {
		s.add("certstream", cfg.CertStreamInterval, func(ctx context.Context) (int, error) {
			return collector.CollectCertStream(ctx, s.HTTP, sink, cfg.CertStreamURL, cfg.CertStreamSeconds, cfg.CertStreamMaxCandidates, cfg.CertStreamMaxGateways)
		})
	}
	if len(cfg.NRDFeeds) > 0 {
		s.add("nrd", cfg.NRDInterval, func(ctx context.Context) (int, error) {
			return collector.CollectNRD(ctx, s.HTTP, sink, cfg.NRDFeeds, cfg.NRDMaxPerFeed)
		})
	}
	s.add("verify", cfg.VerifyTick, func(ctx context.Context) (int, error) {
		return s.Prober.Run(ctx)
	})
	if cfg.AutoAcquire && s.Acq != nil {
		s.add("acquire", cfg.AcquireInterval, func(ctx context.Context) (int, error) {
			return s.Acq.Run(ctx)
		})
	}
	if cfg.AgentEnabled {
		s.add("agent", cfg.AgentInterval, func(ctx context.Context) (int, error) {
			if s.Agent == nil {
				return 0, nil
			}
			return s.Agent.Run(ctx)
		})
	}
	s.add("push", cfg.PushInterval, func(ctx context.Context) (int, error) {
		before := len(s.Store.ListOutbox())
		if err := s.Push.Flush(ctx); err != nil {
			return 0, err
		}
		after := len(s.Store.ListOutbox())
		if before > after {
			return before - after, nil
		}
		return 0, nil
	})
}

// JobNames returns registered jobs in stable order.
func (s *Scheduler) JobNames() []string {
	out := append([]string(nil), s.order...)
	sort.Strings(out)
	return out
}

func (s *Scheduler) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log.Printf(format, args...)
	}
}

// RunJob executes one named job and records its state file.
func (s *Scheduler) RunJob(ctx context.Context, name string) Result {
	job, ok := s.Jobs[name]
	if !ok {
		return Result{Job: name, OK: false, Error: "unknown job"}
	}
	res := Result{Job: name, At: time.Now().UTC().Format(time.RFC3339)}
	start := time.Now()
	n, err := job.Run(ctx)
	res.Created = n
	res.DurationMS = time.Since(start).Milliseconds()
	res.OK = err == nil
	if err != nil {
		res.Error = err.Error()
	}
	s.mu.Lock()
	_ = s.Store.WriteState("job-"+name, map[string]string{
		"job":         name,
		"ok":          strconv.FormatBool(res.OK),
		"created":     strconv.Itoa(res.Created),
		"duration_ms": strconv.FormatInt(res.DurationMS, 10),
		"error":       res.Error,
		"at":          res.At,
	})
	s.mu.Unlock()
	if err != nil {
		s.logf("job %s error after %dms: %v", name, res.DurationMS, err)
	} else {
		s.logf("job %s ok created=%d in %dms", name, res.Created, res.DurationMS)
	}
	return res
}

// RunOnce runs collectors in order, then verify twice (gateway probes may add
// new candidates), then flush push if enabled.
func (s *Scheduler) RunOnce(ctx context.Context) []Result {
	names := append([]string(nil), s.order...)
	results := make([]Result, 0, len(names))
	run := func(n string) {
		if _, ok := s.Jobs[n]; !ok {
			return
		}
		results = append(results, s.RunJob(ctx, n))
	}
	for _, n := range names {
		if n == "verify" || n == "push" {
			continue
		}
		run(n)
	}
	run("verify")
	// Let newly discovered gateways from scanner/info items get one more pass.
	run("verify")
	if s.Cfg.TelegramEnabled {
		run("push")
	}
	return results
}

// Start launches one goroutine per job. Every collector runs immediately at
// startup except verify/push which start after a short delay.
func (s *Scheduler) Start(ctx context.Context) {
	for _, name := range s.order {
		job := s.Jobs[name]
		go func(j *Job) {
			if j.Interval <= 0 {
				j.Interval = time.Minute
			}
			delay := time.Duration(0)
			if j.Name == "verify" || j.Name == "push" {
				delay = 15 * time.Second
			}
			if delay > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(delay):
				}
			}
			s.RunJob(ctx, j.Name)
			ticker := time.NewTicker(j.Interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					s.RunJob(ctx, j.Name)
				}
			}
		}(job)
	}
}
