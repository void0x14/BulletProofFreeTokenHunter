package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/acquire"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/agent"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/ai"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/browser"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/config"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/llmpool"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/mailbox"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/pipeline"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/push"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/scheduler"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/server"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/store"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/verify"
)

const version = "0.1.0"

func main() {
	once := flag.Bool("once", false, "run every collector once, verify gateways, flush push, print summary, exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("BulletProofFreeTokenHunter", version)
		return
	}

	logger := log.New(os.Stdout, "", log.LstdFlags)
	cfg := config.Load()

	st, err := store.New(cfg.DataDir)
	if err != nil {
		logger.Fatalf("store init: %v", err)
	}
	httpClient := httpclient.New(cfg.HTTPTimeout)
	browserClient := browser.New(cfg.CDPURL, cfg.BrowserTimeout)
	httpClient.Browser = browserClient

	var aiClient *ai.Client
	if cfg.AIBASEURL != "" && cfg.AIAPIKey != "" && cfg.AIModel != "" {
		aiClient = ai.New(cfg.AIBASEURL, cfg.AIAPIKey, cfg.AIModel, 35*time.Second)
	}
	proc := pipeline.New(st, cfg.MinDaily, cfg.MinTotal, cfg.TelegramMinScore, aiClient, logger)
	proc.EnablePush = cfg.TelegramEnabled

	pushSvc := &push.Service{
		Store:   st,
		HTTP:    httpClient,
		Token:   cfg.TelegramBotToken,
		ChatIDs: cfg.TelegramChatIDs,
		Enabled: cfg.TelegramEnabled,
		Log:     logger,
	}
	prober := &verify.Prober{
		Store:       st,
		Emitter:     proc,
		HTTP:        httpClient,
		MaxProbes:   cfg.MaxProbes,
		VerifyEvery: cfg.VerifyEvery,
		Workers:     4,
		Log:         logger,
	}
	acq := &acquire.Acquirer{
		Store:        st,
		HTTP:         httpClient,
		Log:          logger,
		EnablePush:   cfg.TelegramEnabled,
		SystemDuoURL: cfg.SystemDuoURL,
	}
	llmPool := llmpool.New(st, httpClient, logger)
	mailClient := mailbox.New(mailbox.Config{
		Host: cfg.IMAPHost, Port: cfg.IMAPPort, User: cfg.IMAPUser, Pass: cfg.IMAPPass,
		Folder: cfg.IMAPFolder, SpamFolder: cfg.IMAPSpamFolder, Domain: cfg.EmailDomain,
	})
	agentRunner := agent.New(agent.Config{
		Enabled: cfg.AgentEnabled, MaxTurns: cfg.AgentMaxTurns, RepairAttempts: cfg.AgentRepairAttempts,
		PoolMinDailyTokens: cfg.PoolMinDailyTokens, PoolMaxDailyTokens: cfg.PoolMaxDailyTokens,
		Seeds: cfg.AgentSeeds,
	}, st, httpClient, llmPool, browserClient, mailClient, logger)
	sched := scheduler.New(cfg, st, httpClient, proc, prober, pushSvc, acq, logger)
	sched.Agent = agentRunner

	logger.Printf("hunter %s start data_dir=%s threshold_daily=%d threshold_total=%d telegram=%t ai=%t",
		version, cfg.DataDir, cfg.MinDaily, cfg.MinTotal, cfg.TelegramEnabled, aiClient != nil)

	if *once {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		results := sched.RunOnce(ctx)
		out, _ := json.MarshalIndent(map[string]any{
			"data_dir": cfg.DataDir,
			"results":  results,
			"items":    len(st.ListItems()),
			"gateways": len(st.ListGateways()),
			"outbox":   len(st.ListOutbox()),
		}, "", "  ")
		fmt.Println(string(out))
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sched.Start(ctx)

	srv := server.New(cfg, st, sched, pushSvc, logger)
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		logger.Printf("dashboard on http://%s/", cfg.ListenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Printf("http error: %v", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Printf("signal received, stopping")
	stopCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(stopCtx)
}
