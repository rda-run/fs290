package main

import (
	"flag"
	"log"

	"fs290/internal/config"
	"fs290/internal/server"
)

var version = "dev"

func main() {
	configPath := flag.String("config", "config.yaml", "Path to configuration file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	log.Println("=== FS290 — S3 Bucket Manager ===")
	log.Printf("Version: %s", version)
	log.Printf("Listening on %s:%d", cfg.Server.Host, cfg.Server.Port)

	if len(cfg.Buckets) > 0 {
		log.Printf("Managing %d bucket(s)", len(cfg.Buckets))
	} else {
		log.Println("Managing ALL buckets in the account")
	}

	if err := server.Start(cfg, version); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}
