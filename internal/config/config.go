package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Port int    `yaml:"port"`
	Host string `yaml:"host"`
}

// DatabaseConfig holds PostgreSQL connection settings.
type DatabaseConfig struct {
	DSN string `yaml:"dsn"`
}

// AWSConfig holds AWS credentials and region.
type AWSConfig struct {
	AccessKeyID     string `yaml:"access_key_id"`
	SecretAccessKey string `yaml:"secret_access_key"`
	Region          string `yaml:"region"`
	Endpoint        string `yaml:"endpoint"`
	UsePathStyle    bool   `yaml:"use_path_style"`
}

// BucketEntry represents a configured bucket with an optional friendly label.
type BucketEntry struct {
	Name  string `yaml:"name"`
	Label string `yaml:"label"`
}

// LDAPConfig holds LDAP authentication settings.
type LDAPConfig struct {
	Enabled       bool              `yaml:"enabled"`
	URL           string            `yaml:"url"`
	BindDN        string            `yaml:"bind_dn"`
	BindPassword  string            `yaml:"bind_password"`
	BaseDN        string            `yaml:"base_dn"`
	UserFilter    string            `yaml:"user_filter"`
	UsernameAttr  string            `yaml:"username_attr"`
	EmailAttr     string            `yaml:"email_attr"`
	GroupFilter   string            `yaml:"group_filter"`
	GroupMapping  map[string]string `yaml:"group_mapping"`
}

// OIDCProviderConfig holds settings for a single OIDC provider.
type OIDCProviderConfig struct {
	Label         string            `yaml:"label"`
	IssuerURL     string            `yaml:"issuer_url"`
	ClientID      string            `yaml:"client_id"`
	ClientSecret  string            `yaml:"client_secret"`
	RedirectURL   string            `yaml:"redirect_url"`
	Scopes        []string          `yaml:"scopes"`
	UsernameClaim string            `yaml:"username_claim"`
	GroupsClaim   string            `yaml:"groups_claim"`
	GroupMapping  map[string][]string `yaml:"group_mapping"`
}

// OIDCConfig holds OIDC authentication settings.
type OIDCConfig struct {
	Enabled   bool                          `yaml:"enabled"`
	Providers map[string]OIDCProviderConfig `yaml:"providers"`
}

// Config is the root application configuration.
type Config struct {
	Server        ServerConfig   `yaml:"server"`
	Database      DatabaseConfig `yaml:"database"`
	AWS           AWSConfig      `yaml:"aws"`
	Buckets       []BucketEntry  `yaml:"buckets"`
	MaxUploadSize int64          `yaml:"max_upload_size"`
	LDAP          LDAPConfig     `yaml:"ldap"`
	OIDC          OIDCConfig     `yaml:"oidc"`
}

// Load reads and parses the configuration file at path.
// Sensible defaults are applied when fields are missing.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}

	// Apply defaults.
	if cfg.Server.Port == 0 {
		cfg.Server.Port = 8080
	}
	if cfg.Server.Host == "" {
		cfg.Server.Host = "0.0.0.0"
	}
	if cfg.MaxUploadSize == 0 {
		cfg.MaxUploadSize = 104857600 // 100 MB
	}
	if cfg.AWS.Region == "" {
		cfg.AWS.Region = "us-east-1"
	}

	// Validate required fields.
	if cfg.Database.DSN == "" {
		return nil, fmt.Errorf("database.dsn is required")
	}
	if cfg.AWS.AccessKeyID == "" || cfg.AWS.SecretAccessKey == "" {
		return nil, fmt.Errorf("aws.access_key_id and aws.secret_access_key are required")
	}

	return cfg, nil
}
