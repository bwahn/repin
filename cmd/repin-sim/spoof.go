// This file is strictly isolated from internal/reporter: it is the only
// place in repin-sim (and the only place in this repository outside of a
// test asserting the opposite) that ever sets an X-Tenant-ID header or
// injects a tenant_id body field. It exists solely to drive
// --scenario spoof-tenant, which tests that repin-platform resolves the
// ingest tenant strictly from the verified credential (bearer token hash
// or mTLS cert CN/SAN) and never from anything in the request itself. A
// correctly behaving platform either ignores the spoofed header/field
// entirely (attributing the event to the real, authenticated tenant) or
// rejects the request outright — it must never route the event under
// --spoof-tenant's value. internal/reporter itself is never imported for
// its HTTP-sending behavior here; only its already-resolved credential
// material (via a fresh http.Client built the same way) is reused, so a
// change to this file can never weaken internal/reporter's own tenant
// isolation.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/bwahn/repin/internal/reporter"
	"github.com/bwahn/repin/pkg/telemetry"
)

// spoofSender sends heartbeats/snapshots with a spoofed X-Tenant-ID header
// and an injected tenant_id body field, while authenticating with the
// same real credential every other scenario uses. It implements the same
// Sender interface runner.go uses for the real reporter.Client, so
// runner.go need not branch on scenario when picking which sender to use.
type spoofSender struct {
	baseURL     string
	httpClient  *http.Client
	token       string
	authMode    AuthMode
	spoofTenant string
	timeout     time.Duration
}

// newSpoofSender resolves cfg's credential (env/file token, or mTLS
// keypair) itself, independent of reporter.Config.Validate, since this
// sender deliberately never calls into internal/reporter.
func newSpoofSender(cfg Config) (*spoofSender, error) {
	s := &spoofSender{
		baseURL:     strings.TrimRight(cfg.BaseURL, "/"),
		authMode:    cfg.AuthMode,
		spoofTenant: cfg.SpoofTenant,
		timeout:     cfg.Timeout,
	}

	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		MaxIdleConnsPerHost:   cfg.Workers,
		MaxIdleConns:          cfg.Workers,
	}

	switch cfg.AuthMode {
	case AuthModeToken:
		token, err := resolveSpoofToken(cfg.TokenEnv, cfg.TokenFile)
		if err != nil {
			return nil, err
		}
		s.token = token
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	case AuthModeMTLS:
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("spoof-tenant: loading client keypair: %w", err)
		}
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		if cfg.CAFile != "" {
			pemBytes, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("spoof-tenant: reading CA file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("spoof-tenant: CA file contains no usable certificates")
			}
			tlsConfig.RootCAs = pool
		}
		transport.TLSClientConfig = tlsConfig
	default:
		return nil, fmt.Errorf("spoof-tenant: unknown auth mode %q", cfg.AuthMode)
	}

	s.httpClient = &http.Client{Transport: transport, Timeout: s.timeout}
	return s, nil
}

func resolveSpoofToken(tokenEnv, tokenFile string) (string, error) {
	switch {
	case tokenEnv != "" && tokenFile != "":
		return "", fmt.Errorf("spoof-tenant: --token-env and --token-file are mutually exclusive")
	case tokenEnv != "":
		v, ok := os.LookupEnv(tokenEnv)
		if !ok || strings.TrimSpace(v) == "" {
			return "", fmt.Errorf("spoof-tenant: token env var %q is not set", tokenEnv)
		}
		return strings.TrimRight(v, "\r\n"), nil
	case tokenFile != "":
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", fmt.Errorf("spoof-tenant: reading token file: %w", err)
		}
		v := strings.TrimRight(string(raw), "\r\n")
		if v == "" {
			return "", fmt.Errorf("spoof-tenant: token file is empty")
		}
		return v, nil
	default:
		return "", fmt.Errorf("spoof-tenant: token auth requires --token-env or --token-file")
	}
}

// injectTenantID marshals v, then injects a "tenant_id" key into the
// resulting JSON object via a generic map round-trip, since
// pkg/telemetry's typed structs deliberately have no such field.
func injectTenantID(v interface{}, tenantID string) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	m["tenant_id"] = tenantID
	return json.Marshal(m)
}

func (s *spoofSender) send(ctx context.Context, path string, body []byte) (*reporter.SendResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", s.spoofTenant)
	if s.authMode == AuthModeToken {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

	var parsed struct {
		Deduplicated bool `json:"deduplicated"`
	}
	_ = json.Unmarshal(rawBody, &parsed)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("spoof-tenant: HTTP %d: %s", resp.StatusCode, string(rawBody))
	}
	return &reporter.SendResult{StatusCode: resp.StatusCode, Deduplicated: parsed.Deduplicated, Attempts: 1}, nil
}

// SendHeartbeat satisfies Sender: sends hb with the spoofed header and an
// injected tenant_id body field.
func (s *spoofSender) SendHeartbeat(ctx context.Context, hb *telemetry.Heartbeat) (*reporter.SendResult, error) {
	body, err := injectTenantID(hb, s.spoofTenant)
	if err != nil {
		return nil, err
	}
	return s.send(ctx, "/api/v1/ingest/heartbeat", body)
}

// SendSnapshot satisfies Sender: sends snap with the spoofed header and an
// injected tenant_id body field.
func (s *spoofSender) SendSnapshot(ctx context.Context, snap *telemetry.FleetSnapshot) (*reporter.SendResult, error) {
	body, err := injectTenantID(snap, s.spoofTenant)
	if err != nil {
		return nil, err
	}
	return s.send(ctx, "/api/v1/ingest/snapshot", body)
}
