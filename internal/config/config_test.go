package config

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func lookupFrom(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestFromLookup(t *testing.T) {
	devKey := bytes.Repeat([]byte{7}, LocalMasterKeySize)
	devKeyB64 := base64.StdEncoding.EncodeToString(devKey)

	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
		check   func(t *testing.T, c Config)
	}{
		{
			name:    "missing VALET_ENV is refused",
			env:     map[string]string{},
			wantErr: "VALET_ENV is required",
		},
		{
			name:    "unknown VALET_ENV is refused",
			env:     map[string]string{"VALET_ENV": "staging"},
			wantErr: "VALET_ENV must be",
		},
		{
			name: "prod defaults to KMS and loopback address",
			env:  map[string]string{"VALET_ENV": "prod"},
			check: func(t *testing.T, c Config) {
				if c.KeyProvider != KeyProviderKMS {
					t.Errorf("KeyProvider = %q, want kms", c.KeyProvider)
				}
				if c.Addr != "127.0.0.1:8787" {
					t.Errorf("Addr = %q, want 127.0.0.1:8787", c.Addr)
				}
				if c.Local {
					t.Error("Local = true, want false")
				}
			},
		},
		{
			name:    "local key provider is refused in prod",
			env:     map[string]string{"VALET_ENV": "prod", "VALET_KEY_PROVIDER": "local"},
			wantErr: "dev only",
		},
		{
			name: "local key provider is allowed in dev",
			env:  map[string]string{"VALET_ENV": "dev", "VALET_KEY_PROVIDER": "local", "VALET_LOCAL": "1"},
			check: func(t *testing.T, c Config) {
				if c.KeyProvider != KeyProviderLocal || !c.Local {
					t.Errorf("got %+v", c)
				}
				if c.LocalMasterKey != nil {
					t.Error("LocalMasterKey should be nil when not set")
				}
			},
		},
		{
			name: "IPv6 loopback address is allowed",
			env:  map[string]string{"VALET_ENV": "dev", "VALET_ADDR": "[::1]:8787"},
			check: func(t *testing.T, c Config) {
				if c.Addr != "[::1]:8787" {
					t.Errorf("Addr = %q", c.Addr)
				}
			},
		},
		{
			name:    "IPv4 wildcard address is refused",
			env:     map[string]string{"VALET_ENV": "dev", "VALET_ADDR": "0.0.0.0:8787"},
			wantErr: "VALET_ADDR must be a loopback",
		},
		{
			name:    "IPv6 wildcard address is refused",
			env:     map[string]string{"VALET_ENV": "dev", "VALET_ADDR": "[::]:8787"},
			wantErr: "VALET_ADDR must be a loopback",
		},
		{
			name:    "non-loopback address is refused",
			env:     map[string]string{"VALET_ENV": "dev", "VALET_ADDR": "192.168.1.5:8787"},
			wantErr: "VALET_ADDR must be a loopback",
		},
		{
			name:    "address without an IP is refused",
			env:     map[string]string{"VALET_ENV": "dev", "VALET_ADDR": ":8787"},
			wantErr: "VALET_ADDR must be a loopback",
		},
		{
			name:    "hostname is refused",
			env:     map[string]string{"VALET_ENV": "dev", "VALET_ADDR": "localhost:8787"},
			wantErr: "VALET_ADDR must be a loopback",
		},
		{
			name:    "unknown key provider is refused",
			env:     map[string]string{"VALET_ENV": "dev", "VALET_KEY_PROVIDER": "vault"},
			wantErr: "VALET_KEY_PROVIDER must be",
		},
		{
			name:    "invalid VALET_LOCAL is refused",
			env:     map[string]string{"VALET_ENV": "dev", "VALET_LOCAL": "yes"},
			wantErr: "VALET_LOCAL must be",
		},
		{
			name: "valid local master key is decoded",
			env: map[string]string{
				"VALET_ENV": "dev", "VALET_KEY_PROVIDER": "local", "VALET_LOCAL_MASTER_KEY": devKeyB64,
			},
			check: func(t *testing.T, c Config) {
				if !bytes.Equal(c.LocalMasterKey, devKey) {
					t.Error("LocalMasterKey not decoded")
				}
			},
		},
		{
			name: "short local master key is refused",
			env: map[string]string{
				"VALET_ENV": "dev", "VALET_KEY_PROVIDER": "local",
				"VALET_LOCAL_MASTER_KEY": base64.StdEncoding.EncodeToString([]byte("short")),
			},
			wantErr: "must decode to 32 bytes",
		},
		{
			name: "master key without the local provider is refused",
			env: map[string]string{
				"VALET_ENV": "dev", "VALET_LOCAL_MASTER_KEY": devKeyB64,
			},
			wantErr: "is not local",
		},
		{
			name: "master key error never echoes the value",
			env: map[string]string{
				"VALET_ENV": "dev", "VALET_KEY_PROVIDER": "local", "VALET_LOCAL_MASTER_KEY": "not base64 SECRETVALUE",
			},
			wantErr: "not valid base64",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := FromLookup(lookupFrom(tt.env))
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("want error containing %q, got nil", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %q, want it to contain %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), "SECRETVALUE") {
					t.Fatalf("error leaks the configured value: %q", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.check != nil {
				tt.check(t, c)
			}
		})
	}
}
