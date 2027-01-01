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
			name: "prod defaults to KMS, DynamoDB and loopback address",
			env:  map[string]string{"VALET_ENV": "prod", "VALET_KMS_KEY_ID": "alias/valet", "VALET_PUBLIC_URL": "https://api.example.com"},
			check: func(t *testing.T, c Config) {
				if c.KeyProvider != KeyProviderKMS || c.KMSKeyID != "alias/valet" {
					t.Errorf("KeyProvider = %q with key %q, want kms with alias/valet", c.KeyProvider, c.KMSKeyID)
				}
				if c.Store != StoreDynamoDB || c.DynamoDBEndpoint != "" {
					t.Errorf("Store = %q at %q, want dynamodb in AWS", c.Store, c.DynamoDBEndpoint)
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
			name:    "prod needs a public URL",
			env:     map[string]string{"VALET_ENV": "prod", "VALET_KMS_KEY_ID": "alias/valet"},
			wantErr: "VALET_PUBLIC_URL is required",
		},
		{
			name:    "prod needs https in the public URL",
			env:     map[string]string{"VALET_ENV": "prod", "VALET_KMS_KEY_ID": "alias/valet", "VALET_PUBLIC_URL": "http://127.0.0.1:8787"},
			wantErr: "must use https",
		},
		{
			name: "dev defaults the public URL to the local address",
			env:  map[string]string{"VALET_ENV": "dev", "VALET_KEY_PROVIDER": "local", "VALET_ADDR": "127.0.0.1:9000"},
			check: func(t *testing.T, c Config) {
				if c.PublicURL.String() != "http://127.0.0.1:9000" {
					t.Errorf("PublicURL = %s", c.PublicURL)
				}
			},
		},
		{
			name:    "KMS without a key ID is refused",
			env:     map[string]string{"VALET_ENV": "prod"},
			wantErr: "VALET_KMS_KEY_ID is required",
		},
		{
			name: "dev defaults to the memory store",
			env:  map[string]string{"VALET_ENV": "dev", "VALET_KEY_PROVIDER": "local"},
			check: func(t *testing.T, c Config) {
				if c.Store != StoreMemory {
					t.Errorf("Store = %q, want memory", c.Store)
				}
			},
		},
		{
			name:    "memory store is refused in prod",
			env:     map[string]string{"VALET_ENV": "prod", "VALET_STORE": "memory"},
			wantErr: "dev only",
		},
		{
			name:    "unknown store is refused",
			env:     map[string]string{"VALET_ENV": "dev", "VALET_STORE": "postgres"},
			wantErr: "VALET_STORE must be",
		},
		{
			name: "dev uses DynamoDB Local on loopback",
			env: map[string]string{
				"VALET_ENV": "dev", "VALET_KEY_PROVIDER": "local",
				"VALET_STORE": "dynamodb", "VALET_DYNAMODB_ENDPOINT": "http://127.0.0.1:8000",
			},
			check: func(t *testing.T, c Config) {
				if c.Store != StoreDynamoDB || c.DynamoDBEndpoint != "http://127.0.0.1:8000" {
					t.Errorf("Store = %q at %q", c.Store, c.DynamoDBEndpoint)
				}
			},
		},
		{
			name:    "dev never falls back to DynamoDB in AWS",
			env:     map[string]string{"VALET_ENV": "dev", "VALET_STORE": "dynamodb"},
			wantErr: "must be a loopback URL",
		},
		{
			name: "non-loopback DynamoDB endpoint is refused",
			env: map[string]string{
				"VALET_ENV": "dev", "VALET_STORE": "dynamodb", "VALET_DYNAMODB_ENDPOINT": "http://10.0.0.5:8000",
			},
			wantErr: "must be a loopback URL",
		},
		{
			name: "DynamoDB endpoint given as a hostname is refused",
			env: map[string]string{
				"VALET_ENV": "dev", "VALET_STORE": "dynamodb", "VALET_DYNAMODB_ENDPOINT": "http://localhost:8000",
			},
			wantErr: "must be a loopback URL",
		},
		{
			name:    "DynamoDB endpoint is refused in prod",
			env:     map[string]string{"VALET_ENV": "prod", "VALET_DYNAMODB_ENDPOINT": "http://127.0.0.1:8000"},
			wantErr: "dev only",
		},
		{
			name:    "DynamoDB endpoint without the dynamodb store is refused",
			env:     map[string]string{"VALET_ENV": "dev", "VALET_DYNAMODB_ENDPOINT": "http://127.0.0.1:8000"},
			wantErr: "is not dynamodb",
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
			env:  map[string]string{"VALET_ENV": "dev", "VALET_KEY_PROVIDER": "local", "VALET_ADDR": "[::1]:8787"},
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
				"VALET_ENV": "dev", "VALET_KMS_KEY_ID": "alias/valet", "VALET_LOCAL_MASTER_KEY": devKeyB64,
			},
			wantErr: "is not local",
		},
		{
			name: "dev client token in local dev",
			env: map[string]string{
				"VALET_ENV": "dev", "VALET_LOCAL": "1", "VALET_KEY_PROVIDER": "local",
				"VALET_DEV_CLIENT_TOKEN": strings.Repeat("t", MinDevTokenLen),
			},
			check: func(t *testing.T, c Config) {
				if len(c.DevClientToken) != MinDevTokenLen {
					t.Error("DevClientToken not read")
				}
			},
		},
		{
			name: "dev client token is refused in prod",
			env: map[string]string{
				"VALET_ENV": "prod", "VALET_LOCAL": "1", "VALET_KMS_KEY_ID": "alias/valet",
				"VALET_DEV_CLIENT_TOKEN": strings.Repeat("t", MinDevTokenLen),
			},
			wantErr: "VALET_DEV_CLIENT_TOKEN needs",
		},
		{
			name: "dev client token is refused on Lambda",
			env: map[string]string{
				"VALET_ENV": "dev", "VALET_KEY_PROVIDER": "local",
				"VALET_DEV_CLIENT_TOKEN": strings.Repeat("t", MinDevTokenLen),
			},
			wantErr: "VALET_DEV_CLIENT_TOKEN needs",
		},
		{
			name: "short dev client token is refused without echoing it",
			env: map[string]string{
				"VALET_ENV": "dev", "VALET_LOCAL": "1", "VALET_KEY_PROVIDER": "local",
				"VALET_DEV_CLIENT_TOKEN": "SECRETVALUE",
			},
			wantErr: "at least 32 characters",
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
