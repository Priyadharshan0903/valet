package config

import (
	"bytes"
	"encoding/base64"
	"maps"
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

func TestLogin(t *testing.T) {
	prod := map[string]string{
		"VALET_ENV": "prod", "VALET_KMS_KEY_ID": "alias/valet", "VALET_PUBLIC_URL": "https://api.example.com",
		"VALET_DASHBOARD_URL": "https://app.example.com", "VALET_GITHUB_CLIENT_ID": "client", "VALET_GITHUB_OWNER_ID": "4242",
		"VALET_GITHUB_CLIENT_SECRET_PARAM": "/valet/github-client-secret",
	}
	dev := map[string]string{
		"VALET_ENV": "dev", "VALET_LOCAL": "1", "VALET_KEY_PROVIDER": "local",
		"VALET_DASHBOARD_URL": "http://localhost:5173", "VALET_GITHUB_CLIENT_ID": "client", "VALET_GITHUB_OWNER_ID": "4242",
		"VALET_GITHUB_CLIENT_SECRET": "SECRETVALUE",
	}
	for _, tt := range []struct {
		env              map[string]string
		callback, domain string
	}{
		{prod, "https://api.example.com/auth/github/callback", "example.com"},
		{dev, "http://localhost:8787/auth/github/callback", "localhost"},
	} {
		c, err := FromLookup(lookupFrom(tt.env))
		if err != nil {
			t.Fatal(err)
		}
		if c.Login.Callback.String() != tt.callback || c.Login.Callback.Path != CallbackPath || c.Login.Domain != tt.domain || c.Login.GitHubOwnerID != 4242 {
			t.Errorf("Login = %+v", c.Login)
		}
	}

	for _, tt := range []struct {
		name       string
		base       map[string]string
		key, value string
		wantErr    string
	}{
		{"a user name as the owner", prod, "VALET_GITHUB_OWNER_ID", "someone", "numeric"},
		{"no owner", prod, "VALET_GITHUB_OWNER_ID", "", "numeric"},
		{"no client ID", prod, "VALET_GITHUB_CLIENT_ID", "", "VALET_GITHUB_CLIENT_ID is required"},
		{"no secret", prod, "VALET_GITHUB_CLIENT_SECRET_PARAM", "", "set one of"},
		{"both secrets", prod, "VALET_GITHUB_CLIENT_SECRET", "SECRETVALUE", "set one of"},
		{"no dashboard", prod, "VALET_DASHBOARD_URL", "", "VALET_DASHBOARD_URL is required"},
		{"a dashboard on another domain", prod, "VALET_DASHBOARD_URL", "https://owner.github.io", "share the domain"},
		{"a dashboard on a look-alike", prod, "VALET_DASHBOARD_URL", "https://appexample.com", "share the domain"},
		{"a dashboard on http", prod, "VALET_DASHBOARD_URL", "http://app.example.com", "must look like"},
		{"a dashboard with a path", prod, "VALET_DASHBOARD_URL", "https://app.example.com/valet", "must look like"},
		{"an API without a subdomain", prod, "VALET_PUBLIC_URL", "https://example.com", "share the domain"},
		{"a topic in the environment in prod", prod, "VALET_NTFY_URL", "https://ntfy.sh/SECRETVALUE", "dev only"},
		{"a topic without https", dev, "VALET_NTFY_URL", "http://ntfy.sh/SECRETVALUE", "must look like"},
		{"no topic", dev, "VALET_NTFY_URL", "https://ntfy.sh/", "must look like"},
		{"an IP in dev", dev, "VALET_DASHBOARD_URL", "http://127.0.0.1:5173", "localhost"},
	} {
		env := maps.Clone(tt.base)
		env[tt.key] = tt.value
		if _, err := FromLookup(lookupFrom(env)); err == nil || !strings.Contains(err.Error(), tt.wantErr) || strings.Contains(err.Error(), "SECRETVALUE") {
			t.Errorf("%s: err = %v, want it to contain %q", tt.name, err, tt.wantErr)
		}
	}
	env := maps.Clone(prod)
	delete(env, "VALET_GITHUB_CLIENT_SECRET_PARAM")
	env["VALET_GITHUB_CLIENT_SECRET"] = "SECRETVALUE"
	if _, err := FromLookup(lookupFrom(env)); err == nil || !strings.Contains(err.Error(), "dev only") || strings.Contains(err.Error(), "SECRETVALUE") {
		t.Errorf("a secret in the environment in prod: err = %v", err)
	}
}
