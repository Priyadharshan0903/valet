// Package config reads Valet's settings from the environment, denying by
// default: VALET_ENV is required, and the local key provider and the in-memory
// store are dev only.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/Priyadharshan0903/valet/internal/valeturl"
)

type Env string

const (
	EnvDev  Env = "dev"
	EnvProd Env = "prod"
)

type KeyProviderKind string

const (
	KeyProviderLocal KeyProviderKind = "local" // dev only
	KeyProviderKMS   KeyProviderKind = "kms"
)

type StoreKind string

const (
	StoreMemory   StoreKind = "memory" // dev only
	StoreDynamoDB StoreKind = "dynamodb"
)

const LocalMasterKeySize = 32

type Config struct {
	Env              Env
	Local            bool // plain HTTP server instead of Lambda
	Addr             string
	PublicURL        *url.URL // how clients reach Valet, such as https://api.example.com
	Store            StoreKind
	DynamoDBEndpoint string // DynamoDB Local; empty in prod
	KeyProvider      KeyProviderKind
	KMSKeyID         string
	NtfyURL          string // topic for approval alerts, dev only
	NtfyURLParam     string // name of an SSM parameter with the topic
	Login            *Login // nil turns the dashboard's API off
	LocalMasterKey   []byte // nil: ephemeral key per process; zeroed once the provider is built
}

// CallbackPath is where GitHub sends the browser back to.
const CallbackPath = "/auth/github/callback"

// Login holds what the dashboard needs. It comes with VALET_DASHBOARD_URL.
type Login struct {
	Dashboard         *url.URL // such as https://app.example.com
	Callback          *url.URL // CallbackPath, on the address that the browser uses
	Domain            string   // what the dashboard and the API share, such as example.com
	GitHubClientID    string
	GitHubOwnerID     int64
	ClientSecret      string // dev only
	ClientSecretParam string // name of an SSM parameter
}

// Load reads Config from the environment. VALET_ENV is required.
func Load() (Config, error) {
	return FromLookup(os.LookupEnv)
}

// FromLookup lets tests supply a fake environment.
func FromLookup(lookup func(string) (string, bool)) (Config, error) {
	get := func(k string) string {
		v, _ := lookup(k)
		return v
	}

	var c Config

	switch env := Env(get("VALET_ENV")); env {
	case EnvDev, EnvProd:
		c.Env = env
	case "":
		return Config{}, errors.New(`VALET_ENV is required ("dev" or "prod")`)
	default:
		return Config{}, fmt.Errorf(`VALET_ENV must be "dev" or "prod", got %q`, env)
	}

	switch v := get("VALET_LOCAL"); v {
	case "1":
		c.Local = true
	case "", "0":
	default:
		return Config{}, fmt.Errorf(`VALET_LOCAL must be "1" or "0", got %q`, v)
	}

	c.Addr = get("VALET_ADDR")
	if c.Addr == "" {
		// Loopback only: a dev server should not be reachable from the network.
		c.Addr = "127.0.0.1:8787"
	}
	if ap, err := netip.ParseAddrPort(c.Addr); err != nil || !ap.Addr().IsLoopback() {
		return Config{}, fmt.Errorf("VALET_ADDR must be a loopback IP and port, such as 127.0.0.1:8787, got %q", c.Addr)
	}

	if err := c.loadStore(get); err != nil {
		return Config{}, err
	}

	kp := KeyProviderKind(get("VALET_KEY_PROVIDER"))
	if kp == "" {
		kp = KeyProviderKMS
	}
	switch kp {
	case KeyProviderKMS:
		if c.KMSKeyID = get("VALET_KMS_KEY_ID"); c.KMSKeyID == "" {
			return Config{}, errors.New("VALET_KMS_KEY_ID is required with the KMS key provider")
		}
	case KeyProviderLocal:
		if c.Env != EnvDev {
			return Config{}, fmt.Errorf("the local key provider is dev only and is refused when VALET_ENV=%s", c.Env)
		}
	default:
		return Config{}, fmt.Errorf(`VALET_KEY_PROVIDER must be "kms" or "local", got %q`, kp)
	}
	c.KeyProvider = kp

	if raw := get("VALET_LOCAL_MASTER_KEY"); raw != "" {
		if kp != KeyProviderLocal {
			return Config{}, errors.New("VALET_LOCAL_MASTER_KEY is set but VALET_KEY_PROVIDER is not local")
		}
		key, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return Config{}, errors.New("VALET_LOCAL_MASTER_KEY is not valid base64")
		}
		if len(key) != LocalMasterKeySize {
			return Config{}, fmt.Errorf("VALET_LOCAL_MASTER_KEY must decode to %d bytes", LocalMasterKeySize)
		}
		c.LocalMasterKey = key
	}

	if err := c.loadPublicURL(get); err != nil {
		return Config{}, err
	}
	if err := c.loadLogin(get); err != nil {
		return Config{}, err
	}
	return c, nil
}

// loadLogin needs all of its settings or none. The dashboard and the API must
// share a domain, because browsers do not send a SameSite=Strict cookie anywhere
// else.
func (c *Config) loadLogin(get func(string) string) error {
	raw := get("VALET_DASHBOARD_URL")
	if raw == "" {
		if get("VALET_GITHUB_CLIENT_ID") != "" || get("VALET_GITHUB_OWNER_ID") != "" {
			return errors.New("VALET_DASHBOARD_URL is required with the VALET_GITHUB settings")
		}
		if get("VALET_NTFY_URL") != "" || get("VALET_NTFY_URL_PARAM") != "" {
			return errors.New("VALET_DASHBOARD_URL is required with VALET_NTFY_URL, because you approve requests in the dashboard")
		}
		return nil
	}
	dashboard, err := valeturl.Parse(raw)
	if err != nil {
		return errors.New("VALET_DASHBOARD_URL must look like https://app.example.com, with no path")
	}
	l := &Login{
		Dashboard: dashboard, GitHubClientID: get("VALET_GITHUB_CLIENT_ID"),
		ClientSecret: get("VALET_GITHUB_CLIENT_SECRET"), ClientSecretParam: get("VALET_GITHUB_CLIENT_SECRET_PARAM"),
	}
	callback := *c.PublicURL
	if c.Env == EnvDev {
		// Cookies and passkeys need a name, not an IP, and the same one on both
		// sides. So the browser must reach Valet as localhost too.
		if dashboard.Hostname() != "localhost" {
			return errors.New("VALET_DASHBOARD_URL must be on localhost in dev, such as http://localhost:5173")
		}
		l.Domain = "localhost"
		callback.Host = "localhost:" + callback.Port()
	} else {
		_, l.Domain, _ = strings.Cut(callback.Hostname(), ".")
		if dashboard.Scheme != "https" || dashboard.Port() != "" || !strings.Contains(l.Domain, ".") || !strings.HasSuffix(dashboard.Hostname(), "."+l.Domain) {
			return errors.New("VALET_DASHBOARD_URL must use https and share the domain of VALET_PUBLIC_URL, such as https://app.example.com with https://api.example.com")
		}
	}
	callback.Path = CallbackPath
	l.Callback = &callback

	if l.GitHubClientID == "" {
		return errors.New("VALET_GITHUB_CLIENT_ID is required with VALET_DASHBOARD_URL")
	}
	if l.GitHubOwnerID, err = strconv.ParseInt(get("VALET_GITHUB_OWNER_ID"), 10, 64); err != nil || l.GitHubOwnerID <= 0 {
		return errors.New("VALET_GITHUB_OWNER_ID must be your numeric GitHub user ID, not your user name")
	}
	if (l.ClientSecret == "") == (l.ClientSecretParam == "") {
		return errors.New("set one of VALET_GITHUB_CLIENT_SECRET and VALET_GITHUB_CLIENT_SECRET_PARAM")
	}
	if l.ClientSecret != "" && c.Env != EnvDev {
		return fmt.Errorf("VALET_GITHUB_CLIENT_SECRET is dev only and is refused when VALET_ENV=%s: use VALET_GITHUB_CLIENT_SECRET_PARAM", c.Env)
	}
	c.Login = l
	return c.loadNtfy(get)
}

// loadNtfy reads where approval alerts go. The topic works like a password, so in
// prod it comes from Parameter Store.
func (c *Config) loadNtfy(get func(string) string) error {
	c.NtfyURL, c.NtfyURLParam = get("VALET_NTFY_URL"), get("VALET_NTFY_URL_PARAM")
	switch {
	case c.NtfyURL != "" && c.NtfyURLParam != "":
		return errors.New("set only one of VALET_NTFY_URL and VALET_NTFY_URL_PARAM")
	case c.NtfyURL != "" && c.Env != EnvDev:
		return fmt.Errorf("VALET_NTFY_URL is dev only and is refused when VALET_ENV=%s: use VALET_NTFY_URL_PARAM", c.Env)
	case c.NtfyURL != "":
		if u, err := url.Parse(c.NtfyURL); err != nil || u.Scheme != "https" || u.Host == "" || len(u.Path) < 2 {
			return errors.New("VALET_NTFY_URL must look like https://ntfy.sh/<topic>")
		}
	}
	return nil
}

// loadPublicURL reads the address that tokens are bound to. It must come from the
// owner and never from a request.
func (c *Config) loadPublicURL(get func(string) string) error {
	raw := get("VALET_PUBLIC_URL")
	if raw == "" {
		if c.Env != EnvDev {
			return fmt.Errorf("VALET_PUBLIC_URL is required when VALET_ENV=%s", c.Env)
		}
		raw = "http://" + c.Addr
	}
	u, err := valeturl.Parse(raw)
	if err != nil {
		return fmt.Errorf("VALET_PUBLIC_URL: %w", err)
	}
	if c.Env != EnvDev && u.Scheme != "https" {
		return fmt.Errorf("VALET_PUBLIC_URL must use https when VALET_ENV=%s", c.Env)
	}
	c.PublicURL = u
	return nil
}

// loadStore picks the store. In dev, DynamoDB always means DynamoDB Local: the
// endpoint is required, so dev can never write to a real AWS account.
func (c *Config) loadStore(get func(string) string) error {
	c.Store = StoreKind(get("VALET_STORE"))
	if c.Store == "" {
		c.Store = StoreDynamoDB
		if c.Env == EnvDev {
			c.Store = StoreMemory
		}
	}
	c.DynamoDBEndpoint = get("VALET_DYNAMODB_ENDPOINT")

	switch c.Store {
	case StoreMemory:
		if c.Env != EnvDev {
			return fmt.Errorf("the memory store is dev only and is refused when VALET_ENV=%s", c.Env)
		}
		if c.DynamoDBEndpoint != "" {
			return errors.New("VALET_DYNAMODB_ENDPOINT is set but VALET_STORE is not dynamodb")
		}
	case StoreDynamoDB:
		if c.Env != EnvDev {
			if c.DynamoDBEndpoint != "" {
				return fmt.Errorf("VALET_DYNAMODB_ENDPOINT is dev only and is refused when VALET_ENV=%s", c.Env)
			}
			return nil
		}
		if !isLoopbackURL(c.DynamoDBEndpoint) {
			return fmt.Errorf("VALET_DYNAMODB_ENDPOINT must be a loopback URL, such as http://127.0.0.1:8000, got %q", c.DynamoDBEndpoint)
		}
	default:
		return fmt.Errorf(`VALET_STORE must be "memory" or "dynamodb", got %q`, c.Store)
	}
	return nil
}

// isLoopbackURL accepts only http URLs whose host is a loopback IP. Hostnames
// are refused, because DNS decides where they point.
func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.IsLoopback()
}
