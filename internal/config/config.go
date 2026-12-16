// Package config reads Valet's settings from the environment, denying by
// default: VALET_ENV is required and the local key provider is dev only.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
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

const LocalMasterKeySize = 32

type Config struct {
	Env            Env
	Local          bool // plain HTTP server instead of Lambda
	Addr           string
	KeyProvider    KeyProviderKind
	LocalMasterKey []byte // nil: ephemeral key per process; zeroed once the provider is built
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

	kp := KeyProviderKind(get("VALET_KEY_PROVIDER"))
	if kp == "" {
		kp = KeyProviderKMS
	}
	switch kp {
	case KeyProviderKMS:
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

	return c, nil
}
