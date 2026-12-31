package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
)

// Options describes one run.
type Options struct {
	Broker  Broker
	Command []string
	Env     []string // the parent's environment

	Stdin          io.Reader
	Stdout, Stderr io.Writer

	// Interactive means the command shares a terminal with the helper. The
	// terminal sends Ctrl-C to both, so the helper must not pass it on again.
	Interactive bool
}

// Run starts the command and waits for it. It returns the command's exit code,
// or an error if the command could not be started.
func Run(ctx context.Context, o Options) (int, error) {
	if len(o.Command) == 0 {
		return 0, errors.New("a command is required")
	}
	if name := parentProxy(o.Env); name != "" {
		return 0, fmt.Errorf("%s is already set, and valetctl run cannot chain proxies: unset it first", name)
	}
	catalog, err := o.Broker.Catalog(ctx)
	if err != nil {
		return 0, fmt.Errorf("cannot get the list of secrets from Valet: %w", err)
	}
	var hosts []string
	for _, s := range catalog {
		hosts = append(hosts, s.AllowedHosts...)
	}
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	if len(hosts) == 0 {
		return 0, errors.New("this client may not use any secret yet")
	}

	ca, err := newAuthority(hosts)
	if err != nil {
		return 0, err
	}
	bundle, err := ca.bundle(lookupEnv(o.Env, "SSL_CERT_FILE"))
	if err != nil {
		return 0, err
	}
	dir, err := os.MkdirTemp("", "valet-run-") // mode 0700
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	bundlePath := filepath.Join(dir, "ca-bundle.pem")
	if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
		return 0, err
	}

	// Ctrl-C ends ctx, but the command may still need its proxy to shut down.
	h, err := startHelper(context.WithoutCancel(ctx), o.Broker, ca)
	if err != nil {
		return 0, err
	}
	defer h.close()

	env, warnings := childEnv(o.Env, h.url(), bundlePath, catalog)
	for _, w := range warnings {
		fmt.Fprintln(o.Stderr, "valetctl: warning:", w)
	}
	cmd := exec.Command(o.Command[0], o.Command[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = o.Stdin, o.Stdout, o.Stderr
	return runCommand(cmd, o.Interactive)
}

// Exit codes that shells use for a command that cannot be started.
const (
	exitNotExecutable = 126
	exitNotFound      = 127
)

func runCommand(cmd *exec.Cmd, interactive bool) (int, error) {
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2)
	defer signal.Stop(signals)

	if err := cmd.Start(); err != nil {
		code := exitNotExecutable
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			code = exitNotFound
		}
		return code, fmt.Errorf("cannot start %s: %w", cmd.Path, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	for {
		select {
		case s := <-signals:
			if interactive && (s == syscall.SIGINT || s == syscall.SIGQUIT) {
				continue
			}
			_ = cmd.Process.Signal(s)
		case err := <-done:
			if _, exited := errors.AsType[*exec.ExitError](err); err != nil && !exited {
				return 1, err
			}
			if st, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && st.Signaled() {
				return 128 + int(st.Signal()), nil // like a shell
			}
			return cmd.ProcessState.ExitCode(), nil
		}
	}
}
