// Package service runs the agent as a Windows service or a systemd unit.
package service

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/kardianos/service"
)

// Name of the service on every platform.
const Name = "itdoc-agent"

// RunFunc is the agent's main loop; it returns when the context ends.
type RunFunc func(ctx context.Context) error

// ExitRestart is the exit code that asks the service manager for a restart (after an update).
const ExitRestart = 3

type program struct {
	run    RunFunc
	cancel context.CancelFunc
	done   chan error
}

func (p *program) Start(service.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.done = make(chan error, 1)
	go func() {
		err := p.run(ctx)
		p.done <- err
		if err != nil && !errors.Is(err, context.Canceled) {
			// Not stopped by the manager (update installed, fatal error): exit
			// with a failure so the manager starts the new binary.
			os.Exit(ExitRestart)
		}
	}()
	return nil
}

func (p *program) Stop(service.Service) error {
	if p.cancel != nil {
		p.cancel()
		select {
		case <-p.done:
		case <-time.After(20 * time.Second):
		}
	}
	return nil
}

// New describes the service; args are the arguments the manager starts it
// with, executable the binary it runs ("" for the running one).
func New(run RunFunc, args []string, executable string) (service.Service, error) {
	return service.New(&program{run: run}, &service.Config{
		Name:        Name,
		DisplayName: "ITDoc Agent",
		Description: "Network discovery and monitoring for ITDoc.",
		Arguments:   args,
		Executable:  executable,
		Option: service.KeyValue{
			// systemd: always restart; Windows: restart on failure (update installed).
			"Restart":                "always",
			"OnFailure":              "restart",
			"OnFailureDelayDuration": "5s",
			"DelayedAutoStart":       true,
		},
	})
}

// Control runs install, uninstall, start, stop or restart.
func Control(s service.Service, action string) error {
	return service.Control(s, action)
}

// Interactive is false when started by the service manager.
func Interactive() bool { return service.Interactive() }

// Status in words.
func Status(s service.Service) string {
	status, err := s.Status()
	if err != nil {
		return "not installed (" + err.Error() + ")"
	}
	switch status {
	case service.StatusRunning:
		return "running"
	case service.StatusStopped:
		return "stopped"
	default:
		return "unknown"
	}
}
