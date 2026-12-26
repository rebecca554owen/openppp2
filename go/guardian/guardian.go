package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

	"ppp/guardian/binary"
	"ppp/guardian/instance"
	"ppp/guardian/profile"
)

type Guardian struct {
	cfg                       *GuardianConfig
	configPath                string
	instances                 *instance.Manager
	profiles                  *profile.Manager
	binaries                  *binary.Manager
	autoDiscoveredCount       int
	workingDirDiscoveredCount int
}

func NewGuardian(cfg *GuardianConfig, configPath string) (*Guardian, error) {
	g := &Guardian{
		cfg:        cfg,
		configPath: configPath,
		instances:  instance.NewManager(),
		profiles:   profile.NewManager(cfg.ProfilesDir, profile.BackupConfig{Enabled: cfg.Backup.Enabled, MaxBackups: cfg.Backup.MaxBackups, Dir: cfg.Backup.Dir}),
		binaries:   binary.NewManager(cfg.BinariesDir),
	}
	logsDir := cfg.LogsDir
	if logsDir == "" {
		logsDir = "logs"
		if cfg.ProfilesDir != "" && filepath.IsAbs(cfg.ProfilesDir) {
			logsDir = filepath.Join(filepath.Dir(cfg.ProfilesDir), logsDir)
		}
	}
	g.instances.SetLogsDir(logsDir)

	if restored := g.binaries.Restore(cfg.Binaries); restored > 0 {
		log.Printf("guardian: restored %d persisted binaries", restored)
	}

	scanDirs := make([]string, 0, 6)
	if cfg.BinariesDir != "" {
		scanDirs = append(scanDirs, cfg.BinariesDir)
	}
	scanDirs = append(scanDirs, ".", "./", "../bin/", "../../bin/", "/usr/local/bin/")
	seenDirs := make(map[string]struct{}, len(scanDirs))
	for _, dir := range scanDirs {
		cleanDir := filepath.Clean(dir)
		if _, seen := seenDirs[cleanDir]; seen {
			continue
		}
		seenDirs[cleanDir] = struct{}{}

		registered, err := g.binaries.AutoDiscover(dir)
		if err != nil {
			if os.IsNotExist(err) {
				log.Printf("guardian: auto-discovery skipped missing directory %s", cleanDir)
				continue
			}
			log.Printf("guardian: auto-discovery failed for %s: %v", cleanDir, err)
			continue
		}
		if len(registered) == 0 {
			log.Printf("guardian: auto-discovery found no ppp binaries in %s", cleanDir)
			continue
		}
		log.Printf("guardian: auto-discovered %d ppp binaries in %s", len(registered), cleanDir)
		g.autoDiscoveredCount += len(registered)
		if cleanDir == "." {
			g.workingDirDiscoveredCount = len(registered)
		}
	}

	for _, inst := range cfg.Instances {
		if !inst.Enabled {
			continue
		}
		if err := g.instances.Add(inst.Name, instance.Config{
			Name:       inst.Name,
			Binary:     inst.Binary,
			WorkDir:    inst.WorkDir,
			ConfigPath: inst.ConfigPath,
			Args:       inst.Args,
			Env:        inst.Env,
			StopSignal: inst.StopSignal,
			StopWaitMs: inst.StopWaitMs,
			AutoRestart: instance.AutoRestartConfig{
				Enabled:      inst.AutoRestart.Enabled,
				MaxRetries:   inst.AutoRestart.MaxRetries,
				RetryDelayMs: inst.AutoRestart.RetryDelayMs,
				ResetAfterMs: inst.AutoRestart.ResetAfterMs,
			},
			HealthCheck: instance.HealthCheckConfig{
				Enabled:      inst.HealthCheck.Enabled,
				IntervalMs:   inst.HealthCheck.IntervalMs,
				TCPPort:      inst.HealthCheck.TCPPort,
				HTTPEndpoint: inst.HealthCheck.HTTPEndpoint,
			},
			LogLines:   inst.LogLines,
			TUIEnabled: inst.TUIEnabled,
		}); err != nil {
			return nil, fmt.Errorf("add instance %s: %w", inst.Name, err)
		}
	}

	return g, nil
}

func (g *Guardian) AutoDiscoveredCount() int {
	return g.autoDiscoveredCount
}

func (g *Guardian) WorkingDirDiscoveredCount() int {
	return g.workingDirDiscoveredCount
}

func (g *Guardian) Start() {
	for _, inst := range g.cfg.Instances {
		if !inst.Enabled {
			continue
		}
		if err := g.instances.Start(inst.Name); err != nil {
			log.Printf("instance %s start failed (will retry if auto-restart enabled): %v", inst.Name, err)
		}
	}
}

func (g *Guardian) Shutdown() {
	g.instances.Shutdown()
}

func (g *Guardian) InstanceManager() *instance.Manager {
	return g.instances
}

func (g *Guardian) ProfileManager() *profile.Manager {
	return g.profiles
}

func (g *Guardian) BinaryManager() *binary.Manager {
	return g.binaries
}

func (g *Guardian) Config() *GuardianConfig {
	return g.cfg
}

func (g *Guardian) UpdateAuthConfig(enabled bool, jwtSecret string) error {
	if g.cfg == nil {
		return fmt.Errorf("guardian config is nil")
	}
	g.cfg.Auth.Enabled = enabled
	g.cfg.Auth.JWTSecret = jwtSecret
	return g.SaveConfig()
}

func (g *Guardian) SaveConfig() error {
	if g.configPath == "" {
		return fmt.Errorf("guardian config path is empty")
	}

	instances := g.instances.ListConfigs() // Sorted by name, with Args and Env cloned.
	active := make(map[string]*instance.Config, len(instances))
	for i := range instances {
		active[instances[i].Name] = &instances[i]
	}

	merged := make([]InstanceConfig, 0, len(instances))
	for _, original := range g.cfg.Instances {
		if inst, ok := active[original.Name]; ok {
			merged = append(merged, enabledInstanceConfig(inst))
			delete(active, original.Name)
		} else if !original.Enabled {
			merged = append(merged, original)
		}
	}
	for i := range instances {
		if _, ok := active[instances[i].Name]; ok {
			merged = append(merged, enabledInstanceConfig(&instances[i]))
		}
	}
	if g.binaries != nil {
		if binaries, err := g.binaries.List(); err == nil {
			g.cfg.Binaries = binaries
		}
	}

	snapshot := *g.cfg
	snapshot.Instances = merged
	if err := SaveConfigFile(g.configPath, &snapshot); err != nil {
		return err
	}
	g.cfg.Instances = merged
	return nil
}

func enabledInstanceConfig(inst *instance.Config) InstanceConfig {
	return InstanceConfig{
		Name:       inst.Name,
		Enabled:    true,
		Binary:     inst.Binary,
		WorkDir:    inst.WorkDir,
		ConfigPath: inst.ConfigPath,
		Args:       inst.Args,
		Env:        inst.Env,
		StopSignal: inst.StopSignal,
		StopWaitMs: inst.StopWaitMs,
		AutoRestart: AutoRestartConfig{
			Enabled:      inst.AutoRestart.Enabled,
			MaxRetries:   inst.AutoRestart.MaxRetries,
			RetryDelayMs: inst.AutoRestart.RetryDelayMs,
			ResetAfterMs: inst.AutoRestart.ResetAfterMs,
		},
		HealthCheck: HealthCheckConfig{
			Enabled:      inst.HealthCheck.Enabled,
			IntervalMs:   inst.HealthCheck.IntervalMs,
			TCPPort:      inst.HealthCheck.TCPPort,
			HTTPEndpoint: inst.HealthCheck.HTTPEndpoint,
		},
		LogLines:   inst.LogLines,
		TUIEnabled: inst.TUIEnabled,
	}
}
