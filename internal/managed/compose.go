package managed

import (
	"encoding/json"
	"slices"
	"strings"
)

type ComposeBind struct {
	Type   string `json:"type"`
	Source string `json:"source"`
}

type ComposeConfiguration struct {
	Name     string                          `json:"name"`
	Services map[string]ComposeServiceConfig `json:"services"`
}

type ComposeServiceConfig struct {
	Volumes     []ComposeBind   `json:"volumes"`
	DependsOn   json.RawMessage `json:"depends_on"`
	NetworkMode string          `json:"network_mode"`
	IPC         string          `json:"ipc"`
	PID         string          `json:"pid"`
	VolumesFrom []string        `json:"volumes_from"`
	Links       []string        `json:"links"`
}

func (c ComposeServiceConfig) relatedServices() ([]string, bool) {
	var services []string
	if len(c.DependsOn) != 0 {
		var deps map[string]json.RawMessage
		if err := json.Unmarshal(c.DependsOn, &deps); err == nil {
			for service := range deps {
				services = append(services, service)
			}
		} else if err := json.Unmarshal(c.DependsOn, &services); err != nil {
			return nil, false
		}
	}
	for _, mode := range []string{c.NetworkMode, c.IPC, c.PID} {
		if service, ok := strings.CutPrefix(mode, "service:"); ok {
			services = append(services, service)
		}
	}
	for _, volume := range c.VolumesFrom {
		if !strings.HasPrefix(volume, "container:") {
			service, _, _ := strings.Cut(volume, ":")
			services = append(services, service)
		}
	}
	for _, link := range c.Links {
		service, _, _ := strings.Cut(link, ":")
		services = append(services, service)
	}
	return services, true
}

func ComposeComponents(project Project, cfg ComposeConfiguration) ([][]string, bool) {
	// Internal vertices include services that have no managed certificate.
	// A link through an unmanaged service still connects managed targets.
	edges := make(map[string][]string)
	connect := func(a, b string) {
		edges[a] = append(edges[a], b)
		edges[b] = append(edges[b], a)
	}
	for name, service := range cfg.Services {
		related, ok := service.relatedServices()
		if !ok {
			return nil, false
		}
		for _, dependency := range related {
			connect(name, dependency)
		}
	}
	for _, t := range project.Targets {
		connect(t.Service, "@"+t.Certificate)
	}
	for _, check := range project.Checks {
		if check.ClientCertificate != nil {
			connect("@"+check.Certificate, "@"+*check.ClientCertificate)
		}
		if check.Kind == "node" {
			connect(check.Service, "@"+check.Certificate)
		}
	}
	targets := make(map[string]bool)
	var names []string
	for _, t := range project.Targets {
		targets[t.Service] = true
		names = append(names, t.Service)
	}
	slices.Sort(names)
	var components [][]string
	seen := make(map[string]bool)
	for _, name := range names {
		if seen[name] {
			continue
		}
		var group []string
		queue := []string{name}
		seen[name] = true
		for i := 0; i < len(queue); i++ {
			service := queue[i]
			if targets[service] {
				group = append(group, service)
			}
			for _, next := range edges[service] {
				if !seen[next] {
					seen[next] = true
					queue = append(queue, next)
				}
			}
		}
		slices.Sort(group)
		components = append(components, group)
	}
	return components, true
}
