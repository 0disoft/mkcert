package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
)

type managedDeployGroup struct {
	ID       string   `json:"id"`
	Services []string `json:"services"`
	Phase    string   `json:"phase"`
	Detail   string   `json:"detail,omitempty"`
}

func validManagedGroups(p managedPlan) bool {
	if p.Parallel < 0 || p.Parallel > 4 {
		return false
	}
	if !p.Grouped {
		return len(p.Groups) == 0
	}
	if p.Kind != "deploy" || p.Parallel == 0 || p.ComposeFile == "" || p.Deployment == nil || p.Previous == nil {
		return false
	}
	seen := make(map[string]bool)
	for i, group := range p.Groups {
		if group.ID != fmt.Sprintf("group-%d", i+1) || len(group.Services) == 0 {
			return false
		}
		switch group.Phase {
		case "pending", "running", "verified", "failed", "restoring", "restored":
		default:
			return false
		}
		for _, service := range group.Services {
			if !slices.Contains(p.Deployment.Services, service) || seen[service] {
				return false
			}
			seen[service] = true
		}
	}
	return true
}

func (c composeServiceConfig) relatedServices() ([]string, bool) {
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

func managedComposeComponents(project managedProject, cfg composeConfiguration) ([][]string, bool) {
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

func (p managedProject) forDeploymentGroup(services []string) managedProject {
	group := p
	group.Targets, group.Checks = nil, nil
	certificates := make(map[string]bool)
	for _, target := range p.Targets {
		if slices.Contains(services, target.Service) {
			group.Targets = append(group.Targets, target)
			certificates[target.Certificate] = true
		}
	}
	for _, check := range p.Checks {
		if certificates[check.Certificate] ||
			(check.ClientCertificate != nil && certificates[*check.ClientCertificate]) ||
			(check.Kind == "node" && slices.Contains(services, check.Service)) {
			group.Checks = append(group.Checks, check)
		}
	}
	return group
}

func (s managedStore) deploymentManifest(d managedDeployment) (managedProject, error) {
	var project managedProject
	path := filepath.Join(s.artifact(d.Artifact), "project.json")
	if err := readCAState(path, &project); err != nil {
		return project, err
	}
	input, err := prepareManagedProject(project, path, project.CA)
	if err != nil {
		return project, fmt.Errorf("validate the deployment manifest: %w", err)
	}
	if input.digest != d.ProjectDigest {
		return project, fmt.Errorf("the deployment manifest changed")
	}
	return input.config, nil
}

func (s managedStore) planComposeGroups(ctx context.Context, compose projectCompose, p *managedPlan, project managedProject, cfg composeConfiguration) error {
	d, previous := p.Deployment, p.rollbackDeployment()
	if p.Parallel == 0 || previous == nil || (!previous.Converged && !p.OverlapReady) || previous.ComposeFile != d.ComposeFile ||
		previous.ComposeName != d.ComposeName || previous.ComposeDigest != d.ComposeDigest {
		return nil
	}
	oldProject, err := s.deploymentManifest(*previous)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(project.Targets, oldProject.Targets) {
		return nil
	}
	topology := project
	topology.Checks = slices.Concat(project.Checks, oldProject.Checks)
	components, ok := managedComposeComponents(topology, cfg)
	if !ok {
		return nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	containers, err := compose.containerStatuses(probeCtx, d.Services)
	if err != nil {
		return err
	}
	ready := make(map[string]bool, len(d.Services))
	for _, container := range containers {
		wasReady, seen := ready[container.Service]
		ready[container.Service] = (!seen || wasReady) && container.State == "running" &&
			(container.Health == "" || container.Health == "healthy")
	}
	updated := !p.Grouped
	groups := make(map[string]int, len(p.Groups))
	for i, group := range p.Groups {
		groups[group.Services[0]] = i
	}
	for _, services := range components {
		needsRecovery := slices.ContainsFunc(services, func(service string) bool { return !ready[service] })
		if i, exists := groups[services[0]]; exists {
			group := &p.Groups[i]
			if needsRecovery && group.Phase == "verified" {
				group.Phase = "pending"
				updated = true
			}
			continue
		}
		targets := project.forDeploymentGroup(services).Targets
		if needsRecovery || slices.ContainsFunc(targets, func(t managedTarget) bool {
			return d.certificateArtifact(t.Certificate) != previous.certificateArtifact(t.Certificate)
		}) {
			p.Groups = append(p.Groups, managedDeployGroup{ID: fmt.Sprintf("group-%d", len(p.Groups)+1), Services: services, Phase: "pending"})
			updated = true
		}
	}
	p.Grouped = true
	if updated {
		return s.savePlan(p)
	}
	return nil
}

func (s managedStore) applyComposeGroups(ctx context.Context, compose projectCompose, cfg composeConfiguration, p *managedPlan, project managedProject, checks managedVerification, ca *x509.Certificate, report *managedReport) error {
	d := *p.Deployment
	if !p.Grouped {
		return s.convergeCompose(ctx, compose, d, project.Targets, d.Services, p.Timeout)
	}
	var pending []int
	for i, group := range p.Groups {
		if group.Phase == "restoring" {
			return fmt.Errorf("group %s rollback is interrupted; rerun rollback --group %s", group.ID, group.ID)
		}
		if group.Phase != "verified" {
			pending = append(pending, i)
		}
	}
	deployment := s.withDeploymentOverride(compose, d)
	for chunk := range slices.Chunk(pending, p.Parallel) {
		for _, i := range chunk {
			p.Groups[i].Phase, p.Groups[i].Detail = "running", ""
		}
		if err := s.savePlan(p); err != nil {
			return err
		}
		prepareErr := s.recordComposeUse(ctx, d, p.Timeout)
		applyCtx, cancel := context.WithTimeout(ctx, p.Timeout)
		var mounts map[string]managedComposeService
		if prepareErr == nil {
			mounts, prepareErr = deployment.renderedManagedMounts(applyCtx)
		}
		type result struct {
			report managedReport
			err    error
		}
		results := make([]result, len(chunk))
		var wg sync.WaitGroup
		for j, i := range chunk {
			group := p.Groups[i]
			scope := project.forDeploymentGroup(group.Services)
			wg.Go(func() {
				res := &results[j]
				res.err = prepareErr
				if res.err == nil {
					res.err = s.validateComposeMounts(d, scope.Targets, mounts)
				}
				if res.err == nil {
					res.err = deployment.startManagedServices(applyCtx, group.Services)
				}
				if res.err == nil {
					res.err = s.verifyManagedChecks(ctx, compose, cfg, d, checks.forChecks(scope.Checks), ca, p.Timeout, &res.report)
				}
			})
		}
		wg.Wait()
		cancel()
		var failures []error
		for j, i := range chunk {
			group := &p.Groups[i]
			res := results[j]
			if res.err == nil {
				group.Phase = "verified"
				continue
			}
			group.Phase, group.Detail = "failed", res.err.Error()
			if len(failures) == 0 {
				report.TLS, report.Node, report.Host = res.report.TLS, res.report.Node, res.report.Host
			}
			failures = append(failures, fmt.Errorf("%s (%s): %w", group.ID, strings.Join(group.Services, ", "), res.err))
		}
		if err := errors.Join(append(failures, s.savePlan(p))...); err != nil {
			return err
		}
	}
	return nil
}

func (s managedStore) rollbackGroup(ctx context.Context, run composeCommand, state *managedAuthority, id, groupID string, report *managedReport) error {
	p, err := s.loadPlan(id)
	if err != nil {
		return err
	}
	report.Plan, report.PlanID, report.Phase, report.Project = &p, p.ID, p.Phase, p.Project
	i := slices.IndexFunc(p.Groups, func(g managedDeployGroup) bool { return g.ID == groupID })
	if pending, _ := p.reservation(*state); pending != p.ID || !p.currentFor(*state) || p.Phase != "staged" || i < 0 {
		return fmt.Errorf("group rollback requires a pending deployment with the requested group")
	}
	group := &p.Groups[i]
	switch group.Phase {
	case "restored":
		return nil
	case "failed", "running", "restoring":
	default:
		return fmt.Errorf("group %s is %s; only a failed or interrupted group can be restored independently", groupID, group.Phase)
	}
	if _, err := s.checkedPlanProject(*state, p); err != nil {
		return err
	}
	compose, cfg, err := p.checkedCompose(ctx, run)
	if err != nil {
		return err
	}
	previous := *p.rollbackDeployment()
	project, err := s.deploymentManifest(previous)
	if err != nil {
		return err
	}
	ca, err := s.certificate(previous.Issuer, false)
	if err != nil {
		return err
	}
	if err := s.verifyArtifact(previous, project, ca); err != nil {
		return err
	}
	group.Phase, group.Detail = "restoring", ""
	if err := s.savePlan(&p); err != nil {
		return err
	}
	scope := project.forDeploymentGroup(group.Services)
	err = s.convergeCompose(ctx, compose, previous, scope.Targets, group.Services, p.Timeout)
	if err == nil {
		err = s.verifyManagedDeployment(ctx, compose, cfg, previous, scope, ca, p.Timeout, report)
	}
	if err != nil {
		group.Detail = err.Error()
		return errors.Join(err, s.savePlan(&p))
	}
	group.Phase = "restored"
	return s.savePlan(&p)
}
