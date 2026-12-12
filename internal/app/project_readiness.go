package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/mkcert/internal/managed"
	"filippo.io/mkcert/internal/verification"
)

type nodeProbe struct {
	ID      string `json:"id"`
	Service string `json:"service"`
	Port    int    `json:"port"`
	Path    string `json:"path"`
	Entry   string `json:"entry"`
}

type nodeProbeConfigError struct {
	id, field string
	err       error
}

func (e *nodeProbeConfigError) Error() string { return e.err.Error() }
func (e *nodeProbeConfigError) Unwrap() error { return e.err }

func prepareNodeProbes(configured []nodeProbe, entries []projectEntry, composeFile string) ([]nodeProbe, error) {
	if configured == nil {
		return nil, nil
	}
	endpoints := make(map[string]bool, len(entries))
	for _, entry := range entries {
		endpoints[entry.ID] = len(entry.Endpoints) != 0
	}
	return validateNodeProbes(configured, endpoints, composeFile)
}
func validateNodeProbes(configured []nodeProbe, endpoints map[string]bool, composeFile string) ([]nodeProbe, error) {
	if configured == nil {
		return nil, nil
	}
	if len(configured) == 0 || composeFile == "" {
		return nil, fmt.Errorf("node_probes requires compose_file and at least one probe")
	}
	ids := make(map[string]bool, len(configured))
	probes := make([]nodeProbe, 0, len(configured))
	for _, probe := range configured {
		if probe.ID == "" || strings.TrimSpace(probe.ID) != probe.ID || ids[probe.ID] {
			return nil, &nodeProbeConfigError{id: probe.ID, field: "id", err: fmt.Errorf("node probe id %q must be nonempty and unique without surrounding whitespace", probe.ID)}
		}
		ids[probe.ID] = true
		var invalidField string
		switch {
		case !composeServiceName.MatchString(probe.Service):
			invalidField = "service"
		case probe.Port < 1 || probe.Port > 65535:
			invalidField = "port"
		}
		if invalidField != "" {
			return nil, &nodeProbeConfigError{id: probe.ID, field: invalidField, err: fmt.Errorf("node probe %q requires a valid Compose service and port", probe.ID)}
		}
		path, err := verification.HealthPath(probe.Path)
		if err != nil {
			return nil, &nodeProbeConfigError{id: probe.ID, field: "path", err: fmt.Errorf("node probe %q: %w", probe.ID, err)}
		}
		if !endpoints[probe.Entry] {
			return nil, &nodeProbeConfigError{id: probe.ID, field: "entry", err: fmt.Errorf("node probe %q must reference an entry with TLS endpoints", probe.ID)}
		}
		probe.Path = path
		probes = append(probes, probe)
	}
	return probes, nil
}

type projectReadinessReport struct {
	SchemaVersion int               `json:"schema_version"`
	Status        string            `json:"status"`
	TLS           *projectTLSReport `json:"tls,omitempty"`
	Node          []nodeProbeResult `json:"node_probes"`
	Error         string            `json:"error,omitempty"`
}

type nodeProbeResult struct {
	nodeProbe
	DeploymentID   string `json:"deployment_id,omitempty"`
	Status         string `json:"status"`
	ReasonCode     string `json:"reason_code"`
	HTTPStatus     int    `json:"http_status,omitempty"`
	ExpectedLeaf   string `json:"expected_leaf_sha256,omitempty"`
	PeerLeaf       string `json:"peer_leaf_sha256,omitempty"`
	ExpectedClient string `json:"expected_client_leaf_sha256,omitempty"`
	ClientLeaf     string `json:"client_leaf_sha256,omitempty"`
}

func (m *mkcert) runProjectReadiness(stdout io.Writer, run composeCommand) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report := projectReadinessReport{SchemaVersion: 1, Status: "failed", Node: []nodeProbeResult{}}
	err := m.checkProjectReadiness(ctx, run, &report)
	if err != nil {
		report.Error = err.Error()
	}
	if m.jsonOutput {
		return errors.Join(err, writeIssuanceJSON(stdout, report))
	}
	if _, writeErr := fmt.Fprintf(stdout, "Project readiness [%s]\n", report.Status); writeErr != nil {
		return errors.Join(err, writeErr)
	}
	if report.TLS != nil {
		if writeErr := writeProjectTLSReport(stdout, *report.TLS); writeErr != nil {
			return errors.Join(err, writeErr)
		}
	}
	for _, result := range report.Node {
		if _, writeErr := fmt.Fprintf(stdout, "  Node probe %q (%s → %s): %s [%s]\n",
			result.ID, result.Service, result.Entry, result.Status, result.ReasonCode); writeErr != nil {
			return errors.Join(err, writeErr)
		}
	}
	return err
}

func (m *mkcert) checkProjectReadiness(ctx context.Context, run composeCommand, report *projectReadinessReport) error {
	roots, sha, err := m.projectTLSRoots()
	if err != nil {
		return fmt.Errorf("resolve project verification CA: %w", err)
	}
	plan, policy, err := m.prepareProjectTLSVerification(m.verifyCABundle != "")
	if err != nil {
		return err
	}
	if plan.version < 5 || len(plan.nodeProbes) == 0 {
		return fmt.Errorf("-check-project-ready requires schema_version 5 and node_probes")
	}
	report.TLS = &projectTLSReport{SchemaVersion: 1, Status: "failed", ExpectedCA: sha, Results: []verification.Result{}}
	verifier := *m
	verifier.verifyWait = true
	tlsErr := verifier.verifyProjectTLSPlanContext(ctx, plan, policy, roots, nil, report.TLS)
	if tlsErr != nil {
		report.TLS.Detail = tlsErr.Error()
	}
	pins := projectVerificationPins(report.TLS)
	runtimeCtx, cancel := context.WithTimeout(ctx, m.verifyTLSTimeout)
	defer cancel()
	nodeErr := checkNodeProbes(runtimeCtx, plan, pins, run, report)
	if err := errors.Join(tlsErr, nodeErr); err != nil {
		return err
	}
	report.Status = "ready"
	return nil
}

func checkNodeProbes(ctx context.Context, plan projectPlan, pins map[string]string, run composeCommand, report *projectReadinessReport) error {
	compose, config, composeErr := resolveProjectCompose(ctx, plan.composeFile, run)
	report.Node = newNodeProbeResults(plan.nodeProbes, pins)
	if composeErr != nil {
		for i := range report.Node {
			report.Node[i].ReasonCode = "compose_unavailable"
		}
		return composeErr
	}
	return verifyNodeProbeResults(ctx, compose, config, report.Node)
}

func projectVerificationPins(report *projectTLSReport) map[string]string {
	pins := make(map[string]string)
	for _, result := range report.Results {
		pins[result.ProjectID] = result.ProjectSHA256
	}
	return pins
}

func newNodeProbeResults(probes []nodeProbe, pins map[string]string) []nodeProbeResult {
	results := make([]nodeProbeResult, 0, len(probes))
	for _, probe := range probes {
		results = append(results, nodeProbeResult{nodeProbe: probe, Status: "failed", ExpectedLeaf: pins[probe.Entry]})
	}
	return results
}

func verifyNodeProbeResults(ctx context.Context, compose projectCompose, config managed.ComposeConfiguration, results []nodeProbeResult) error {
	return verifyRuntimeProbeResults(ctx, "Node", results, func(ctx context.Context, result *nodeProbeResult) {
		if _, ok := config.Services[result.Service]; !ok {
			result.ReasonCode = "unknown_compose_service"
			return
		}
		compose.checkNodeProbe(ctx, result)
	})
}

func verifyRuntimeProbeResults(ctx context.Context, runtime string, results []nodeProbeResult, probe func(context.Context, *nodeProbeResult)) error {
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(4, len(results)) {
		workers.Go(func() {
			for i := range jobs {
				result := &results[i]
				switch {
				case result.ExpectedLeaf == "":
					result.ReasonCode = "upstream_certificate_unavailable"
				case ctx.Err() != nil:
					result.ReasonCode = "probe_timeout"
				default:
					probe(ctx, result)
				}
			}
		})
	}
	for i := range results {
		jobs <- i
	}
	close(jobs)
	workers.Wait()
	failures := 0
	for _, result := range results {
		if result.Status != "ready" {
			failures++
		}
	}
	if failures > 0 {
		return fmt.Errorf("%d of %d %s runtime probes failed", failures, len(results), runtime)
	}
	return nil
}

// This helper only retrieves the app's loopback readiness response. The
// already-running app is responsible for its own outbound HTTPS request.
const nodeReadinessRequest = `
const http = require("node:http");
const [port, path, milliseconds] = process.argv.slice(1);
const signal = AbortSignal.timeout(Number(milliseconds));
let reported = false;
const print = result => {
  if (reported) return;
  reported = true;
  process.stdout.write(JSON.stringify(result) + "\n");
};
const failed = () => print({error: signal.aborted ? "probe_timeout" : "probe_unreachable"});
const req = http.get({hostname: "127.0.0.1", port, path, signal, headers: {accept: "application/json"}}, res => {
  let size = 0;
  const body = [];
  res.on("data", chunk => {
    size += chunk.length;
    if (size > 4096) {
      print({error: "probe_response_invalid"});
      res.destroy();
      return;
    }
    body.push(chunk);
  });
  res.on("error", failed);
  res.on("end", () => print({http_status: res.statusCode, body: Buffer.concat(body).toString("utf8")}));
});
req.on("error", failed);
`

func (c projectCompose) checkNodeProbe(ctx context.Context, result *nodeProbeResult) {
	deadline, _ := ctx.Deadline()
	milliseconds := max(1, min(60000, time.Until(deadline).Milliseconds()))
	output, err := c.command(ctx, "exec", "-T", "--interactive=false", "--env", "NODE_OPTIONS=",
		result.Service, "node", "--eval", nodeReadinessRequest, "--",
		strconv.Itoa(result.Port), result.Path, strconv.FormatInt(milliseconds, 10))
	if err != nil {
		result.ReasonCode = "compose_exec_failed"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			result.ReasonCode = "probe_timeout"
		}
		return
	}
	checkNodeProbeResponse(output, result)
}

func checkNodeProbeResponse(output []byte, result *nodeProbeResult) {
	var response struct {
		HTTPStatus int    `json:"http_status"`
		Body       string `json:"body"`
		Error      string `json:"error"`
	}
	if len(output) > 32<<10 || json.Unmarshal(output, &response) != nil {
		result.ReasonCode = "probe_response_invalid"
		return
	}
	switch response.Error {
	case "probe_timeout", "probe_unreachable", "probe_response_invalid":
		result.ReasonCode = response.Error
		return
	case "":
	default:
		result.ReasonCode = "probe_response_invalid"
		return
	}
	checkRuntimeProbeResponse(response.HTTPStatus, []byte(response.Body), result)
}

const runtimeProbeBodyLimit = 4096

func checkRuntimeProbeResponse(status int, data []byte, result *nodeProbeResult) {
	result.HTTPStatus = status
	var body struct {
		Status     string `json:"status"`
		ReasonCode string `json:"reason_code"`
		PeerLeaf   string `json:"peer_leaf_sha256"`
		ClientLeaf string `json:"client_leaf_sha256"`
	}
	validBody := len(data) <= runtimeProbeBodyLimit && json.Unmarshal(data, &body) == nil
	if status < 200 || status >= 300 {
		result.ReasonCode = "probe_http_error"
		if validBody && body.Status == "failed" {
			switch body.ReasonCode {
			case "ca_untrusted", "hostname_mismatch", "upstream_unreachable", "upstream_http_error", "upstream_tls_failed":
				result.ReasonCode = body.ReasonCode
			}
		}
		return
	}
	peer, err := parseFingerprint(body.PeerLeaf)
	if !validBody || body.Status != "ready" || err != nil {
		result.ReasonCode = "probe_response_invalid"
		return
	}
	result.PeerLeaf = peer
	if peer != result.ExpectedLeaf {
		result.ReasonCode = "upstream_certificate_mismatch"
		return
	}
	if result.ExpectedClient != "" {
		client, err := parseFingerprint(body.ClientLeaf)
		if err != nil || client != result.ExpectedClient {
			result.ReasonCode = "client_certificate_mismatch"
			return
		}
		result.ClientLeaf = client
	}
	result.Status, result.ReasonCode = "ready", "trusted"
}
