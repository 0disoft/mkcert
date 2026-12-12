package app

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"filippo.io/mkcert/internal/fileio"
	"filippo.io/mkcert/internal/managed"
)

func (c managedCommand) scaffold(out io.Writer) error {
	names := c.names
	if len(names) == 0 {
		names = []string{"localhost"}
	}
	p := managed.Project{Version: managed.ProjectSchema, ID: c.project, CA: c.authority, Certificates: []managed.Certificate{{ID: "api", Names: names}}}
	server := names[0]
	if strings.HasPrefix(server, "*.") {
		server = "api" + server[1:]
	}
	check := managed.Check{ID: "api-tls", Kind: "tls", Address: "127.0.0.1:8443", ServerName: &server, Certificate: "api"}
	switch c.preset {
	case "file":
		p.FileTarget = "local-tls"
	case "compose":
		p.Compose = "compose.yaml"
		p.Targets = []managed.Target{{ID: "web", Service: "web", Certificate: "api"}}
		check.Target = "web"
		p.Checks = []managed.Check{check}
	case "mtls":
		p.FileTarget = "local-tls"
		client := "client"
		p.Certificates = append(p.Certificates, managed.Certificate{ID: client, Client: true, Names: []string{"client.localhost"}})
		check.ClientCertificate = &client
		health := "/health"
		check.HealthPath = &health
		p.Checks = []managed.Check{check}
	case "multi":
		p.Version = 7
		for _, id := range []string{"local", "worker"} {
			p.Deployments = append(p.Deployments, managed.Destination{ID: id, Kind: "file", Directory: id + "-tls", Certificates: []string{"api"}})
		}
	default:
		return fmt.Errorf("unknown scaffold preset %q", c.preset)
	}
	path, err := filepath.Abs(c.out)
	if err != nil {
		return err
	}
	if _, err := prepareManagedProject(p, path, c.authority); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := writeNewManagedFile(fileio.Output{Path: path, Data: append(data, '\n'), Mode: 0644}); err != nil {
		return err
	}
	return writeIssuanceJSON(out, p)
}
