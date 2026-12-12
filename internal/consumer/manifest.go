package consumer

import "path/filepath"

const ManifestName = "deployment.json"

type Manifest struct {
	Version int         `json:"schema_version"`
	Project string      `json:"project_id"`
	Owner   string      `json:"owner_sha256"`
	Plan    string      `json:"plan_id,omitempty"`
	Phase   string      `json:"phase"`
	Active  *Generation `json:"active"`
	Staged  *Generation `json:"staged"`
}

type Generation struct {
	ID           string          `json:"deployment_id"`
	CAFile       string          `json:"ca_file"`
	Certificates map[string]Pair `json:"certificates"`
}

type Pair struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	Leaf     string `json:"leaf_sha256"`
}

func NewGeneration(artifact string, leaves map[string]string) *Generation {
	relative := filepath.Join("generations", artifact)
	g := &Generation{
		ID: artifact, CAFile: filepath.ToSlash(filepath.Join(relative, "ca.pem")),
		Certificates: make(map[string]Pair, len(leaves)),
	}
	for id, leaf := range leaves {
		g.Certificates[id] = Pair{
			CertFile: filepath.ToSlash(filepath.Join(relative, id, "tls.crt")),
			KeyFile:  filepath.ToSlash(filepath.Join(relative, id, "tls.key")),
			Leaf:     leaf,
		}
	}
	return g
}
