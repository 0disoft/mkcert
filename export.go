package main

import (
	"encoding/pem"
	"fmt"
	"io"
)

func (m *mkcert) exportCA(stdout io.Writer) error {
	var output string
	if m.certFile != "" {
		paths, err := m.validateOutputPaths([]string{m.certFile})
		if err != nil {
			return err
		}
		output = paths[0]
	}

	found, err := m.loadCA(false, false)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("no local CA certificate found in CAROOT; run mkcert -install to create one")
	}

	// Encode the parsed public certificate even if the source contains
	// additional PEM blocks.
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.caCert.Raw})
	if output != "" {
		return writeFiles([]outputFile{{path: output, data: data, mode: 0644}})
	}
	_, err = stdout.Write(data)
	return err
}
