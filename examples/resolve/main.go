package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
)

func main() {
	data, err := exec.Command("mkcert", "managed", "resolve", "--directory", "./local-tls", "--certificate", "api").Output()
	if err != nil {
		log.Fatal(err)
	}
	var files struct {
		ID   string `json:"deployment_id"`
		Cert string `json:"cert_file"`
		Key  string `json:"key_file"`
	}
	if err := json.Unmarshal(data, &files); err != nil {
		log.Fatal(err)
	}
	if files.ID == "" {
		log.Fatal("No selected deployment")
	}
	if _, err := tls.LoadX509KeyPair(files.Cert, files.Key); err != nil {
		log.Fatal(err)
	}
	fmt.Println("Loaded", files.ID)
}
