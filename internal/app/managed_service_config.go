package app

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"howett.net/plist"
)

type serviceSpec struct {
	Name       string   `json:"name"`
	Platform   string   `json:"platform"`
	Path       string   `json:"configuration"`
	Arguments  []string `json:"arguments"`
	Apply      bool     `json:"apply"`
	Status     string   `json:"status"`
	Detail     string   `json:"detail,omitempty"`
	Definition string   `json:"definition,omitempty"`
	uid        string
}

func (c managedCommand) serviceArgs(exe, state string) []string {
	args := []string{exe, "managed", "watch", "--no-context", "--persist", "--state", state, "--ca", c.authority,
		"--interval", c.interval.String(), "--parallel", strconv.Itoa(c.parallel), "--timeout", c.timeout.String(), "--approval-timeout", c.approvalTimeout.String()}
	if c.allProjects {
		args = append(args, "--all")
	} else {
		args = append(args, "--project", c.project)
	}
	if c.apply {
		args = append(args, "--apply")
	}
	if c.live {
		args = append(args, "--live")
	}
	if c.requireExternalTLS {
		args = append(args, "--require-external-tls")
	}
	return args
}

func servicePath(platform, config, home, name string) (string, error) {
	switch platform {
	case "linux":
		return filepath.Join(config, "systemd", "user", name+".service"), nil
	case "darwin":
		return filepath.Join(home, "Library", "LaunchAgents", name+".plist"), nil
	case "windows":
		return filepath.Join(config, "mkcert-0disoft", "tasks", name+".xml"), nil
	}
	return "", fmt.Errorf("user services are unsupported on %s", platform)
}

func (service serviceSpec) render() ([]byte, error) {
	for _, arg := range service.Arguments {
		if strings.ContainsAny(arg, "\x00\r\n") {
			return nil, fmt.Errorf("invalid service argument")
		}
	}
	switch service.Platform {
	case "linux":
		var args []string
		for _, arg := range service.Arguments {
			args = append(args, strconv.Quote(strings.ReplaceAll(arg, "%", "%%")))
		}
		return fmt.Appendf(nil, `[Unit]
Description=mkcert managed watch %s

[Service]
Type=exec
ExecStart=:%s
Restart=on-failure
RestartSec=30
UMask=0077
StandardOutput=null

[Install]
WantedBy=default.target
`, service.Name, strings.Join(args, " ")), nil
	case "darwin":
		return plist.Marshal(map[string]any{"Label": service.Name, "ProgramArguments": service.Arguments, "RunAtLoad": true, "KeepAlive": map[string]bool{"SuccessfulExit": false}, "ThrottleInterval": 30}, plist.XMLFormat)
	case "windows":
		// All arguments are generated flags, IDs or paths. Windows paths cannot
		// contain double quotes. Double trailing backslashes before a closing quote.
		var args []string
		for _, arg := range service.Arguments[1:] {
			if strings.ContainsAny(arg, `"%`) {
				return nil, fmt.Errorf("unsupported Windows task argument")
			}
			tail := len(arg) - len(strings.TrimRight(arg, `\`))
			args = append(args, `"`+arg+strings.Repeat(`\`, tail)+`"`)
		}
		if strings.Contains(service.Arguments[0], "%") {
			return nil, fmt.Errorf("unsupported Windows executable path")
		}
		escape := func(value string) string {
			var buf bytes.Buffer
			xml.EscapeText(&buf, []byte(value))
			return buf.String()
		}
		return fmt.Appendf(nil, `<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>%[1]s</UserId></LogonTrigger></Triggers>
<Principals><Principal id="User"><UserId>%[1]s</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure></Settings>
<Actions Context="User"><Exec><Command>%[2]s</Command><Arguments>%[3]s</Arguments></Exec></Actions>
</Task>`, escape(service.uid), escape(service.Arguments[0]), escape(strings.Join(args, " "))), nil
	}
	return nil, fmt.Errorf("unsupported service manager")
}
