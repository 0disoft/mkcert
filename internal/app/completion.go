package app

import (
	"flag"
	"fmt"
	"io"
	"strings"
)

const completionUsage = "\nShell completion:\n  mkcert completion bash|zsh|fish|powershell\n"

var shells = []string{"bash", "zsh", "fish", "powershell"}

func isHelpFlag(arg string) bool { return arg == "-h" || arg == "--help" || arg == "-help" }

type completionSet struct {
	key   string
	words []string
}

// Only built-in command and option names are emitted. Completion never loads
// project files, accesses the CA or runs mkcert on a user's partial input.
func completionSets() []completionSet {
	root := []string{"managed", "completion"}
	(&cliCommand{}).flags(io.Discard).VisitAll(func(f *flag.Flag) { root = append(root, "-"+f.Name) })
	names := []string{"--help"}
	sets := []completionSet{{"root", root}, {"completion", shells}}
	for _, spec := range managedCommands {
		names = append(names, spec.name)
		options := []string{"--help"}
		if spec.name == "service" {
			options = append(options, "install", "status", "uninstall")
		}
		if spec.name == "context" {
			options = append(options, "set", "show", "clear")
		}
		for _, name := range spec.options() {
			options = append(options, "--"+name)
		}
		sets = append(sets, completionSet{spec.name, options})
	}
	return append(sets, completionSet{"managed", names})
}

func writeCompletion(w io.Writer, shell string) error {
	if isHelpFlag(shell) {
		_, err := io.WriteString(w, completionUsage)
		return err
	}
	sets := completionSets()
	var b strings.Builder
	switch shell {
	case "bash", "zsh":
		if shell == "bash" {
			b.WriteString(`_mkcert_complete() {
    local key=root choices
    if (( COMP_CWORD == 2 )) && [[ ${COMP_WORDS[1]} != -* || ${COMP_WORDS[1]} == -- ]]; then
        key=${COMP_WORDS[1]}
    elif (( COMP_CWORD > 2 )) && [[ ${COMP_WORDS[1]} == managed ]]; then
        key=${COMP_WORDS[2]}
    fi
`)
		} else {
			b.WriteString(`#compdef mkcert mkcert-0disoft
_mkcert_complete() {
    local key=root choices
    if (( CURRENT == 3 )) && [[ $words[2] != -* || $words[2] == -- ]]; then
        key=$words[2]
    elif (( CURRENT > 3 )) && [[ $words[2] == managed ]]; then
        key=$words[3]
    fi
`)
		}
		b.WriteString("    case $key in\n")
		for _, set := range sets {
			fmt.Fprintf(&b, "        %s) choices='%s' ;;\n", set.key, strings.Join(set.words, " "))
		}
		b.WriteString("        *) return 1 ;;\n    esac\n")
		if shell == "bash" {
			b.WriteString(`    COMPREPLY=( $(compgen -W "$choices" -- "${COMP_WORDS[COMP_CWORD]}") )
}
complete -o default -F _mkcert_complete mkcert mkcert-0disoft
`)
		} else {
			b.WriteString(`    compadd -- ${=choices} || _files
}
compdef _mkcert_complete mkcert mkcert-0disoft
`)
		}
	case "fish":
		b.WriteString(`function __mkcert_choices
    set -l words (commandline -opc)
    set -l key root
    if test (count $words) -eq 2
        if not string match -q -- '-*' "$words[2]"; or test "$words[2]" = --
            set key $words[2]
        end
    else if test (count $words) -gt 2; and test "$words[2]" = managed
        set key $words[3]
    end
    switch "$key"
`)
		for _, set := range sets {
			fmt.Fprintf(&b, "        case %s\n            printf '%%s\\n' %s\n", set.key, strings.Join(set.words, " "))
		}
		b.WriteString(`    end
end
complete -c mkcert -a '(__mkcert_choices)'
complete -c mkcert-0disoft -a '(__mkcert_choices)'
`)
	case "powershell":
		b.WriteString(`Register-ArgumentCompleter -Native -CommandName mkcert,mkcert.exe,mkcert-0disoft,mkcert-0disoft.exe -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $parts = @($commandAst.CommandElements | Where-Object { $_.Extent.EndOffset -le ($cursorPosition - $wordToComplete.Length) })
    $key = 'root'
    if ($parts.Count -eq 2 -and ($parts[1].Extent.Text -notlike '-*' -or $parts[1].Extent.Text -eq '--')) { $key = $parts[1].Extent.Text }
    elseif ($parts.Count -gt 2 -and $parts[1].Extent.Text -eq 'managed') { $key = $parts[2].Extent.Text }
    $choices = switch ($key) {
`)
		for _, set := range sets {
			fmt.Fprintf(&b, "        '%s' { '%s' }\n", set.key, strings.Join(set.words, " "))
		}
		b.WriteString(`    }
    if ($choices) {
        $choices.Split(' ') | Where-Object { $_.StartsWith($wordToComplete, [StringComparison]::OrdinalIgnoreCase) } |
            ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterName', $_) }
    }
}
`)
	default:
		return fmt.Errorf("unsupported shell %q", shell)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
