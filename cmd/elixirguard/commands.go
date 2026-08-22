package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/panel"
	"github.com/Szabolcs05/elixirguard/internal/proxy"
	"golang.org/x/term"
)

// cmdConfig handles "config init" and "config check".
func cmdConfig(args []string) error {
	if len(args) == 0 {
		return errors.New("config: expected \"init\" or \"check\"")
	}

	switch args[0] {
	case "init":
		return cmdConfigInit(args[1:])
	case "check":
		return cmdConfigCheck(args[1:])
	default:
		return fmt.Errorf("config: unknown subcommand %q; expected \"init\" or \"check\"", args[0])
	}
}

func cmdConfigInit(args []string) error {
	fs := flag.NewFlagSet("config init", flag.ContinueOnError)
	out := fs.String("output", defaultConfigPath, "where to write the configuration")
	fs.StringVar(out, "o", defaultConfigPath, "where to write the configuration (shorthand)")
	backend := fs.String("backend", "", "the game server`s host or IP; each route keeps its own protocol port")
	force := fs.Bool("force", false, "overwrite an existing file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Never clobber a working configuration by accident: the file is the only
	// record of how someone's proxy is set up.
	if _, err := os.Stat(*out); err == nil && !*force {
		return fmt.Errorf("%s already exists; pass --force to overwrite it", *out)
	}

	if dir := filepath.Dir(*out); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	// 0600: the file holds the panel's password hash.
	if err := os.WriteFile(*out, []byte(config.ExampleFor(*backend)), 0o600); err != nil {
		return err
	}

	fmt.Printf("Wrote %s\n\n", *out)
	if *backend == "" {
		fmt.Println("  Next: replace BACKEND_IP with your game server's address, then run")
	} else {
		fmt.Println("  Next: review the routes, then run")
	}
	fmt.Printf("      elixirguard admin passwd -c %s\n"+
		"      elixirguard config check -c %s\n\n", *out, *out)
	return nil
}

func cmdConfigCheck(args []string) error {
	fs := flag.NewFlagSet("config check", flag.ContinueOnError)
	path := configFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if rest := fs.Args(); len(rest) > 0 {
		*path = rest[0]
	}

	// Lenient on purpose: a tool whose job is to report what is wrong with a
	// configuration must not refuse to run because something is wrong with it.
	cfg, err := config.LoadLenient(*path)
	if err != nil {
		return err
	}

	problems := cfg.Problems()
	if len(problems) == 0 {
		fmt.Printf("%s is valid.\n\n", *path)
	} else {
		fmt.Printf("%s has %d problem(s) to fix.\n\n", *path, len(problems))
	}

	for i := range cfg.Routes {
		r := &cfg.Routes[i]
		if !r.On() {
			fmt.Printf("  %-12s disabled\n\n", r.Name)
			continue
		}
		fmt.Printf("  %-12s %s %s -> %s\n", r.Name, r.Proto, r.Listen, r.Backend)

		var notes []string
		if r.ProxyProtocol.Enabled() {
			notes = append(notes, "PROXY header: "+r.ProxyProtocol.Mode)
		} else {
			notes = append(notes, "no PROXY header, so the backend sees this proxy's address")
		}
		if r.RakNet {
			notes = append(notes, "RakNet filtering")
		}
		notes = append(notes, "pings: "+r.Status.Mode)
		if len(r.Hostnames) > 0 {
			notes = append(notes, "hostnames: "+strings.Join(r.Hostnames, ", "))
		}
		fmt.Printf("  %-12s %s\n\n", "", strings.Join(notes, " · "))
	}

	if !cfg.Panel.Enabled {
		fmt.Println("  The panel is disabled.")
	} else if cfg.Panel.AdminHash == "" {
		fmt.Println("  The panel has no administrator password yet. Run: elixirguard admin passwd")
	}

	if len(problems) > 0 {
		fmt.Print("\nThe proxy will not start until these are fixed:\n\n")
		for _, err := range problems {
			fmt.Printf("  - %s\n", wrap(err.Error(), 74, "    "))
		}
		fmt.Println()
		return errQuiet
	}
	return nil
}

// cmdAdmin handles "admin passwd".
func cmdAdmin(args []string) error {
	if len(args) == 0 || args[0] != "passwd" {
		return errors.New("admin: expected \"passwd\"")
	}

	fs := flag.NewFlagSet("admin passwd", flag.ContinueOnError)
	path := configFlags(fs)
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	// Deliberately lenient: setting a panel password has nothing to do with
	// whether the routes are valid, and refusing here would leave someone
	// unable to fix one problem because of an unrelated one. Parsing is still
	// required, so a password is never written into a file that is already
	// broken YAML.
	if _, err := config.LoadLenient(*path); err != nil {
		return err
	}

	password, err := readPassword()
	if err != nil {
		return err
	}

	hash, err := panel.HashPassword(password)
	if err != nil {
		return err
	}

	if err := replaceAdminHash(*path, hash); err != nil {
		return err
	}

	fmt.Println("\nPassword set. Reload a running proxy to pick it up:")
	fmt.Println("    systemctl reload elixirguard      # or: kill -HUP <pid>")
	return nil
}

// readPassword prompts twice without echoing.
func readPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("admin passwd needs an interactive terminal so the password is not echoed or left in shell history")
	}

	fmt.Print("New panel password: ")
	first, err := term.ReadPassword(fd)
	if err != nil {
		return "", err
	}
	fmt.Print("\nConfirm: ")
	second, err := term.ReadPassword(fd)
	if err != nil {
		return "", err
	}
	fmt.Println()

	if string(first) != string(second) {
		return "", errors.New("the passwords did not match")
	}
	if len(first) < 8 {
		return "", errors.New("please use at least 8 characters")
	}
	return string(first), nil
}

// adminHashLine matches the admin_hash setting on its own line.
var adminHashLine = regexp.MustCompile(`(?m)^([ \t]*)admin_hash:.*$`)

// replaceAdminHash rewrites just the admin_hash line.
//
// The file is edited textually rather than parsed and re-marshalled, because a
// round trip through the YAML encoder would strip every comment — and the
// comments in the starter config are most of what makes it usable.
func replaceAdminHash(path, hash string) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	// ReplaceAllFunc, not ReplaceAll: the replacement text in ReplaceAll is
	// scanned for $-expansions, and an argon2id hash is almost entirely
	// $-delimited ("$argon2id$v=19$m=...$salt$digest"). Every one of those
	// would be read as a reference to a capture group that does not exist and
	// silently expand to nothing, writing a mangled hash that then refuses
	// every password. The function form takes the returned bytes literally.
	updated := adminHashLine.ReplaceAllFunc(body, func(line []byte) []byte {
		indent := adminHashLine.FindSubmatch(line)[1]
		out := make([]byte, 0, len(indent)+len(hash)+16)
		out = append(out, indent...)
		out = append(out, `admin_hash: "`...)
		out = append(out, hash...)
		return append(out, '"')
	})
	if string(updated) == string(body) {
		return fmt.Errorf("no admin_hash setting found in %s; add one under the panel section:\n\n"+
			"panel:\n  admin_hash: \"\"\n", path)
	}

	info, err := os.Stat(path)
	mode := os.FileMode(0o600)
	if err == nil {
		mode = info.Mode().Perm()
	}
	return os.WriteFile(path, updated, mode)
}

// cmdCheck handles "check backend".
func cmdCheck(args []string) error {
	if len(args) == 0 || args[0] != "backend" {
		return errors.New("check: expected \"backend\"")
	}

	fs := flag.NewFlagSet("check backend", flag.ContinueOnError)
	path := configFlags(fs)
	only := fs.String("route", "", "check a single route by name")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	// Lenient for the same reason as "config check": this is the tool you
	// reach for when something is wrong.
	cfg, err := config.LoadLenient(*path)
	if err != nil {
		return err
	}

	ctx := context.Background()
	checked := 0

	for i := range cfg.Routes {
		r := &cfg.Routes[i]
		if *only != "" && r.Name != *only {
			continue
		}
		checked++
		if !r.On() {
			fmt.Printf("\n%s  (disabled, skipped)\n", r.Name)
			continue
		}
		// Report a route we cannot probe rather than aborting the whole run:
		// the other routes are still worth checking, and this is the tool
		// someone reaches for when something is already wrong.
		if err := r.Validate(); err != nil {
			fmt.Printf("\n%s  (not probed)\n  %s\n", r.Name, wrap(err.Error(), 74, "  "))
			continue
		}

		report := proxy.CheckBackend(ctx, r)
		fmt.Printf("\n%s  (%s %s)\n", report.Route, report.Proto, report.Backend)
		for _, res := range report.Results {
			mark := "fail"
			detail := res.Detail
			if res.OK {
				mark = " ok "
				detail = fmt.Sprintf("%s, %.0f ms", res.Detail, float64(res.Latency.Microseconds())/1000)
			}
			fmt.Printf("  [%s] %-34s %s\n", mark, res.Label, detail)
		}
		if report.Advice != "" {
			fmt.Printf("\n  %s\n", wrap(report.Advice, 76, "  "))
		}
	}

	if checked == 0 {
		return fmt.Errorf("no route named %q", *only)
	}
	fmt.Println()
	return nil
}

// wrap reflows text to a width, indenting continuation lines.
func wrap(text string, width int, indent string) string {
	var out strings.Builder
	line := 0

	for _, word := range strings.Fields(text) {
		if line > 0 && line+1+len(word) > width {
			out.WriteString("\n" + indent)
			line = 0
		} else if line > 0 {
			out.WriteString(" ")
			line++
		}
		out.WriteString(word)
		line += len(word)
	}
	return out.String()
}

// splitHostPort is net.SplitHostPort, re-exported so run.go does not need the
// net import for one call.
func splitHostPort(addr string) (string, string, error) {
	return net.SplitHostPort(addr)
}
