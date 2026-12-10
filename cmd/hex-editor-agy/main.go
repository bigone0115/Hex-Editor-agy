package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"gioui.org/app"
	"gioui.org/unit"

	"hex_editor_agy/internal/cli"
	"hex_editor_agy/internal/platform"
	"hex_editor_agy/internal/ui"
)

func resolveRootDir() string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		if st, err := os.Stat(filepath.Join(dir, "configs")); err == nil && st.IsDir() {
			return dir
		}
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return "."
}

func wantsConsoleOutput(args []string) bool {
	for _, a := range args {
		switch a {
		case "-cli", "--cli", "-h", "-help", "--help", "-self-test", "--self-test":
			return true
		}
	}
	return false
}

func main() {
	if wantsConsoleOutput(os.Args[1:]) {
		platform.AttachParentConsoleIfNeeded()
	}

	selfTest := flag.Bool("self-test", false, "Initialize GPU workstation window, render test frames, and exit cleanly")
	cliMode := flag.Bool("cli", false, "Run headless batch forensic analysis without opening a GUI window")
	cliFormat := flag.String("format", "json", "Output format for --cli mode: 'json', 'md', 'sarif', or 'html'")
	cliOut := flag.String("out", "", "Optional output file path for --cli mode (saved atomically)")
	cliYARA := flag.String("yara", "", "Optional .yar/.yara rule file to scan in --cli mode")
	cliTemplate := flag.String("template", "", "Optional custom .json/.hexpat/.bt template to evaluate in --cli mode")
	cliCarveDir := flag.String("carve-dir", "", "Optional directory to extract carved embedded files in --cli mode")
	cliDiff := flag.Bool("diff", false, "Compare exactly 2 files (byte + structure-aware diff) in --cli mode")
	cliRecursive := flag.Bool("recursive", false, "Recursively scan subdirectories when directory targets are passed to --cli")
	flag.Parse()
	files := flag.Args()

	rootDir := resolveRootDir()
	if *cliMode {
		err := cli.Run(cli.Config{
			RootDir:      rootDir,
			Files:        files,
			Format:       *cliFormat,
			OutPath:      *cliOut,
			YARAPath:     *cliYARA,
			TemplatePath: *cliTemplate,
			CarveDir:     *cliCarveDir,
			DiffMode:     *cliDiff,
			Recursive:    *cliRecursive,
		}, os.Stdout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "AGY-HEX CLI 오류: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	ws := ui.NewWorkstationApp(rootDir, files)

	go func() {
		w := new(app.Window)
		w.Option(
			app.Title("AGY-HEX v4.2.0 — Go Native Forensics & Binary Inspection Workstation"),
			app.Size(unit.Dp(1480), unit.Dp(900)),
			app.MinSize(unit.Dp(1100), unit.Dp(680)),
		)
		if err := ws.RunWindowLoop(w, *selfTest); err != nil {
			fmt.Fprintf(os.Stderr, "AGY-HEX 창 실행 오류: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}()

	app.Main()
}
