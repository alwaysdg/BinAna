// Command binana prints a static analysis of an ELF binary:
// headers, symbols, libraries, strings, and a hex dump.
// The file is parsed with the standard library package debug/elf.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

const version = "1.0"

const usageText = `BinAna reads an ELF binary and prints a static analysis.
It only reads the file. It never executes it.

Usage:
  binana [<command>] [flags] <file>

The default command is info.

Commands:
  info       header, interpreter, libraries, and hardening notes
  sections   section header table
  segments   program headers
  symbols    symbol table
  libs       shared libraries and imported symbols
  strings    printable strings, with file offsets
  hex        hex dump
  all        info, sections, segments, and symbols

  binana help [command]
  binana version

A file whose name matches a command needs a path, for example ./info.

Examples:
  binana program
  binana sections program
  binana strings -min 6 program
  binana hex -n 64 -section .text program

Exit status is 0 on success, 1 on an error, and 2 when the command line is wrong.
`

var helpTopics = map[string]string{
	"info": `Usage:
  binana info <file>
  binana <file>

Print the ELF header, the interpreter path, needed shared libraries,
and hardening facts read from the headers:

  PIE           position-independent executable (ET_DYN with an interpreter)
  NX stack      GNU_STACK is present and not executable
  RELRO         GNU_RELRO is present; full also means BIND_NOW
  Stack canary  a symbol named __stack_chk_fail
  Stripped      no .symtab section

This is the default command.
`,
	"sections": `Usage:
  binana sections <file>

Print the section header table.

Flag letters: W write, A alloc, X execute, M merge, S strings,
I info, L link-order, G group, T tls, C compressed.
`,
	"segments": `Usage:
  binana segments <file>

Print program headers. These describe how the loader maps the file
into memory. A PT_LOAD row is a segment; PT_INTERP names the dynamic
linker.

Flag letters: R read, W write, E execute.
`,
	"symbols": `Usage:
  binana symbols [-dynamic] <file>

Print the symbol table (.symtab). Stripped binaries often have no
.symtab. -dynamic prints the dynamic symbol table (.dynsym) instead.

Flags:
  -dynamic
        list dynamic symbols
`,
	"libs": `Usage:
  binana libs <file>

Print shared libraries (DT_NEEDED) and imported symbols.
`,
	"strings": `Usage:
  binana strings [-min N] [-section name] <file>

Print printable ASCII strings (bytes 0x20 through 0x7e) and the file
offset of each one. The whole file is scanned unless -section is set.
Section names include the leading dot, for example .rodata.

Flags:
  -min int
        minimum length (default 4)
  -section string
        scan only this section
`,
	"hex": `Usage:
  binana hex [-n N] [-skip N] [-section name] <file>

Print a hex dump. The default is the first 256 bytes, enough to see
the ELF magic number 7f 45 4c 46. -n 0 dumps through the end of the
file or section.

Offsets are file offsets. For a compressed section they are offsets
into the uncompressed bytes.

Flags:
  -n int
        number of bytes to dump (default 256, 0 means the rest)
  -skip int
        start at this offset (default 0)
  -section string
        dump this section instead of the file
`,
	"all": `Usage:
  binana all <file>

Print info, sections, segments, and symbols.
Strings and the hex dump stay separate because their output is long.
`,
}

// settings holds the flags that apply to the chosen command.
type settings struct {
	min     int
	n       int64
	skip    int64
	section string
	dynamic bool
}

// usageError means the command line was wrong. main exits 2.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

// errPrinted means help was already written to stdout.
var errPrinted = errors.New("help printed")

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		var usage *usageError
		if errors.As(err, &usage) {
			fmt.Fprintln(os.Stderr, strings.TrimRight(usage.msg, "\n"))
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "binana: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, w io.Writer) error {
	if len(args) == 0 {
		return &usageError{usageText}
	}
	switch args[0] {
	case "-h", "--help":
		fmt.Fprint(w, usageText)
		return nil
	case "help":
		return runHelp(args[1:], w)
	case "version", "-version", "--version":
		fmt.Fprintf(w, "binana %s\n", version)
		return nil
	}

	cmd := "info"
	rest := args
	if _, ok := helpTopics[args[0]]; ok {
		cmd = args[0]
		rest = args[1:]
	}

	s, path, err := parseArgs(cmd, rest, w)
	if errors.Is(err, errPrinted) {
		return nil
	}
	if err != nil {
		return err
	}
	return analyze(w, cmd, s, path)
}

func runHelp(args []string, w io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(w, usageText)
		return nil
	}
	if len(args) > 1 {
		return &usageError{"usage: binana help [command]"}
	}
	text, ok := helpTopics[args[0]]
	if !ok {
		return &usageError{fmt.Sprintf("unknown command %q\n\n%s", args[0], usageText)}
	}
	fmt.Fprint(w, text)
	return nil
}

func parseArgs(cmd string, args []string, w io.Writer) (settings, string, error) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	var s settings
	switch cmd {
	case "strings":
		fs.IntVar(&s.min, "min", 4, "")
		fs.StringVar(&s.section, "section", "", "")
	case "hex":
		fs.Int64Var(&s.n, "n", 256, "")
		fs.Int64Var(&s.skip, "skip", 0, "")
		fs.StringVar(&s.section, "section", "", "")
	case "symbols":
		fs.BoolVar(&s.dynamic, "dynamic", false, "")
	case "info", "sections", "segments", "libs", "all":
	default:
		return s, "", &usageError{fmt.Sprintf("unknown command %q\n\n%s", cmd, usageText)}
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if text, ok := helpTopics[cmd]; ok {
				fmt.Fprint(w, text)
			} else {
				fmt.Fprint(w, usageText)
			}
			return s, "", errPrinted
		}
		return s, "", &usageError{fmt.Sprintf("%s\nrun binana help %s", err, cmd)}
	}
	if fs.NArg() != 1 {
		return s, "", &usageError{fmt.Sprintf("%s expects one ELF file\nrun binana help %s", cmd, cmd)}
	}
	return s, fs.Arg(0), nil
}

func analyze(w io.Writer, cmd string, s settings, path string) error {
	switch cmd {
	case "strings":
		return cmdStrings(w, s, path)
	case "hex":
		return cmdHex(w, s, path)
	}

	f, fi, err := openELF(path)
	if err != nil {
		return err
	}
	defer f.Close()

	switch cmd {
	case "info":
		return writeInfo(w, path, fi.Size(), f)
	case "sections":
		return writeSections(w, f)
	case "segments":
		return writeSegments(w, f)
	case "symbols":
		return writeSymbols(w, f, s.dynamic)
	case "libs":
		return writeLibs(w, f)
	case "all":
		return writeAll(w, path, fi.Size(), f)
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
}
