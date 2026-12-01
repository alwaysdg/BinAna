package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ntGNUBuildID is the note type of a GNU build id. debug/elf does not
// export this constant.
const ntGNUBuildID = 3

func openELF(path string) (*elf.File, os.FileInfo, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if fi.IsDir() {
		return nil, nil, fmt.Errorf("%s is a directory", path)
	}
	f, err := elf.Open(path)
	if err != nil {
		var fe *elf.FormatError
		if errors.As(err, &fe) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, nil, fmt.Errorf("%s is not an ELF binary: %v", path, err)
		}
		return nil, nil, err
	}
	return f, fi, nil
}

func lookupSection(f *elf.File, name string) (*elf.Section, error) {
	sec := f.Section(name)
	if sec == nil {
		return nil, fmt.Errorf("no section named %q", name)
	}
	return sec, nil
}

func sectionBytes(sec *elf.Section) ([]byte, error) {
	if sec.Type == elf.SHT_NOBITS {
		return nil, fmt.Errorf("section %s has no file bytes (%s)", sec.Name, sec.Type)
	}
	data, err := sec.Data()
	if err != nil {
		return nil, fmt.Errorf("read section %s: %w", sec.Name, err)
	}
	return data, nil
}

func writeInfo(w io.Writer, path string, size int64, f *elf.File) error {
	interp, err := interpreter(path, f)
	if err != nil {
		return err
	}
	libs, err := f.ImportedLibraries()
	if err != nil {
		return err
	}
	so, err := soname(f)
	if err != nil {
		return err
	}
	nx := nxStatus(f)
	relro, err := relroStatus(f)
	if err != nil {
		return err
	}
	canary, err := canaryStatus(f)
	if err != nil {
		return err
	}
	strip, err := stripStatus(f)
	if err != nil {
		return err
	}

	header := [][2]string{
		{"File", path},
		{"Size", formatSize(size)},
		{"Class", describeClass(f.Class)},
		{"Data", describeData(f.Data)},
		{"OS/ABI", describeOSABI(f.OSABI)},
		{"Type", describeType(f.Type)},
		{"Machine", describeMachine(f.Machine)},
		{"Entry", formatAddr(f.Class, f.Entry)},
		{"Sections", fmt.Sprintf("%d", len(f.Sections))},
		{"Segments", fmt.Sprintf("%d", len(f.Progs))},
	}
	if f.ABIVersion != 0 {
		header = append(header, [2]string{"ABI version", fmt.Sprintf("%d", f.ABIVersion)})
	}
	if id := buildID(f); id != "" {
		header = append(header, [2]string{"Build ID", id})
	}

	fmt.Fprintln(w, "ELF header")
	writePairs(w, header)

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Interpreter")
	if interp == "" {
		fmt.Fprintln(w, "  none")
	} else {
		fmt.Fprintf(w, "  %s\n", interp)
	}
	if so != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "SONAME")
		fmt.Fprintf(w, "  %s\n", so)
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Needed libraries")
	if len(libs) == 0 {
		fmt.Fprintln(w, "  none")
	} else {
		for _, lib := range libs {
			fmt.Fprintf(w, "  %s\n", lib)
		}
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Hardening")
	writePairs(w, [][2]string{
		{"PIE", pieStatus(f, interp)},
		{"NX stack", nx},
		{"RELRO", relro},
		{"Stack canary", canary},
		{"Stripped", strip},
	})
	return nil
}

func writeSections(w io.Writer, f *elf.File) error {
	fmt.Fprintf(w, "Section headers (%d)\n", len(f.Sections))
	if len(f.Sections) == 0 {
		fmt.Fprintln(w, "  none")
		return nil
	}
	rows := [][]string{{"Nr", "Name", "Type", "Address", "Offset", "Size", "Flags"}}
	for i, sec := range f.Sections {
		name := sec.Name
		if name == "" {
			name = "-"
		}
		rows = append(rows, []string{
			fmt.Sprintf("%d", i),
			name,
			sec.Type.String(),
			formatAddr(f.Class, sec.Addr),
			fmt.Sprintf("%08x", sec.Offset),
			fmt.Sprintf("%#x", sec.Size),
			sectionFlags(sec.Flags),
		})
	}
	writeTable(w, rows)
	fmt.Fprintln(w, "flags: W write, A alloc, X execute, M merge, S strings, I info, L link-order, G group, T tls, C compressed")
	return nil
}

func writeSegments(w io.Writer, f *elf.File) error {
	fmt.Fprintf(w, "Program headers (%d)\n", len(f.Progs))
	if len(f.Progs) == 0 {
		fmt.Fprintln(w, "  none")
		return nil
	}
	rows := [][]string{{"Type", "Offset", "Address", "FileSize", "MemSize", "Flags", "Align"}}
	for _, p := range f.Progs {
		rows = append(rows, []string{
			p.Type.String(),
			fmt.Sprintf("%08x", p.Off),
			formatAddr(f.Class, p.Vaddr),
			fmt.Sprintf("%#x", p.Filesz),
			fmt.Sprintf("%#x", p.Memsz),
			progFlags(p.Flags),
			fmt.Sprintf("%#x", p.Align),
		})
	}
	writeTable(w, rows)
	fmt.Fprintln(w, "flags: R read, W write, E execute")
	return nil
}

func writeSymbols(w io.Writer, f *elf.File, dynamic bool) error {
	var (
		syms []elf.Symbol
		err  error
	)
	if dynamic {
		syms, err = f.DynamicSymbols()
	} else {
		syms, err = f.Symbols()
	}
	if errors.Is(err, elf.ErrNoSymbols) {
		if dynamic {
			fmt.Fprintln(w, "no dynamic symbol table (.dynsym)")
			return nil
		}
		if dyn, derr := f.DynamicSymbols(); derr == nil && len(dyn) > 0 {
			fmt.Fprintln(w, "no symbol table (.symtab). dynamic symbols exist; try -dynamic")
			return nil
		}
		fmt.Fprintln(w, "no symbol table (.symtab)")
		return nil
	}
	if err != nil {
		return err
	}

	title := "Symbols"
	if dynamic {
		title = "Dynamic symbols"
	}
	fmt.Fprintf(w, "%s (%d)\n", title, len(syms))
	rows := [][]string{{"Value", "Size", "Type", "Bind", "Section", "Name"}}
	for _, sym := range syms {
		rows = append(rows, []string{
			formatAddr(f.Class, sym.Value),
			fmt.Sprintf("%d", sym.Size),
			strings.TrimPrefix(elf.ST_TYPE(sym.Info).String(), "STT_"),
			strings.TrimPrefix(elf.ST_BIND(sym.Info).String(), "STB_"),
			symbolSection(f, sym.Section),
			symbolLabel(sym),
		})
	}
	writeTable(w, rows)
	if !dynamic {
		if dyn, derr := f.DynamicSymbols(); derr == nil && len(dyn) > 0 {
			fmt.Fprintln(w)
			fmt.Fprintln(w, "A dynamic symbol table also exists. List it with -dynamic.")
		}
	}
	return nil
}

func writeLibs(w io.Writer, f *elf.File) error {
	fmt.Fprintln(w, "Needed libraries")
	libs, err := f.ImportedLibraries()
	if err != nil {
		return err
	}
	if len(libs) == 0 {
		fmt.Fprintln(w, "  none")
	} else {
		for _, lib := range libs {
			fmt.Fprintf(w, "  %s\n", lib)
		}
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Imported symbols")
	imps, err := listImports(f)
	if err != nil {
		return err
	}
	if len(imps) == 0 {
		fmt.Fprintln(w, "  none")
		return nil
	}
	for _, imp := range imps {
		fmt.Fprintf(w, "  %s\n", formatImport(imp))
	}
	return nil
}

func writeAll(w io.Writer, path string, size int64, f *elf.File) error {
	steps := []func() error{
		func() error { return writeInfo(w, path, size, f) },
		func() error { return writeSections(w, f) },
		func() error { return writeSegments(w, f) },
		func() error { return writeSymbols(w, f, false) },
	}
	for i, step := range steps {
		if i > 0 {
			fmt.Fprintln(w)
		}
		if err := step(); err != nil {
			return err
		}
	}
	imps, err := listImports(f)
	if err != nil {
		return err
	}
	if len(imps) == 0 {
		return nil
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Imported symbols")
	for _, imp := range imps {
		fmt.Fprintf(w, "  %s\n", formatImport(imp))
	}
	return nil
}

func listImports(f *elf.File) ([]elf.ImportedSymbol, error) {
	imps, err := f.ImportedSymbols()
	if errors.Is(err, elf.ErrNoSymbols) {
		return nil, nil
	}
	return imps, err
}

func formatImport(s elf.ImportedSymbol) string {
	name := s.Name
	if s.Version != "" {
		name += "@" + s.Version
	}
	if s.Library != "" {
		name += "  " + s.Library
	}
	return name
}

func symbolLabel(s elf.Symbol) string {
	name := s.Name
	if name == "" {
		name = "-"
	}
	if s.Version != "" {
		name += "@" + s.Version
	}
	if s.Library != "" {
		name += " (" + s.Library + ")"
	}
	return name
}

func symbolSection(f *elf.File, idx elf.SectionIndex) string {
	switch idx {
	case elf.SHN_UNDEF:
		return "UND"
	case elf.SHN_ABS:
		return "ABS"
	case elf.SHN_COMMON:
		return "COM"
	}
	if idx > 0 && int(idx) < len(f.Sections) {
		if f.Sections[idx].Name != "" {
			return f.Sections[idx].Name
		}
	}
	return fmt.Sprintf("%d", idx)
}

func interpreter(path string, f *elf.File) (string, error) {
	for _, p := range f.Progs {
		if p.Type != elf.PT_INTERP {
			continue
		}
		if p.Filesz > 1<<16 {
			return "", fmt.Errorf("%s: interpreter path is %d bytes", path, p.Filesz)
		}
		buf := make([]byte, p.Filesz)
		n, err := p.ReadAt(buf, 0)
		if err != nil && err != io.EOF {
			return "", fmt.Errorf("read interpreter: %w", err)
		}
		return strings.TrimRight(string(buf[:n]), "\x00"), nil
	}
	return "", nil
}

func soname(f *elf.File) (string, error) {
	names, err := f.DynString(elf.DT_SONAME)
	if err != nil || len(names) == 0 {
		return "", err
	}
	return names[0], nil
}

func pieStatus(f *elf.File, interp string) string {
	if f.Type == elf.ET_DYN && interp != "" {
		return "yes"
	}
	if f.Type == elf.ET_DYN {
		return "no (shared library)"
	}
	return "no"
}

func nxStatus(f *elf.File) string {
	for _, p := range f.Progs {
		if p.Type != elf.PT_GNU_STACK {
			continue
		}
		if p.Flags&elf.PF_X != 0 {
			return "no (executable stack)"
		}
		return "yes"
	}
	return "not marked"
}

func relroStatus(f *elf.File) (string, error) {
	relro := false
	for _, p := range f.Progs {
		if p.Type == elf.PT_GNU_RELRO {
			relro = true
			break
		}
	}
	if !relro {
		return "no", nil
	}
	now, err := hasBindNow(f)
	if err != nil {
		return "", err
	}
	if now {
		return "full", nil
	}
	return "partial", nil
}

func hasBindNow(f *elf.File) (bool, error) {
	flags, err := f.DynValue(elf.DT_FLAGS)
	if err != nil {
		return false, err
	}
	for _, v := range flags {
		if elf.DynFlag(v)&elf.DF_BIND_NOW != 0 {
			return true, nil
		}
	}
	flags1, err := f.DynValue(elf.DT_FLAGS_1)
	if err != nil {
		return false, err
	}
	for _, v := range flags1 {
		if elf.DynFlag1(v)&elf.DF_1_NOW != 0 {
			return true, nil
		}
	}
	return false, nil
}

func canaryStatus(f *elf.File) (string, error) {
	ok, err := symbolExists(f, "__stack_chk_fail")
	if err != nil {
		return "", err
	}
	if ok {
		return "yes", nil
	}
	return "not detected", nil
}

func stripStatus(f *elf.File) (string, error) {
	_, err := f.Symbols()
	if errors.Is(err, elf.ErrNoSymbols) {
		return "yes", nil
	}
	if err != nil {
		return "", err
	}
	return "no", nil
}

func symbolExists(f *elf.File, name string) (bool, error) {
	groups := []func() ([]elf.Symbol, error){f.Symbols, f.DynamicSymbols}
	for _, get := range groups {
		syms, err := get()
		if errors.Is(err, elf.ErrNoSymbols) {
			continue
		}
		if err != nil {
			return false, err
		}
		for _, sym := range syms {
			if sym.Name == name {
				return true, nil
			}
		}
	}
	imps, err := listImports(f)
	if err != nil {
		return false, err
	}
	for _, imp := range imps {
		if imp.Name == name {
			return true, nil
		}
	}
	return false, nil
}

func buildID(f *elf.File) string {
	for _, sec := range f.Sections {
		if sec.Type != elf.SHT_NOTE {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			continue
		}
		if id := gnuBuildID(data, f.ByteOrder, int(sec.Addralign)); id != "" {
			return id
		}
	}
	for _, p := range f.Progs {
		if p.Type != elf.PT_NOTE || p.Filesz == 0 || p.Filesz > 1<<20 {
			continue
		}
		buf := make([]byte, p.Filesz)
		if _, err := p.ReadAt(buf, 0); err != nil && err != io.EOF {
			continue
		}
		align := int(p.Align)
		if align != 4 && align != 8 {
			align = 4
		}
		if id := gnuBuildID(buf, f.ByteOrder, align); id != "" {
			return id
		}
	}
	return ""
}

func gnuBuildID(data []byte, order binary.ByteOrder, align int) string {
	if align < 4 {
		align = 4
	}
	for len(data) >= 12 {
		namesz := int(order.Uint32(data[0:4]))
		descsz := int(order.Uint32(data[4:8]))
		ntype := order.Uint32(data[8:12])
		if namesz < 0 || descsz < 0 || namesz > len(data) || descsz > len(data) {
			return ""
		}
		nameOff := 12
		descOff := nameOff + alignUp(namesz, align)
		next := descOff + alignUp(descsz, align)
		if descOff < nameOff || next < descOff {
			return ""
		}
		if ntype == ntGNUBuildID &&
			nameOff+namesz <= len(data) &&
			bytes.HasPrefix(data[nameOff:nameOff+namesz], []byte("GNU")) &&
			descOff+descsz <= len(data) &&
			descsz > 0 {
			return hex.EncodeToString(data[descOff : descOff+descsz])
		}
		if next > len(data) {
			return ""
		}
		data = data[next:]
	}
	return ""
}

func alignUp(n, align int) int {
	if align <= 1 {
		return n
	}
	r := n % align
	if r == 0 {
		return n
	}
	return n + (align - r)
}
