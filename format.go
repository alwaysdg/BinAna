package main

import (
	"debug/elf"
	"fmt"
	"io"
	"strings"
)

func writePairs(w io.Writer, pairs [][2]string) {
	width := 0
	for _, p := range pairs {
		if len(p[0]) > width {
			width = len(p[0])
		}
	}
	for _, p := range pairs {
		fmt.Fprintf(w, "  %-*s  %s\n", width, p[0], p[1])
	}
}

func writeTable(w io.Writer, rows [][]string) {
	if len(rows) == 0 {
		return
	}
	cols := len(rows[0])
	width := make([]int, cols)
	for _, row := range rows {
		for i := 0; i < cols && i < len(row); i++ {
			if len(row[i]) > width[i] {
				width[i] = len(row[i])
			}
		}
	}
	for _, row := range rows {
		for i := 0; i < cols; i++ {
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			if i == cols-1 {
				fmt.Fprint(w, cell)
				continue
			}
			fmt.Fprintf(w, "%-*s  ", width[i], cell)
		}
		fmt.Fprintln(w)
	}
}

func formatSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d bytes", n)
	case n < 1024*1024:
		return fmt.Sprintf("%d bytes (%.1f KiB)", n, float64(n)/1024)
	default:
		return fmt.Sprintf("%d bytes (%.1f MiB)", n, float64(n)/(1024*1024))
	}
}

func formatAddr(class elf.Class, v uint64) string {
	if class == elf.ELFCLASS32 {
		return fmt.Sprintf("0x%08x", uint32(v))
	}
	return fmt.Sprintf("0x%016x", v)
}

func describeClass(c elf.Class) string {
	switch c {
	case elf.ELFCLASS32:
		return "32-bit (ELFCLASS32)"
	case elf.ELFCLASS64:
		return "64-bit (ELFCLASS64)"
	default:
		return c.String()
	}
}

func describeData(d elf.Data) string {
	switch d {
	case elf.ELFDATA2LSB:
		return "little endian (ELFDATA2LSB)"
	case elf.ELFDATA2MSB:
		return "big endian (ELFDATA2MSB)"
	default:
		return d.String()
	}
}

func describeOSABI(o elf.OSABI) string {
	switch o {
	case elf.ELFOSABI_NONE:
		return "UNIX System V (ELFOSABI_NONE)"
	case elf.ELFOSABI_LINUX:
		return "Linux (ELFOSABI_LINUX)"
	case elf.ELFOSABI_FREEBSD:
		return "FreeBSD (ELFOSABI_FREEBSD)"
	case elf.ELFOSABI_SOLARIS:
		return "Solaris (ELFOSABI_SOLARIS)"
	case elf.ELFOSABI_NETBSD:
		return "NetBSD (ELFOSABI_NETBSD)"
	default:
		return o.String()
	}
}

func describeType(t elf.Type) string {
	label := map[elf.Type]string{
		elf.ET_REL:  "relocatable object",
		elf.ET_EXEC: "executable",
		elf.ET_DYN:  "shared object",
		elf.ET_CORE: "core dump",
	}[t]
	if label == "" {
		return t.String()
	}
	return label + " (" + t.String() + ")"
}

func describeMachine(m elf.Machine) string {
	name := map[elf.Machine]string{
		elf.EM_386:       "Intel 80386",
		elf.EM_X86_64:    "x86-64",
		elf.EM_ARM:       "ARM",
		elf.EM_AARCH64:   "ARM64",
		elf.EM_RISCV:     "RISC-V",
		elf.EM_PPC64:     "PowerPC 64-bit",
		elf.EM_S390:      "IBM z/Architecture",
		elf.EM_MIPS:      "MIPS",
		elf.EM_LOONGARCH: "LoongArch",
	}[m]
	if name == "" {
		return m.String()
	}
	return name + " (" + m.String() + ")"
}

func sectionFlags(f elf.SectionFlag) string {
	letters := []struct {
		bit elf.SectionFlag
		c   byte
	}{
		{elf.SHF_WRITE, 'W'},
		{elf.SHF_ALLOC, 'A'},
		{elf.SHF_EXECINSTR, 'X'},
		{elf.SHF_MERGE, 'M'},
		{elf.SHF_STRINGS, 'S'},
		{elf.SHF_INFO_LINK, 'I'},
		{elf.SHF_LINK_ORDER, 'L'},
		{elf.SHF_GROUP, 'G'},
		{elf.SHF_TLS, 'T'},
		{elf.SHF_COMPRESSED, 'C'},
	}
	var b strings.Builder
	var known elf.SectionFlag
	for _, letter := range letters {
		known |= letter.bit
		if f&letter.bit != 0 {
			b.WriteByte(letter.c)
		}
	}
	if extra := f &^ known; extra != 0 {
		if b.Len() > 0 {
			b.WriteByte('+')
		}
		fmt.Fprintf(&b, "%#x", uint64(extra))
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

func progFlags(f elf.ProgFlag) string {
	var b strings.Builder
	if f&elf.PF_R != 0 {
		b.WriteByte('R')
	}
	if f&elf.PF_W != 0 {
		b.WriteByte('W')
	}
	if f&elf.PF_X != 0 {
		b.WriteByte('E')
	}
	known := elf.PF_R | elf.PF_W | elf.PF_X
	if extra := f &^ known; extra != 0 {
		if b.Len() > 0 {
			b.WriteByte('+')
		}
		fmt.Fprintf(&b, "%#x", uint64(extra))
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}
