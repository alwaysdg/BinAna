package main

import (
	"debug/elf"
	"fmt"
	"io"
	"os"
	"strings"
)

// writeHex prints data in the classic 16-byte hex and ASCII layout.
// base is added to each row's displayed offset.
func writeHex(w io.Writer, base uint64, data []byte) {
	width := 8
	if len(data) > 0 && base+uint64(len(data)-1) > 0xffffffff {
		width = 16
	}
	for off := 0; off < len(data); off += 16 {
		chunk := data[off:]
		if len(chunk) > 16 {
			chunk = chunk[:16]
		}
		fmt.Fprintf(w, "%0*x  ", width, base+uint64(off))
		for i := 0; i < 16; i++ {
			if i == 8 {
				fmt.Fprint(w, " ")
			}
			if i < len(chunk) {
				fmt.Fprintf(w, "%02x ", chunk[i])
			} else {
				fmt.Fprint(w, "   ")
			}
		}
		fmt.Fprint(w, " |")
		for _, c := range chunk {
			if c >= 0x20 && c < 0x7f {
				fmt.Fprintf(w, "%c", c)
			} else {
				fmt.Fprint(w, ".")
			}
		}
		fmt.Fprintln(w, "|")
	}
}

func cmdHex(w io.Writer, s settings, path string) error {
	if s.skip < 0 || s.n < 0 {
		return fmt.Errorf("-skip and -n must be zero or positive")
	}
	f, fi, err := openELF(path)
	if err != nil {
		return err
	}
	defer f.Close()

	if s.section != "" {
		return hexSection(w, f, s)
	}
	raw, err := os.Open(path)
	if err != nil {
		return err
	}
	defer raw.Close()

	data, err := readWindow(raw, fi.Size(), s.skip, s.n)
	if err != nil {
		return err
	}
	title := "Hex dump"
	summary := fmt.Sprintf("dumped %d of %d bytes starting at file offset %#x", len(data), fi.Size(), s.skip)
	fmt.Fprintln(w, title)
	writeHex(w, uint64(s.skip), data)
	fmt.Fprintln(w, summary)
	return nil
}

func hexSection(w io.Writer, f *elf.File, s settings) error {
	sec, err := lookupSection(f, s.section)
	if err != nil {
		return err
	}
	blob, err := sectionBytes(sec)
	if err != nil {
		return err
	}
	data, err := sliceWindow(blob, s.skip, s.n)
	if err != nil {
		return err
	}

	compressed := sec.Flags&elf.SHF_COMPRESSED != 0 || strings.HasPrefix(sec.Name, ".zdebug")
	var base uint64
	var summary string
	if compressed {
		base = uint64(s.skip)
		summary = fmt.Sprintf("dumped %d of %d uncompressed bytes of %s starting at offset %#x",
			len(data), len(blob), sec.Name, s.skip)
	} else {
		base = sec.Offset + uint64(s.skip)
		summary = fmt.Sprintf("dumped %d of %d bytes of %s starting at file offset %#x",
			len(data), len(blob), sec.Name, base)
	}
	fmt.Fprintf(w, "Hex dump of %s\n", sec.Name)
	writeHex(w, base, data)
	fmt.Fprintln(w, summary)
	return nil
}

func readWindow(r io.ReaderAt, size, skip, n int64) ([]byte, error) {
	if skip > size {
		return nil, fmt.Errorf("offset %d is past the end (%d bytes)", skip, size)
	}
	remain := size - skip
	if n == 0 || n > remain {
		n = remain
	}
	buf := make([]byte, n)
	if n == 0 {
		return buf, nil
	}
	got, err := r.ReadAt(buf, skip)
	if got == len(buf) {
		return buf, nil
	}
	if err != nil && err != io.EOF {
		return nil, err
	}
	return buf[:got], nil
}

func sliceWindow(data []byte, skip, n int64) ([]byte, error) {
	size := int64(len(data))
	if skip > size {
		return nil, fmt.Errorf("offset %d is past the end (%d bytes)", skip, size)
	}
	remain := size - skip
	if n == 0 || n > remain {
		n = remain
	}
	return data[skip : skip+n], nil
}
