package main

import (
	"debug/elf"
	"fmt"
	"io"
	"os"
	"strings"
)

// stringHit is one printable run. Offset is a file offset, unless the
// section is compressed: then it is an offset into the uncompressed bytes.
type stringHit struct {
	Offset uint64
	Text   string
}

// extractStrings returns runs of printable ASCII (space through tilde)
// that are at least min bytes long. A string may run to the end of data.
func extractStrings(data []byte, min int) []stringHit {
	var out []stringHit
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= min {
			out = append(out, stringHit{
				Offset: uint64(start),
				Text:   string(data[start:end]),
			})
		}
		start = -1
	}
	for i, c := range data {
		if c >= 0x20 && c < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(data))
	return out
}

func cmdStrings(w io.Writer, s settings, path string) error {
	if s.min < 1 {
		return fmt.Errorf("-min must be at least 1")
	}
	f, _, err := openELF(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var (
		data       []byte
		base       uint64
		section    string
		compressed bool
	)
	if s.section != "" {
		sec, err := lookupSection(f, s.section)
		if err != nil {
			return err
		}
		data, err = sectionBytes(sec)
		if err != nil {
			return err
		}
		section = sec.Name
		compressed = sec.Flags&elf.SHF_COMPRESSED != 0 || strings.HasPrefix(sec.Name, ".zdebug")
		if !compressed {
			base = sec.Offset
		}
	} else {
		data, err = os.ReadFile(path)
		if err != nil {
			return err
		}
	}

	hits := extractStrings(data, s.min)
	for i := range hits {
		hits[i].Offset += base
	}
	writeStringList(w, section, s.min, hits, compressed)
	return nil
}

func writeStringList(w io.Writer, section string, min int, hits []stringHit, relative bool) {
	if section == "" {
		fmt.Fprintln(w, "Strings")
	} else {
		fmt.Fprintf(w, "Strings in %s\n", section)
	}
	if len(hits) == 0 {
		fmt.Fprintf(w, "no strings of at least %d bytes\n", min)
		return
	}
	fmt.Fprintf(w, "%d strings, minimum length %d\n", len(hits), min)
	if relative {
		fmt.Fprintln(w, "offsets are within the uncompressed section")
	}
	width := 8
	for _, hit := range hits {
		if hit.Offset > 0xffffffff {
			width = 16
			break
		}
	}
	for _, hit := range hits {
		fmt.Fprintf(w, "%0*x  %s\n", width, hit.Offset, hit.Text)
	}
}
