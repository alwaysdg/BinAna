# BinAna

Command-line static analysis for ELF binaries. BinAna prints the header, program headers, sections, symbols, shared libraries, printable strings, and a hex dump.

## Build

Requires Go 1.22 or later.

```
go build -o binana .
```

On Windows the binary is `binana.exe`.

## Usage

```
binana <file>
binana <command> [flags] <file>
```

`info` is the default command. The file must be an ELF binary.

```
binana /bin/ls
binana strings -min 6 /bin/ls
binana hex -n 64 -section .text /bin/ls
```

| Command | Output |
| --- | --- |
| `info` | Header, interpreter, libraries, hardening |
| `sections` | Section headers |
| `segments` | Program headers |
| `symbols` | Symbol table (`-dynamic` for `.dynsym`) |
| `libs` | Shared libraries and imported symbols |
| `strings` | Printable strings and file offsets |
| `hex` | Hex dump (first 256 bytes by default) |
| `all` | info, sections, segments, and symbols |

`binana help` lists commands. `binana help <command>` prints that command's flags.
