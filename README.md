# BinAna

BinAna prints the header, program headers, sections, symbols, shared libraries, printable strings, and a hex dump of an ELF file.

## Build

Requires Go 1.22 or later.

```
go build -o binana .
```

## Usage

```
binana <file>
binana <command> [flags] <file>
```

`info` is the default command.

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
