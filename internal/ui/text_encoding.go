package ui

import (
	"encoding/binary"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Supported HexCanvas right-pane text encodings (commercial 010 Editor / HxD parity).
var textEncodingOrder = [5]string{"ASCII", "UTF-8", "UTF-16LE", "EBCDIC", "LATIN-1"}

// NextTextEncoding cycles through ASCII -> UTF-8 -> UTF-16LE -> EBCDIC -> LATIN-1.
func NextTextEncoding(cur string) string {
	for i, enc := range textEncodingOrder {
		if enc == cur {
			return textEncodingOrder[(i+1)%len(textEncodingOrder)]
		}
	}
	return textEncodingOrder[0]
}

// ebcdicCP037ToASCII maps IBM EBCDIC Code Page 037 bytes (0x00..0xFF) to printable Unicode runes (0 = non-printable).
var ebcdicCP037ToRune = [256]rune{
	0x40: ' ', 0x4A: '¢', 0x4B: '.', 0x4C: '<', 0x4D: '(', 0x4E: '+', 0x4F: '|',
	0x50: '&', 0x5A: '!', 0x5B: '$', 0x5C: '*', 0x5D: ')', 0x5E: ';', 0x5F: '¬',
	0x60: '-', 0x61: '/', 0x6A: '¦', 0x6B: ',', 0x6C: '%', 0x6D: '_', 0x6E: '>', 0x6F: '?',
	0x79: '`', 0x7A: ':', 0x7B: '#', 0x7C: '@', 0x7D: '\'', 0x7E: '=', 0x7F: '"',
	0x81: 'a', 0x82: 'b', 0x83: 'c', 0x84: 'd', 0x85: 'e', 0x86: 'f', 0x87: 'g', 0x88: 'h', 0x89: 'i',
	0x91: 'j', 0x92: 'k', 0x93: 'l', 0x94: 'm', 0x95: 'n', 0x96: 'o', 0x97: 'p', 0x98: 'q', 0x99: 'r',
	0xA1: '~', 0xA2: 's', 0xA3: 't', 0xA4: 'u', 0xA5: 'v', 0xA6: 'w', 0xA7: 'x', 0xA8: 'y', 0xA9: 'z',
	0xAD: '[', 0xBD: ']',
	0xC0: '{', 0xC1: 'A', 0xC2: 'B', 0xC3: 'C', 0xC4: 'D', 0xC5: 'E', 0xC6: 'F', 0xC7: 'G', 0xC8: 'H', 0xC9: 'I',
	0xD0: '}', 0xD1: 'J', 0xD2: 'K', 0xD3: 'L', 0xD4: 'M', 0xD5: 'N', 0xD6: 'O', 0xD7: 'P', 0xD8: 'Q', 0xD9: 'R',
	0xE0: '\\', 0xE2: 'S', 0xE3: 'T', 0xE4: 'U', 0xE5: 'V', 0xE6: 'W', 0xE7: 'X', 0xE8: 'Y', 0xE9: 'Z',
	0xF0: '0', 0xF1: '1', 0xF2: '2', 0xF3: '3', 0xF4: '4', 0xF5: '5', 0xF6: '6', 0xF7: '7', 0xF8: '8', 0xF9: '9',
}

type decodedTextCell struct {
	glyph     string
	printable bool
}

// decodeRowTextCells decodes one HexCanvas row of bytes into aligned per-column text glyphs.
// For multi-byte runes (UTF-8 / UTF-16LE), the leading column receives the decoded rune and
// continuation columns receive an empty glyph ("") so column alignment stays intact.
func decodeRowTextCells(row []byte, encoding string) []decodedTextCell {
	n := len(row)
	cells := make([]decodedTextCell, n)

	switch encoding {
	case "LATIN-1":
		for i, b := range row {
			if (b >= 0x20 && b <= 0x7E) || b >= 0xA0 {
				cells[i] = decodedTextCell{glyph: string(rune(b)), printable: true}
			} else {
				cells[i] = decodedTextCell{glyph: "·", printable: false}
			}
		}

	case "EBCDIC":
		for i, b := range row {
			if r := ebcdicCP037ToRune[b]; r != 0 {
				cells[i] = decodedTextCell{glyph: string(r), printable: true}
			} else {
				cells[i] = decodedTextCell{glyph: "·", printable: false}
			}
		}

	case "UTF-8":
		for i := 0; i < n; {
			b := row[i]
			if b < 0x80 {
				if b >= 0x20 && b <= 0x7E {
					cells[i] = decodedTextCell{glyph: string(rune(b)), printable: true}
				} else {
					cells[i] = decodedTextCell{glyph: "·", printable: false}
				}
				i++
				continue
			}
			r, sz := utf8.DecodeRune(row[i:])
			if r == utf8.RuneError && sz == 1 {
				cells[i] = decodedTextCell{glyph: "·", printable: false}
				i++
				continue
			}
			if unicode.IsPrint(r) {
				cells[i] = decodedTextCell{glyph: string(r), printable: true}
				for k := 1; k < sz && i+k < n; k++ {
					cells[i+k] = decodedTextCell{glyph: "", printable: true}
				}
			} else {
				for k := 0; k < sz && i+k < n; k++ {
					cells[i+k] = decodedTextCell{glyph: "·", printable: false}
				}
			}
			i += sz
		}

	case "UTF-16LE":
		for i := 0; i < n; {
			if i+1 >= n {
				cells[i] = decodedTextCell{glyph: "·", printable: false}
				break
			}
			u1 := binary.LittleEndian.Uint16(row[i : i+2])
			// Surrogate pair (4 bytes)
			if u1 >= 0xD800 && u1 <= 0xDBFF && i+3 < n {
				u2 := binary.LittleEndian.Uint16(row[i+2 : i+4])
				if u2 >= 0xDC00 && u2 <= 0xDFFF {
					r := utf16.DecodeRune(rune(u1), rune(u2))
					if unicode.IsPrint(r) {
						cells[i] = decodedTextCell{glyph: string(r), printable: true}
						cells[i+1] = decodedTextCell{glyph: "", printable: true}
						cells[i+2] = decodedTextCell{glyph: "", printable: true}
						cells[i+3] = decodedTextCell{glyph: "", printable: true}
						i += 4
						continue
					}
				}
			}
			r := rune(u1)
			if !(u1 >= 0xD800 && u1 <= 0xDFFF) && unicode.IsPrint(r) {
				cells[i] = decodedTextCell{glyph: string(r), printable: true}
				cells[i+1] = decodedTextCell{glyph: "", printable: true}
			} else {
				cells[i] = decodedTextCell{glyph: "·", printable: false}
				cells[i+1] = decodedTextCell{glyph: "·", printable: false}
			}
			i += 2
		}

	default: // "ASCII"
		for i, b := range row {
			if b >= 0x20 && b <= 0x7E {
				cells[i] = decodedTextCell{glyph: string(rune(b)), printable: true}
			} else {
				cells[i] = decodedTextCell{glyph: "·", printable: false}
			}
		}
	}
	return cells
}
