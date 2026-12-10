package ui

import (
	"image/color"
	"os"
	"path/filepath"

	"gioui.org/font"
	"gioui.org/font/gofont"
	"gioui.org/font/opentype"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget/material"
)

// Palette defines the precision logic analyzer color tokens (Frontend-Design Skill applied).
type Palette struct {
	ChassisSlate  color.NRGBA // #141619 - Primary data viewport background
	BilletPanel   color.NRGBA // #1A1D22 - Recessed dock panels & sidebars
	HeaderStrip   color.NRGBA // #20242C - Column header & command strip surface
	HairlineRule  color.NRGBA // #2A2E37 - 1px structural divider rules
	InputWell     color.NRGBA // #101215 - Recessed input field well

	SignalAmber   color.NRGBA // #E5A93C - Active cursor, modified byte & focus
	LogicBlue     color.NRGBA // #4A90E2 - Selection & structure boundary
	DiagTeal      color.NRGBA // #56B6C2 - Secondary technical metric / float
	StatusOK      color.NRGBA // #98C379 - Valid format signature / ASCII string
	AlertRust     color.NRGBA // #E06C75 - 0xFF flash marker / high entropy / diff

	TextAlabaster color.NRGBA // #D8DEE9 - Primary readable data & UI labels
	TextSilver    color.NRGBA // #9AA4B4 - Table headers & secondary controls
	TextMuted     color.NRGBA // #656F7F - Offsets, inactive tabs, hints

	ByteNull      color.NRGBA // #3B414E - 0x00 null padding (recedes visually)
	BytePrintable color.NRGBA // #D8DEE9 - 0x20..0x7E printable ASCII
	ByteControl   color.NRGBA // #D19A66 - 0x01..0x1F, 0x7F control codes
	ByteExtended  color.NRGBA // #8390A2 - 0x80..0xFE high bytes
	ByteAllOnes   color.NRGBA // #E06C75 - 0xFF erased flash sentinel
}

// InstrumentColors is the singleton token set used across the workstation.
var InstrumentColors = Palette{
	ChassisSlate:  ARGB(0xFF141619),
	BilletPanel:   ARGB(0xFF1A1D22),
	HeaderStrip:   ARGB(0xFF20242C),
	HairlineRule:  ARGB(0xFF313744),
	InputWell:     ARGB(0xFF101215),

	SignalAmber:   ARGB(0xFFE5A93C),
	LogicBlue:     ARGB(0xFF4A90E2),
	DiagTeal:      ARGB(0xFF56B6C2),
	StatusOK:      ARGB(0xFF98C379),
	AlertRust:     ARGB(0xFFE06C75),

	TextAlabaster: ARGB(0xFFE2E8F0),
	TextSilver:    ARGB(0xFFB2BCCB),
	TextMuted:     ARGB(0xFF828D9E),

	ByteNull:      ARGB(0xFF4B5363),
	BytePrintable: ARGB(0xFFE2E8F0),
	ByteControl:   ARGB(0xFFD19A66),
	ByteExtended:  ARGB(0xFF94A3B8),
	ByteAllOnes:   ARGB(0xFFE06C75),
}

// ARGB converts a 0xAARRGGBB uint32 value into color.NRGBA.
func ARGB(c uint32) color.NRGBA {
	return color.NRGBA{
		A: uint8(c >> 24),
		R: uint8(c >> 16),
		G: uint8(c >> 8),
		B: uint8(c),
	}
}

// WithAlpha returns col with a overridden alpha channel (0..255).
func WithAlpha(col color.NRGBA, a uint8) color.NRGBA {
	col.A = a
	return col
}

// ClassifyByteColor returns the semantic color for a byte value.
func ClassifyByteColor(val byte, isModified bool) color.NRGBA {
	if isModified {
		return InstrumentColors.SignalAmber
	}
	switch {
	case val == 0x00:
		return InstrumentColors.ByteNull
	case val == 0xFF:
		return InstrumentColors.ByteAllOnes
	case val >= 0x20 && val <= 0x7E:
		return InstrumentColors.BytePrintable
	case val < 0x20 || val == 0x7F:
		return InstrumentColors.ByteControl
	default:
		return InstrumentColors.ByteExtended
	}
}

// WorkstationTheme wraps material.Theme with loaded Windows Korean & Monospace fonts.
type WorkstationTheme struct {
	Mat          *material.Theme
	UIFont       font.Font
	MonoFont     font.Font
	MonoFontSize unit.Sp
}

// NewWorkstationTheme initializes the GPU text shaper with Consolas and Malgun Gothic
// from C:\Windows\Fonts (falling back gracefully to embedded Go fonts if unavailable).
func NewWorkstationTheme() *WorkstationTheme {
	var collection []font.FontFace

	monoFamily := font.Typeface("Go Mono")
	uiFamily := font.Typeface("Go")

	windir := os.Getenv("WINDIR")
	if windir == "" {
		windir = `C:\Windows`
	}
	fontsDir := filepath.Join(windir, "Fonts")

	loadFamily := func(typeface font.Typeface, files []string) bool {
		loaded := false
		for _, name := range files {
			path := filepath.Join(fontsDir, name)
			raw, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			faces, err := opentype.ParseCollection(raw)
			if err != nil || len(faces) == 0 {
				continue
			}
			for i := range faces {
				faces[i].Font.Typeface = typeface
			}
			collection = append(collection, faces...)
			loaded = true
		}
		return loaded
	}

	// 1. Load Windows Consolas for razor-sharp tabular hex rendering (fallback to CascadiaMono only if unavailable)
	if loadFamily("Consolas", []string{"consola.ttf", "consolab.ttf"}) {
		monoFamily = "Consolas"
	} else if loadFamily("Cascadia Mono", []string{"CascadiaMono.ttf"}) {
		monoFamily = "Cascadia Mono"
	}

	// 2. Load Windows Malgun Gothic for Korean & UI control plane (fallback to Segoe UI only if unavailable)
	if loadFamily("Malgun Gothic", []string{"malgun.ttf", "malgunbd.ttf"}) {
		uiFamily = "Malgun Gothic"
	} else if loadFamily("Segoe UI", []string{"segoeui.ttf", "segoeuib.ttf"}) {
		uiFamily = "Segoe UI"
	}

	// 3. Append built-in Go fonts as fallback
	collection = append(collection, gofont.Collection()...)

	th := material.NewTheme()
	th.Shaper = text.NewShaper(text.WithCollection(collection))
	th.Face = uiFamily
	th.TextSize = unit.Sp(12)
	th.Palette = material.Palette{
		Bg:         InstrumentColors.ChassisSlate,
		Fg:         InstrumentColors.TextAlabaster,
		ContrastBg: InstrumentColors.SignalAmber,
		ContrastFg: InstrumentColors.InputWell,
	}

	return &WorkstationTheme{
		Mat: th,
		UIFont: font.Font{
			Typeface: uiFamily,
		},
		MonoFont: font.Font{
			Typeface: monoFamily,
		},
		MonoFontSize: unit.Sp(13),
	}
}
