package ui

import (
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"

	"hex_editor_agy/internal/checksum"
	"hex_editor_agy/internal/patch"
	"hex_editor_agy/internal/platform"
)

// WorkstationSettings holds user-customizable preferences persisted in configs/user_settings.json.
type WorkstationSettings struct {
	// 1. Viewport & Layout
	BytesPerRow   int    `json:"bytes_per_row"`
	GroupSize     int    `json:"group_size"`
	AddressBase   string `json:"address_base"`
	LowercaseHex  bool   `json:"lowercase_hex"`
	MonoFontSize  int    `json:"mono_font_size"`
	ShowASCII     bool   `json:"show_ascii"`
	ShowMinimap   bool   `json:"show_minimap"`
	ShowGridLines bool   `json:"show_grid_lines"`
	DefaultHeat   bool   `json:"default_heatmap"`

	// 2. Color & Theme Customization (6 customizable palette slots + preset)
	ThemePreset  string `json:"theme_preset"`
	AccentHex    string `json:"accent_hex"`    // SignalAmber (cursor, active tab, modified bytes)
	SelectionHex string `json:"selection_hex"` // LogicBlue (selected byte range highlight)
	BgHex        string `json:"bg_hex"`        // ChassisSlate (main hex viewport background)
	PanelHex     string `json:"panel_hex"`     // BilletPanel (dock & sidebar surface)
	AsciiHex     string `json:"ascii_hex"`     // BytePrintable (printable ASCII & hex text)
	NullHex      string `json:"null_hex"`      // ByteNull (0x00 null byte color)

	// 3. Editing, Safety & New Buffer
	DefaultOverwrite bool `json:"default_overwrite"`
	BackupOnSave     bool `json:"backup_on_save"`
	NewBufferSize    int  `json:"new_buffer_size"`

	// 4. Forensics, Disassembler & ZIP Deflate Safety Limits
	DefaultLittleEndian bool `json:"default_little_endian"`
	StringsMinLength    int  `json:"strings_min_length"`
	EntropyBlockSize    int  `json:"entropy_block_size"`
	DisasmMaxInsts      int  `json:"disasm_max_insts"`
	ZIPMaxDecompMiB     int  `json:"zip_max_decomp_mib"`
	ZIPMaxCompRatio     int  `json:"zip_max_comp_ratio"`

	// 5. Resizable & Collapsible Dock Panels
	LeftDockWidth   int     `json:"left_dock_width"`
	RightDockWidth  int     `json:"right_dock_width"`
	BottomDockRatio float32 `json:"bottom_dock_ratio"`
	ShowLeftDock    bool    `json:"show_left_dock"`
	ShowRightDock   bool    `json:"show_right_dock"`
	ShowBottomDock  bool    `json:"show_bottom_dock"`

	// 6. Custom Byte Highlight Rules (Auto-Colorizer)
	HighlightRules []ByteHighlightRule `json:"highlight_rules,omitempty"`
}

// DefaultSettings returns the factory default configuration.
func DefaultSettings() WorkstationSettings {
	return WorkstationSettings{
		BytesPerRow:         16,
		GroupSize:           4,
		AddressBase:         "HEX",
		LowercaseHex:        false,
		MonoFontSize:        13,
		ShowASCII:           true,
		ShowMinimap:         true,
		ShowGridLines:       true,
		DefaultHeat:         false,
		ThemePreset:         "AMBER",
		AccentHex:           "#E5A93C",
		SelectionHex:        "#4A90E2",
		BgHex:               "#141619",
		PanelHex:            "#1A1D22",
		AsciiHex:            "#E2E8F0",
		NullHex:             "#4B5363",
		DefaultOverwrite:    true,
		BackupOnSave:        true,
		NewBufferSize:       256,
		DefaultLittleEndian: true,
		StringsMinLength:    4,
		EntropyBlockSize:    64,
		DisasmMaxInsts:      48,
		ZIPMaxDecompMiB:     checksum.DefaultZIPMaxDecompMiB,
		ZIPMaxCompRatio:     checksum.DefaultZIPMaxCompRatio,
		LeftDockWidth:       260,
		RightDockWidth:      290,
		BottomDockRatio:     0.28,
		ShowLeftDock:        true,
		ShowRightDock:       true,
		ShowBottomDock:      false,
		HighlightRules:      DefaultHighlightRules(),
	}
}

type colorPresetDef struct {
	Code         string
	Name         string
	AccentHex    string
	SelectionHex string
	BgHex        string
	PanelHex     string
	AsciiHex     string
	NullHex      string
}

var themePresets = [5]colorPresetDef{
	{
		Code:         "AMBER",
		Name:         "시그널 앰버 (기본)",
		AccentHex:    "#E5A93C",
		SelectionHex: "#4A90E2",
		BgHex:        "#141619",
		PanelHex:     "#1A1D22",
		AsciiHex:     "#E2E8F0",
		NullHex:      "#4B5363",
	},
	{
		Code:         "CYAN",
		Name:         "텍트로닉스 시안",
		AccentHex:    "#00D2FF",
		SelectionHex: "#3B82F6",
		BgHex:        "#0F141C",
		PanelHex:     "#151C28",
		AsciiHex:     "#E2E8F0",
		NullHex:      "#334155",
	},
	{
		Code:         "GREEN",
		Name:         "오실로스코프 그린",
		AccentHex:    "#50FA7B",
		SelectionHex: "#26A69A",
		BgHex:        "#0D1110",
		PanelHex:     "#141A18",
		AsciiHex:     "#D1FAE5",
		NullHex:      "#2D3F39",
	},
	{
		Code:         "CRIMSON",
		Name:         "택티컬 크림슨",
		AccentHex:    "#FF5555",
		SelectionHex: "#8B5CF6",
		BgHex:        "#141114",
		PanelHex:     "#1D181D",
		AsciiHex:     "#F3E8EE",
		NullHex:      "#453745",
	},
	{
		Code:         "ICE",
		Name:         "프로스트 아이스",
		AccentHex:    "#88C0D0",
		SelectionHex: "#5E81AC",
		BgHex:        "#1C2028",
		PanelHex:     "#242933",
		AsciiHex:     "#ECEFF4",
		NullHex:      "#4C566A",
	},
}

var (
	accentSwatches    = [8]string{"#E5A93C", "#00D2FF", "#50FA7B", "#FF5555", "#BD93F9", "#FF79C6", "#F1FA8C", "#88C0D0"}
	selectionSwatches = [8]string{"#4A90E2", "#3B82F6", "#26A69A", "#8B5CF6", "#5E81AC", "#E06C75", "#D19A66", "#10B981"}
	bgSwatches        = [8]string{"#141619", "#0B0D10", "#0F141C", "#0D1110", "#141114", "#18181B", "#1C2028", "#1E1E2E"}
	panelSwatches     = [8]string{"#1A1D22", "#12151A", "#151C28", "#141A18", "#1D181D", "#202026", "#242933", "#27273A"}
	asciiSwatches     = [8]string{"#E2E8F0", "#FFFFFF", "#A3BE8C", "#88C0D0", "#EBCB8B", "#D1FAE5", "#F3E8EE", "#93C5FD"}
	nullSwatches      = [8]string{"#4B5363", "#2D3748", "#334155", "#2D3F39", "#453745", "#4C566A", "#52525B", "#64748B"}
)

// SettingsUIState holds interactive widgets for the 2-column Settings Tab.
type SettingsUIState struct {
	ActiveCategory int // 0: 화면 및 레이아웃, 1: 색상 및 테마, 2: 편집 및 파일 보호, 3: 분석기 및 디스어셈블러
	catBtns        [4]widget.Clickable
	scrollList     widget.List

	// Category 0: Viewport & Layout
	btnCols        [4]widget.Clickable // 8, 16, 24, 32
	btnGroups      [4]widget.Clickable // 1, 2, 4, 8
	btnBases       [3]widget.Clickable // HEX, DEC, OCT
	btnHexCase     [2]widget.Clickable // Upper, Lower
	btnFontSmaller widget.Clickable
	btnFontLarger  widget.Clickable
	btnFontReset   widget.Clickable
	btnShowASCII   widget.Clickable
	btnShowMinimap widget.Clickable
	btnShowGrid    widget.Clickable
	btnDefaultHeat widget.Clickable

	// Category 1: Colors & Theme Studio
	btnThemes          [5]widget.Clickable
	btnAccentSwatches  [8]widget.Clickable
	btnSelectSwatches  [8]widget.Clickable
	btnBgSwatches      [8]widget.Clickable
	btnPanelSwatches   [8]widget.Clickable
	btnAsciiSwatches   [8]widget.Clickable
	btnNullSwatches    [8]widget.Clickable
	customColorEd      [6]widget.Editor
	btnApplyCustomCol  [6]widget.Clickable
	btnResetColorsOnly widget.Clickable

	// Category 2: Editing & Safety
	btnEditMode     [2]widget.Clickable // Overwrite, Insert
	btnBackupOnSave widget.Clickable
	btnNewBufSizes  [4]widget.Clickable // 256B, 512B, 1KB, 4KB

	// Category 3: Forensics, Disassembler & ZIP Deflate Safety Limits
	btnEndian        [2]widget.Clickable // LE, BE
	btnStrMinLens    [4]widget.Clickable // 3, 4, 6, 8
	btnEntropyBlocks [4]widget.Clickable // 32, 64, 128, 256
	btnDisasmCounts  [4]widget.Clickable // 24, 48, 96, 128
	btnZIPDecompOpts [4]widget.Clickable // 8, 32, 64, 128 MiB
	btnZIPRatioOpts  [4]widget.Clickable // 20, 50, 100, 250
	zipDecompEd      widget.Editor
	zipRatioEd       widget.Editor
	btnApplyZIPLimit widget.Clickable
	btnResetZIPLimit widget.Clickable
	zipLimitMsg      string

	// Custom Byte Highlight Rules (Auto-Colorizer) Controls
	hlNameEd     widget.Editor
	hlSpecEd     widget.Editor
	hlColorIdx   int
	btnHLColor   widget.Clickable
	btnHLAdd     widget.Clickable
	hlToggleBtns []widget.Clickable
	hlDelBtns    []widget.Clickable
	hlMsg        string

	// Windows Explorer Context Menu (HKCU)
	btnExplorerCtxMenu widget.Clickable
	explorerMenuReg    bool
	explorerMenuMsg    string

	// Bottom Sidebar Actions
	btnClearRecent   widget.Clickable
	btnResetDefaults widget.Clickable
}

var (
	settingColsOptions      = [4]int{8, 16, 24, 32}
	settingGroupOptions     = [4]int{1, 2, 4, 8}
	settingBaseOptions      = [3]string{"HEX", "DEC", "OCT"}
	settingNewBufSizeOpts   = [4]int{256, 512, 1024, 4096}
	settingNewBufSizeLabels = [4]string{"256 B", "512 B", "1 KB", "4 KB"}
	settingStrMinOpts       = [4]int{3, 4, 6, 8}
	settingEntropyBlkOpts   = [4]int{32, 64, 128, 256}
	settingDisasmCntOpts    = [4]int{24, 48, 96, 128}
	settingZIPDecompMiBOpts = [4]int{8, 32, 64, 128}
	settingZIPRatioOpts     = [4]int{20, 50, 100, 250}
)

func parseHexColor(hexStr string, fallback color.NRGBA) (color.NRGBA, string, bool) {
	cleaned := strings.TrimSpace(strings.ToUpper(hexStr))
	cleaned = strings.TrimPrefix(cleaned, "#")
	cleaned = strings.TrimPrefix(cleaned, "0X")
	if len(cleaned) != 6 {
		return fallback, fmt.Sprintf("#%02X%02X%02X", fallback.R, fallback.G, fallback.B), false
	}
	v, err := strconv.ParseUint(cleaned, 16, 32)
	if err != nil {
		return fallback, fmt.Sprintf("#%02X%02X%02X", fallback.R, fallback.G, fallback.B), false
	}
	col := color.NRGBA{
		A: 0xFF,
		R: uint8(v >> 16),
		G: uint8(v >> 8),
		B: uint8(v),
	}
	return col, "#" + cleaned, true
}

func (ws *WorkstationApp) settingsFilePath() string {
	return filepath.Join(ws.RootDir, "configs", "user_settings.json")
}

func (ws *WorkstationApp) loadSettings() {
	ws.SettingsUI.scrollList.Axis = layout.Vertical
	for i := range ws.SettingsUI.customColorEd {
		ws.SettingsUI.customColorEd[i].SingleLine = true
		ws.SettingsUI.customColorEd[i].Submit = true
	}
	ws.SettingsUI.zipDecompEd.SingleLine = true
	ws.SettingsUI.zipDecompEd.Submit = true
	ws.SettingsUI.zipRatioEd.SingleLine = true
	ws.SettingsUI.zipRatioEd.Submit = true
	ws.SettingsUI.hlNameEd.SingleLine = true
	ws.SettingsUI.hlNameEd.Submit = true
	ws.SettingsUI.hlSpecEd.SingleLine = true
	ws.SettingsUI.hlSpecEd.Submit = true
	ws.SettingsUI.explorerMenuReg = platform.IsExplorerContextMenuRegistered()

	s := DefaultSettings()
	if raw, err := os.ReadFile(ws.settingsFilePath()); err == nil {
		s = LoadSettingsFromJSON(raw)
	}
	s = sanitizeSettings(s)
	ws.ApplySettings(s, false)
	ws.syncColorEditorsFromSettings()
}

// LoadSettingsFromJSON decodes user settings JSON, safely migrating missing fields to defaults
// and sanitizing out-of-range or invalid values.
func LoadSettingsFromJSON(raw []byte) WorkstationSettings {
	s := DefaultSettings()
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &s)
	}
	return sanitizeSettings(s)
}

// ValidateZIPSettingsInput parses and validates raw text inputs for ZIP Deflate limits.
func ValidateZIPSettingsInput(decompMiBStr, ratioStr string) (int, int, error) {
	d, err := strconv.Atoi(strings.TrimSpace(decompMiBStr))
	if err != nil {
		return 0, 0, fmt.Errorf("최대 비압축 출력 크기는 정수(MiB)여야 합니다: %q", decompMiBStr)
	}
	r, err := strconv.Atoi(strings.TrimSpace(ratioStr))
	if err != nil {
		return 0, 0, fmt.Errorf("최대 압축비는 정수(N:1)여야 합니다: %q", ratioStr)
	}
	if _, err := checksum.ValidateZIPLimits(d, r); err != nil {
		return 0, 0, err
	}
	return d, r, nil
}

// ChecksumOptionsSnapshot returns an immutable checksum.InspectOptions snapshot from current settings.
func (s WorkstationSettings) ChecksumOptionsSnapshot() checksum.InspectOptions {
	opts, err := checksum.ValidateZIPLimits(s.ZIPMaxDecompMiB, s.ZIPMaxCompRatio)
	if err != nil {
		return checksum.DefaultInspectOptions()
	}
	return opts
}

func (ws *WorkstationApp) syncColorEditorsFromSettings() {
	s := ws.Settings
	ws.SettingsUI.customColorEd[0].SetText(s.AccentHex)
	ws.SettingsUI.customColorEd[1].SetText(s.SelectionHex)
	ws.SettingsUI.customColorEd[2].SetText(s.BgHex)
	ws.SettingsUI.customColorEd[3].SetText(s.PanelHex)
	ws.SettingsUI.customColorEd[4].SetText(s.AsciiHex)
	ws.SettingsUI.customColorEd[5].SetText(s.NullHex)
	ws.SettingsUI.zipDecompEd.SetText(strconv.Itoa(s.ZIPMaxDecompMiB))
	ws.SettingsUI.zipRatioEd.SetText(strconv.Itoa(s.ZIPMaxCompRatio))
}

func sanitizeSettings(s WorkstationSettings) WorkstationSettings {
	def := DefaultSettings()
	switch s.BytesPerRow {
	case 8, 16, 24, 32:
	default:
		s.BytesPerRow = def.BytesPerRow
	}
	switch s.GroupSize {
	case 1, 2, 4, 8:
	default:
		s.GroupSize = def.GroupSize
	}
	switch s.AddressBase {
	case "HEX", "DEC", "OCT":
	default:
		s.AddressBase = def.AddressBase
	}
	if s.MonoFontSize < 10 || s.MonoFontSize > 18 {
		s.MonoFontSize = def.MonoFontSize
	}
	switch s.NewBufferSize {
	case 256, 512, 1024, 4096:
	default:
		s.NewBufferSize = def.NewBufferSize
	}
	if s.StringsMinLength < 3 || s.StringsMinLength > 32 {
		s.StringsMinLength = def.StringsMinLength
	}
	switch s.EntropyBlockSize {
	case 32, 64, 128, 256, 512:
	default:
		s.EntropyBlockSize = def.EntropyBlockSize
	}
	switch s.DisasmMaxInsts {
	case 24, 48, 96, 128:
	default:
		s.DisasmMaxInsts = def.DisasmMaxInsts
	}
	if s.ThemePreset == "" {
		s.ThemePreset = "AMBER"
	}
	_, s.AccentHex, _ = parseHexColor(s.AccentHex, ARGB(0xFFE5A93C))
	_, s.SelectionHex, _ = parseHexColor(s.SelectionHex, ARGB(0xFF4A90E2))
	_, s.BgHex, _ = parseHexColor(s.BgHex, ARGB(0xFF141619))
	_, s.PanelHex, _ = parseHexColor(s.PanelHex, ARGB(0xFF1A1D22))
	_, s.AsciiHex, _ = parseHexColor(s.AsciiHex, ARGB(0xFFE2E8F0))
	_, s.NullHex, _ = parseHexColor(s.NullHex, ARGB(0xFF4B5363))
	if s.LeftDockWidth < 180 || s.LeftDockWidth > 540 {
		s.LeftDockWidth = def.LeftDockWidth
	}
	if s.RightDockWidth < 220 || s.RightDockWidth > 540 {
		s.RightDockWidth = def.RightDockWidth
	}
	if s.BottomDockRatio < 0.14 || s.BottomDockRatio > 0.62 {
		s.BottomDockRatio = def.BottomDockRatio
	}
	if s.ZIPMaxDecompMiB < checksum.MinZIPMaxDecompMiB || s.ZIPMaxDecompMiB > checksum.MaxZIPMaxDecompMiB {
		s.ZIPMaxDecompMiB = def.ZIPMaxDecompMiB
	}
	if s.ZIPMaxCompRatio < checksum.MinZIPMaxCompRatio || s.ZIPMaxCompRatio > checksum.MaxZIPMaxCompRatio {
		s.ZIPMaxCompRatio = def.ZIPMaxCompRatio
	}
	return s
}

func (ws *WorkstationApp) saveSettings() error {
	path := ws.settingsFilePath()
	raw, err := json.MarshalIndent(ws.Settings, "", "  ")
	if err != nil {
		return err
	}
	return patch.WriteFileAtomic(path, raw)
}

// ApplySettings applies s across InstrumentColors, Theme, open HexCanvases, and Forensic Panels in real time.
func (ws *WorkstationApp) ApplySettings(s WorkstationSettings, persist bool) {
	s = sanitizeSettings(s)
	ws.Settings = s

	InstrumentColors.SignalAmber, _, _ = parseHexColor(s.AccentHex, ARGB(0xFFE5A93C))
	InstrumentColors.LogicBlue, _, _ = parseHexColor(s.SelectionHex, ARGB(0xFF4A90E2))
	InstrumentColors.ChassisSlate, _, _ = parseHexColor(s.BgHex, ARGB(0xFF141619))
	InstrumentColors.BilletPanel, _, _ = parseHexColor(s.PanelHex, ARGB(0xFF1A1D22))
	InstrumentColors.BytePrintable, _, _ = parseHexColor(s.AsciiHex, ARGB(0xFFE2E8F0))
	InstrumentColors.ByteNull, _, _ = parseHexColor(s.NullHex, ARGB(0xFF4B5363))

	if ws.Theme != nil {
		ws.Theme.MonoFontSize = unit.Sp(s.MonoFontSize)
		if ws.Theme.Mat != nil {
			ws.Theme.Mat.Palette.Bg = InstrumentColors.ChassisSlate
			ws.Theme.Mat.Palette.ContrastBg = InstrumentColors.SignalAmber
			ws.Theme.Mat.Palette.ContrastFg = ContrastTextColor(InstrumentColors.SignalAmber)
		}
	}

	for _, hc := range ws.Canvases {
		ws.applyCanvasSettings(hc)
	}

	if ws.Panels != nil {
		ws.Panels.LittleEndian = s.DefaultLittleEndian
		ws.Panels.StringsMinLen = s.StringsMinLength
		ws.Panels.EntropyBlockSz = s.EntropyBlockSize
		ws.Panels.DisasmCount = s.DisasmMaxInsts
		ws.Panels.ForceResync()
		ws.Panels.Sync(ws.ActiveCanvas())
	}

	if persist {
		if err := ws.saveSettings(); err != nil {
			ws.StatusBanner = "설정 저장 실패: " + err.Error()
		}
	}
}

func (ws *WorkstationApp) applyCanvasSettings(hc *HexCanvas) {
	if hc == nil {
		return
	}
	s := ws.Settings
	hc.BytesPerRow = s.BytesPerRow
	hc.GroupSize = s.GroupSize
	hc.AddressBase = s.AddressBase
	hc.LowercaseHex = s.LowercaseHex
	hc.ShowASCII = s.ShowASCII
	if !hc.ShowASCII && hc.ActivePane == "ASCII" {
		hc.ActivePane = "HEX"
		hc.NibbleIndex = 0
	}
	hc.ShowMinimap = s.ShowMinimap
	hc.ShowGridLines = s.ShowGridLines
	hc.HeatmapMode = s.DefaultHeat
	hc.HighlightRules = CompileHighlightRules(s.HighlightRules)
	if hc.Buf != nil && hc.Buf.SourceKind == "RAM" {
		hc.OverwriteMode = true
	} else {
		hc.OverwriteMode = s.DefaultOverwrite
	}
	if hc.Buf != nil {
		hc.Buf.BackupOnSave = s.BackupOnSave
	}
}

func (ws *WorkstationApp) isColorEditorFocused(gtx C) bool {
	for i := range ws.SettingsUI.customColorEd {
		if gtx.Source.Focused(&ws.SettingsUI.customColorEd[i]) {
			return true
		}
	}
	return gtx.Source.Focused(&ws.SettingsUI.zipDecompEd) ||
		gtx.Source.Focused(&ws.SettingsUI.zipRatioEd) ||
		gtx.Source.Focused(&ws.SettingsUI.hlNameEd) ||
		gtx.Source.Focused(&ws.SettingsUI.hlSpecEd)
}

func (ws *WorkstationApp) handleSettingsInteractions(gtx C) {
	s := ws.Settings
	ui := &ws.SettingsUI
	changed := false
	syncEditors := false
	customBanner := ""

	for i := range ui.catBtns {
		if ui.catBtns[i].Clicked(gtx) {
			ui.ActiveCategory = i
			ui.scrollList.Position.First = 0
			ui.scrollList.Position.Offset = 0
		}
	}

	// Category 0: Viewport & Layout
	for i, cols := range settingColsOptions {
		if ui.btnCols[i].Clicked(gtx) {
			s.BytesPerRow = cols
			changed = true
		}
	}
	for i, grp := range settingGroupOptions {
		if ui.btnGroups[i].Clicked(gtx) {
			s.GroupSize = grp
			changed = true
		}
	}
	for i, base := range settingBaseOptions {
		if ui.btnBases[i].Clicked(gtx) {
			s.AddressBase = base
			changed = true
		}
	}
	if ui.btnHexCase[0].Clicked(gtx) {
		s.LowercaseHex = false
		changed = true
	}
	if ui.btnHexCase[1].Clicked(gtx) {
		s.LowercaseHex = true
		changed = true
	}
	if ui.btnFontSmaller.Clicked(gtx) {
		if s.MonoFontSize > 10 {
			s.MonoFontSize--
			changed = true
		} else {
			ws.StatusBanner = "최소 글자 크기(10 sp)입니다."
		}
	}
	if ui.btnFontLarger.Clicked(gtx) {
		if s.MonoFontSize < 18 {
			s.MonoFontSize++
			changed = true
		} else {
			ws.StatusBanner = "최대 글자 크기(18 sp)입니다."
		}
	}
	if ui.btnFontReset.Clicked(gtx) {
		s.MonoFontSize = 13
		changed = true
	}
	if ui.btnShowASCII.Clicked(gtx) {
		s.ShowASCII = !s.ShowASCII
		changed = true
	}
	if ui.btnShowMinimap.Clicked(gtx) {
		s.ShowMinimap = !s.ShowMinimap
		changed = true
	}
	if ui.btnShowGrid.Clicked(gtx) {
		s.ShowGridLines = !s.ShowGridLines
		changed = true
	}
	if ui.btnDefaultHeat.Clicked(gtx) {
		s.DefaultHeat = !s.DefaultHeat
		changed = true
	}

	// Category 1: Theme Presets & Per-Element Color Swatches
	for i, preset := range themePresets {
		if ui.btnThemes[i].Clicked(gtx) {
			s.ThemePreset = preset.Code
			s.AccentHex = preset.AccentHex
			s.SelectionHex = preset.SelectionHex
			s.BgHex = preset.BgHex
			s.PanelHex = preset.PanelHex
			s.AsciiHex = preset.AsciiHex
			s.NullHex = preset.NullHex
			changed = true
			syncEditors = true
		}
	}
	for i, hexCol := range accentSwatches {
		if ui.btnAccentSwatches[i].Clicked(gtx) {
			s.AccentHex = hexCol
			s.ThemePreset = "CUSTOM"
			changed = true
			syncEditors = true
		}
	}
	for i, hexCol := range selectionSwatches {
		if ui.btnSelectSwatches[i].Clicked(gtx) {
			s.SelectionHex = hexCol
			s.ThemePreset = "CUSTOM"
			changed = true
			syncEditors = true
		}
	}
	for i, hexCol := range bgSwatches {
		if ui.btnBgSwatches[i].Clicked(gtx) {
			s.BgHex = hexCol
			s.ThemePreset = "CUSTOM"
			changed = true
			syncEditors = true
		}
	}
	for i, hexCol := range panelSwatches {
		if ui.btnPanelSwatches[i].Clicked(gtx) {
			s.PanelHex = hexCol
			s.ThemePreset = "CUSTOM"
			changed = true
			syncEditors = true
		}
	}
	for i, hexCol := range asciiSwatches {
		if ui.btnAsciiSwatches[i].Clicked(gtx) {
			s.AsciiHex = hexCol
			s.ThemePreset = "CUSTOM"
			changed = true
			syncEditors = true
		}
	}
	for i, hexCol := range nullSwatches {
		if ui.btnNullSwatches[i].Clicked(gtx) {
			s.NullHex = hexCol
			s.ThemePreset = "CUSTOM"
			changed = true
			syncEditors = true
		}
	}

	for idx := 0; idx < 6; idx++ {
		applyCol := ui.btnApplyCustomCol[idx].Clicked(gtx)
		for {
			ev, ok := ui.customColorEd[idx].Update(gtx)
			if !ok {
				break
			}
			if _, isSub := ev.(widget.SubmitEvent); isSub {
				applyCol = true
			}
		}
		if applyCol {
			txt := ui.customColorEd[idx].Text()
			var parsedHex string
			var valid bool
			switch idx {
			case 0:
				_, parsedHex, valid = parseHexColor(txt, InstrumentColors.SignalAmber)
				if valid {
					s.AccentHex = parsedHex
				}
			case 1:
				_, parsedHex, valid = parseHexColor(txt, InstrumentColors.LogicBlue)
				if valid {
					s.SelectionHex = parsedHex
				}
			case 2:
				_, parsedHex, valid = parseHexColor(txt, InstrumentColors.ChassisSlate)
				if valid {
					s.BgHex = parsedHex
				}
			case 3:
				_, parsedHex, valid = parseHexColor(txt, InstrumentColors.BilletPanel)
				if valid {
					s.PanelHex = parsedHex
				}
			case 4:
				_, parsedHex, valid = parseHexColor(txt, InstrumentColors.BytePrintable)
				if valid {
					s.AsciiHex = parsedHex
				}
			case 5:
				_, parsedHex, valid = parseHexColor(txt, InstrumentColors.ByteNull)
				if valid {
					s.NullHex = parsedHex
				}
			}
			if !valid {
				ws.StatusBanner = fmt.Sprintf("색상 코드 형식 오류: '%s' (#RRGGBB 6자리 16진수를 입력하세요)", strings.TrimSpace(txt))
			} else {
				s.ThemePreset = "CUSTOM"
				changed = true
				syncEditors = true
			}
		}
	}

	if ui.btnResetColorsOnly.Clicked(gtx) {
		def := DefaultSettings()
		s.ThemePreset = def.ThemePreset
		s.AccentHex = def.AccentHex
		s.SelectionHex = def.SelectionHex
		s.BgHex = def.BgHex
		s.PanelHex = def.PanelHex
		s.AsciiHex = def.AsciiHex
		s.NullHex = def.NullHex
		changed = true
		syncEditors = true
	}

	// Category 2: Editing & Safety
	if ui.btnEditMode[0].Clicked(gtx) {
		s.DefaultOverwrite = true
		changed = true
	}
	if ui.btnEditMode[1].Clicked(gtx) {
		s.DefaultOverwrite = false
		changed = true
	}
	if ui.btnBackupOnSave.Clicked(gtx) {
		s.BackupOnSave = !s.BackupOnSave
		changed = true
	}
	for i, sz := range settingNewBufSizeOpts {
		if ui.btnNewBufSizes[i].Clicked(gtx) {
			s.NewBufferSize = sz
			changed = true
		}
	}

	// Category 3: Forensics & Disassembler
	if ui.btnEndian[0].Clicked(gtx) {
		s.DefaultLittleEndian = true
		changed = true
	}
	if ui.btnEndian[1].Clicked(gtx) {
		s.DefaultLittleEndian = false
		changed = true
	}
	for i, ml := range settingStrMinOpts {
		if ui.btnStrMinLens[i].Clicked(gtx) {
			s.StringsMinLength = ml
			changed = true
		}
	}
	for i, blk := range settingEntropyBlkOpts {
		if ui.btnEntropyBlocks[i].Clicked(gtx) {
			s.EntropyBlockSize = blk
			changed = true
		}
	}
	for i, cnt := range settingDisasmCntOpts {
		if ui.btnDisasmCounts[i].Clicked(gtx) {
			s.DisasmMaxInsts = cnt
			changed = true
		}
	}
	for i, mb := range settingZIPDecompMiBOpts {
		if ui.btnZIPDecompOpts[i].Clicked(gtx) {
			s.ZIPMaxDecompMiB = mb
			ui.zipLimitMsg = ""
			changed = true
			syncEditors = true
		}
	}
	for i, ratio := range settingZIPRatioOpts {
		if ui.btnZIPRatioOpts[i].Clicked(gtx) {
			s.ZIPMaxCompRatio = ratio
			ui.zipLimitMsg = ""
			changed = true
			syncEditors = true
		}
	}
	applyZIP := ui.btnApplyZIPLimit.Clicked(gtx)
	for {
		ev, ok := ui.zipDecompEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			applyZIP = true
		}
	}
	for {
		ev, ok := ui.zipRatioEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			applyZIP = true
		}
	}
	if applyZIP {
		d, r, err := ValidateZIPSettingsInput(ui.zipDecompEd.Text(), ui.zipRatioEd.Text())
		if err != nil {
			ui.zipLimitMsg = "검증 오류: " + err.Error()
		} else {
			s.ZIPMaxDecompMiB = d
			s.ZIPMaxCompRatio = r
			ui.zipLimitMsg = fmt.Sprintf("적용 완료: 최대 출력 %d MiB / 최대 압축비 %d:1", d, r)
			changed = true
			syncEditors = true
		}
	}
	if ui.btnResetZIPLimit.Clicked(gtx) {
		def := DefaultSettings()
		s.ZIPMaxDecompMiB = def.ZIPMaxDecompMiB
		s.ZIPMaxCompRatio = def.ZIPMaxCompRatio
		ui.zipLimitMsg = "ZIP Deflate 안전 제한을 기본값(32 MiB, 100:1)으로 복원했습니다."
		changed = true
		syncEditors = true
	}

	// Sidebar Maintenance Actions
	if ui.btnClearRecent.Clicked(gtx) {
		ws.RecentFiles = nil
		ws.recentFileMeta = nil
		ws.saveRecentFiles()
		ws.StatusBanner = "최근에 열었던 파일 기록을 모두 비웠습니다."
	}
	if ui.btnResetDefaults.Clicked(gtx) {
		s = DefaultSettings()
		ui.zipLimitMsg = ""
		changed = true
		syncEditors = true
		customBanner = "모든 설정을 초기 기본값으로 복원했습니다."
	}

	// Category 1 extra: Custom Byte Highlight Rules (Auto-Colorizer)
	if ui.btnHLColor.Clicked(gtx) {
		ui.hlColorIdx = (ui.hlColorIdx + 1) % len(bmColorPool)
	}
	addHLRule := ui.btnHLAdd.Clicked(gtx)
	for {
		ev, ok := ui.hlNameEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			addHLRule = true
		}
	}
	for {
		ev, ok := ui.hlSpecEd.Update(gtx)
		if !ok {
			break
		}
		if _, isSub := ev.(widget.SubmitEvent); isSub {
			addHLRule = true
		}
	}
	if addHLRule {
		if len(s.HighlightRules) >= 32 {
			ui.hlMsg = "하이라이트 규칙은 최대 32개까지 등록할 수 있습니다."
		} else if parsed, err := ParseHighlightRuleSpec(ui.hlSpecEd.Text()); err != nil {
			ui.hlMsg = err.Error()
		} else {
			name := strings.TrimSpace(ui.hlNameEd.Text())
			if name == "" {
				name = "Rule " + parsed.Describe()
			}
			parsed.Name = name
			c := ARGB(bmColorPool[ui.hlColorIdx%len(bmColorPool)])
			parsed.ColorHex = fmt.Sprintf("#%02X%02X%02X", c.R, c.G, c.B)
			parsed.Enabled = true
			s.HighlightRules = append(s.HighlightRules, parsed)
			ui.hlNameEd.SetText("")
			ui.hlSpecEd.SetText("")
			ui.hlMsg = fmt.Sprintf("규칙 추가 완료: %s (%s)", parsed.Name, parsed.Describe())
			changed = true
			customBanner = ui.hlMsg
		}
	}
	ui.hlToggleBtns = ensureClickSlice(ui.hlToggleBtns, len(s.HighlightRules))
	ui.hlDelBtns = ensureClickSlice(ui.hlDelBtns, len(s.HighlightRules))
	for i := 0; i < len(s.HighlightRules); i++ {
		if ui.hlToggleBtns[i].Clicked(gtx) {
			s.HighlightRules[i].Enabled = !s.HighlightRules[i].Enabled
			changed = true
			customBanner = fmt.Sprintf("하이라이트 규칙 '%s' 상태 변경됨", s.HighlightRules[i].Name)
		}
		if ui.hlDelBtns[i].Clicked(gtx) {
			rmName := s.HighlightRules[i].Name
			s.HighlightRules = append(s.HighlightRules[:i], s.HighlightRules[i+1:]...)
			changed = true
			customBanner = fmt.Sprintf("하이라이트 규칙 삭제됨: %s", rmName)
			break
		}
	}

	if ui.btnExplorerCtxMenu.Clicked(gtx) {
		target := !ui.explorerMenuReg
		exePath, _ := os.Executable()
		if err := platform.SetExplorerContextMenu(target, exePath); err != nil {
			ui.explorerMenuMsg = "오류: " + err.Error()
			ws.StatusBanner = ui.explorerMenuMsg
		} else {
			ui.explorerMenuReg = platform.IsExplorerContextMenuRegistered()
			if target {
				ui.explorerMenuMsg = "등록 완료: 탐색기에서 파일 우클릭 시 'AGY-HEX로 열기'가 표시됩니다."
			} else {
				ui.explorerMenuMsg = "해제 완료: 탐색기 우클릭 메뉴에서 AGY-HEX 항목을 제거했습니다."
			}
			ws.StatusBanner = ui.explorerMenuMsg
		}
	}

	if changed {
		ws.ApplySettings(s, false)
		if syncEditors {
			ws.syncColorEditorsFromSettings()
		}
		if err := ws.saveSettings(); err != nil {
			ws.StatusBanner = "설정 저장 실패: " + err.Error()
		} else if customBanner != "" {
			ws.StatusBanner = customBanner
		} else {
			ws.StatusBanner = "설정이 실시간으로 적용되어 자동 저장되었습니다."
		}
	}
}

// layoutSettingsPanel renders the 2-Column Commercial Preferences Studio (Frontend-Design Skill applied).
func (ws *WorkstationApp) layoutSettingsPanel(gtx C) D {
	ws.handleSettingsInteractions(gtx)
	p := InstrumentColors
	th := ws.Theme
	ui := &ws.SettingsUI

	FillRect(gtx, gtx.Constraints.Max, p.ChassisSlate)

	categories := [4]struct {
		Title string
		Sub   string
	}{
		{"화면 및 레이아웃", "열 개수 · 글자 크기 · 보조 패널"},
		{"색상 및 테마 커스텀", "5종 프리셋 · 6대 색상 직접 변경"},
		{"편집 및 파일 보호", "입력 모드 · .bak 백업 · 초기 크기"},
		{"분석기 및 디스어셈블러", "바이트 오더 · 문자열 · 엔트로피"},
	}

	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		// 1. Left Category Navigation Sidebar (240dp)
		layout.Rigid(func(gtx C) D {
			sideW := gtx.Dp(unit.Dp(240))
			gtx.Constraints.Min.X = sideW
			gtx.Constraints.Max.X = sideW
			FillRect(gtx, gtx.Constraints.Max, p.BilletPanel)

			return layout.Inset{Top: unit.Dp(20), Bottom: unit.Dp(18), Left: unit.Dp(14), Right: unit.Dp(14)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Inset{Left: unit.Dp(6), Bottom: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
							return DrawLabel(gtx, th, "환경 설정", unit.Sp(16), p.TextAlabaster, true)
						})
					}),
					layout.Rigid(func(gtx C) D {
						return layout.Inset{Left: unit.Dp(6), Bottom: unit.Dp(18)}.Layout(gtx, func(gtx C) D {
							return DrawLabel(gtx, th, "변경 사항은 즉시 화면에 반영됩니다", unit.Sp(11), p.TextMuted, false)
						})
					}),

					// Category Menu Cards
					layout.Rigid(func(gtx C) D {
						var items []layout.FlexChild
						for i := range categories {
							idx := i
							cat := categories[i]
							active := ui.ActiveCategory == idx
							items = append(items,
								layout.Rigid(func(gtx C) D {
									return ui.catBtns[idx].Layout(gtx, func(gtx C) D {
										pointer.CursorPointer.Add(gtx.Ops)
										itemH := gtx.Dp(unit.Dp(54))
										itemW := gtx.Constraints.Max.X
										rad := gtx.Dp(unit.Dp(8))
										bg := p.BilletPanel
										border := p.BilletPanel
										if active {
											bg = p.ChassisSlate
											border = p.SignalAmber
										} else if ui.catBtns[idx].Hovered() {
											bg = p.HeaderStrip
											border = p.HairlineRule
										}
										FillCardRRect(gtx, image.Rect(0, 0, itemW, itemH), rad, bg, border)
										if active {
											FillRRect(gtx, image.Rect(0, 8, 4, itemH-8), 2, p.SignalAmber)
										}
										layout.Inset{Top: unit.Dp(9), Left: unit.Dp(14), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
											return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
												layout.Rigid(func(gtx C) D {
													fg := p.TextSilver
													if active {
														fg = p.SignalAmber
													} else if ui.catBtns[idx].Hovered() {
														fg = p.TextAlabaster
													}
													return DrawLabel(gtx, th, cat.Title, unit.Sp(12.5), fg, active)
												}),
												layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
												layout.Rigid(func(gtx C) D {
													return DrawLabel(gtx, th, cat.Sub, unit.Sp(10.5), p.TextMuted, false)
												}),
											)
										})
										return D{Size: image.Pt(itemW, itemH)}
									})
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
							)
						}
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx, items...)
					}),

					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D { return DrawRuleH(gtx, p.HairlineRule) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ui.btnClearRecent, "최근 파일 기록 비우기", false, false)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawInstrumentButton(gtx, th, &ui.btnResetDefaults, "모든 설정 초기값 복원", false, true)
					}),
				)
			})
		}),

		layout.Rigid(func(gtx C) D { return DrawRuleV(gtx, p.HairlineRule) }),

		// 2. Right Main Content Area
		layout.Flexed(1, func(gtx C) D {
			return layout.Inset{Top: unit.Dp(20), Bottom: unit.Dp(20), Left: unit.Dp(28), Right: unit.Dp(28)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					// Top Live Preview Card
					layout.Rigid(func(gtx C) D {
						return ws.layoutLiveHexPreviewBox(gtx)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(18)}.Layout),

					// Category Section Heading
					layout.Rigid(func(gtx C) D {
						cat := categories[ui.ActiveCategory]
						return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Baseline}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return DrawLabel(gtx, th, cat.Title, unit.Sp(16), p.TextAlabaster, true)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
								layout.Rigid(func(gtx C) D {
									return DrawLabel(gtx, th, cat.Sub, unit.Sp(11.5), p.TextSilver, false)
								}),
							)
						})
					}),

					// Active Category Scrollable Form Cards
					layout.Flexed(1, func(gtx C) D {
						var rows []func(gtx C) D
						switch ui.ActiveCategory {
						case 0:
							rows = ws.buildViewportSettingsRows()
						case 1:
							rows = ws.buildColorSettingsRows()
						case 2:
							rows = ws.buildEditingSettingsRows()
						default:
							rows = ws.buildForensicsSettingsRows()
						}
						return ui.scrollList.Layout(gtx, len(rows), func(gtx C, i int) D {
							return rows[i](gtx)
						})
					}),
				)
			})
		}),
	)
}

// layoutLiveHexPreviewBox renders a rounded live preview card of the current font, hex case, grouping, and color palette.
func (ws *WorkstationApp) layoutLiveHexPreviewBox(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	s := ws.Settings

	sampleBytes := []byte{0x41, 0x47, 0x59, 0x01, 0x00, 0x00, 0x10, 0x26, 0x90, 0x90, 0xDE, 0xAD, 0xBE, 0xEF, 0xFF, 0x00}
	h := gtx.Dp(unit.Dp(58)) + gtx.Sp(th.MonoFontSize) + gtx.Dp(unit.Dp(6))
	w := gtx.Constraints.Max.X
	if w < 0 {
		w = 0
	}
	rad := gtx.Dp(unit.Dp(10))

	FillCardRRect(gtx, image.Rect(0, 0, w, h), rad, p.BilletPanel, p.HairlineRule)
	FillRRect(gtx, image.Rect(0, 10, 4, h-10), 2, p.SignalAmber)

	defer clip.Rect{Max: image.Pt(w, h)}.Push(gtx.Ops).Pop()
	layout.Inset{Top: unit.Dp(10), Bottom: unit.Dp(10), Left: unit.Dp(18), Right: unit.Dp(18)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Spacing: layout.SpaceBetween}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, "실시간 캔버스 & 색상 미리보기", unit.Sp(11.5), p.SignalAmber, true)
					}),
					layout.Rigid(func(gtx C) D {
						summary := fmt.Sprintf("%d열  ·  %d바이트 묶음  ·  %d sp  ·  테마 %s", s.BytesPerRow, s.GroupSize, s.MonoFontSize, s.ThemePreset)
						return DrawLabel(gtx, th, summary, unit.Sp(11), p.TextSilver, false)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(9)}.Layout),
			layout.Rigid(func(gtx C) D {
				addrStr := "00000100"
				if s.AddressBase == "DEC" {
					addrStr = "0000000256"
				} else if s.AddressBase == "OCT" {
					addrStr = "0000000400"
				}

				children := make([]layout.FlexChild, 0, 40)
				children = append(children,
					layout.Rigid(func(gtx C) D {
						return DrawMonoLabel(gtx, th, addrStr, th.MonoFontSize, p.SignalAmber, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(18)}.Layout),
				)

				for i, bVal := range sampleBytes {
					idx := i
					bv := bVal
					if idx > 0 && s.GroupSize > 0 && idx%s.GroupSize == 0 {
						children = append(children, layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout))
					}
					children = append(children, layout.Rigid(func(gtx C) D {
						hexFmt := "%02X"
						if s.LowercaseHex {
							hexFmt = "%02x"
						}
						txt := fmt.Sprintf(hexFmt, bv)
						fg := ClassifyByteColor(bv, idx == 2)
						return layout.Inset{Left: unit.Dp(3), Right: unit.Dp(3), Top: unit.Dp(1), Bottom: unit.Dp(1)}.Layout(gtx, func(gtx C) D {
							if idx == 0 {
								return layout.Stack{}.Layout(gtx,
									layout.Expanded(func(gtx C) D {
										FillCardRRect(gtx, image.Rectangle{Max: gtx.Constraints.Min}, 3, BlendOpaque(p.ChassisSlate, p.SignalAmber, 0.30), p.SignalAmber)
										return D{Size: gtx.Constraints.Min}
									}),
									layout.Stacked(func(gtx C) D {
										return layout.Inset{Left: unit.Dp(3), Right: unit.Dp(3)}.Layout(gtx, func(gtx C) D {
											return DrawMonoLabel(gtx, th, txt, th.MonoFontSize, ARGB(0xFFFFFFFF), true)
										})
									}),
								)
							}
							if idx >= 10 && idx <= 13 {
								return layout.Stack{}.Layout(gtx,
									layout.Expanded(func(gtx C) D {
										FillRRect(gtx, image.Rectangle{Max: gtx.Constraints.Min}, 3, WithAlpha(p.LogicBlue, 90))
										return D{Size: gtx.Constraints.Min}
									}),
									layout.Stacked(func(gtx C) D {
										return layout.Inset{Left: unit.Dp(3), Right: unit.Dp(3)}.Layout(gtx, func(gtx C) D {
											return DrawMonoLabel(gtx, th, txt, th.MonoFontSize, fg, false)
										})
									}),
								)
							}
							return DrawMonoLabel(gtx, th, txt, th.MonoFontSize, fg, idx == 2)
						})
					}))
				}

				if s.ShowASCII {
					var asciiBuf strings.Builder
					asciiBuf.WriteByte('|')
					for _, bv := range sampleBytes {
						if bv >= 0x20 && bv <= 0x7E {
							asciiBuf.WriteByte(bv)
						} else {
							asciiBuf.WriteString("·")
						}
					}
					asciiBuf.WriteByte('|')
					asciiPreview := asciiBuf.String()
					children = append(children,
						layout.Rigid(layout.Spacer{Width: unit.Dp(20)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawMonoLabel(gtx, th, asciiPreview, th.MonoFontSize, p.BytePrintable, false)
						}),
					)
				}
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, children...)
			}),
		)
	})
	return D{Size: image.Pt(w, h)}
}

// drawSettingCard renders a rounded preference card (minimum 66dp, auto-expanding for multi-row controls)
// switching smoothly to a stacked layout on narrower viewports so descriptions and buttons never clip.
func (ws *WorkstationApp) drawSettingCard(gtx C, title, desc string, controls func(gtx C) D) D {
	return ws.drawSettingCardLayout(gtx, title, desc, false, controls)
}

func (ws *WorkstationApp) drawSettingCardStacked(gtx C, title, desc string, controls func(gtx C) D) D {
	return ws.drawSettingCardLayout(gtx, title, desc, true, controls)
}

func (ws *WorkstationApp) drawSettingCardLayout(gtx C, title, desc string, forceStack bool, controls func(gtx C) D) D {
	p := InstrumentColors
	th := ws.Theme
	minCardH := gtx.Dp(unit.Dp(66))
	cardW := gtx.Constraints.Max.X
	if cardW < 0 {
		cardW = 0
	}
	rad := gtx.Dp(unit.Dp(8))
	stacked := forceStack || cardW < gtx.Dp(unit.Dp(840))

	return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
		innerGtx := gtx
		innerGtx.Constraints.Min = image.Pt(cardW, minCardH)
		innerGtx.Constraints.Max = image.Pt(cardW, gtx.Dp(unit.Dp(520)))

		macro := op.Record(gtx.Ops)
		innerDims := layout.Inset{Top: unit.Dp(12), Bottom: unit.Dp(12), Left: unit.Dp(18), Right: unit.Dp(18)}.Layout(innerGtx, func(gtx C) D {
			if stacked {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return DrawLabel(gtx, th, title, unit.Sp(13), p.TextAlabaster, true)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawWrappedLabel(gtx, th, desc, unit.Sp(11), p.TextSilver, false)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(controls),
				)
			}
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle, Spacing: layout.SpaceBetween}.Layout(gtx,
				// Fixed-width Left Label Column (300dp) for crisp vertical alignment
				layout.Rigid(func(gtx C) D {
					lblW := gtx.Dp(unit.Dp(300))
					if lblW > gtx.Constraints.Max.X/2 {
						lblW = gtx.Constraints.Max.X / 2
					}
					gtx.Constraints.Min.X = lblW
					gtx.Constraints.Max.X = lblW
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawLabel(gtx, th, title, unit.Sp(13), p.TextAlabaster, true)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawWrappedLabel(gtx, th, desc, unit.Sp(11), p.TextSilver, false)
						}),
					)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
				// Right Control Group
				layout.Rigid(controls),
			)
		})
		call := macro.Stop()

		cardH := innerDims.Size.Y
		if cardH < minCardH {
			cardH = minCardH
		}
		FillCardRRect(gtx, image.Rect(0, 0, cardW, cardH), rad, p.BilletPanel, p.HairlineRule)
		call.Add(gtx.Ops)
		return D{Size: image.Pt(cardW, cardH)}
	})
}

func (ws *WorkstationApp) buildViewportSettingsRows() []func(gtx C) D {
	th := ws.Theme
	s := ws.Settings
	ui := &ws.SettingsUI

	return []func(gtx C) D{
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"한 줄 바이트 열 수",
				"Hex 및 ASCII 캔버스 한 줄에 표시할 바이트 개수를 선택합니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnCols[0], "8 열", s.BytesPerRow == 8)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnCols[1], "16 열 (표준)", s.BytesPerRow == 16)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnCols[2], "24 열", s.BytesPerRow == 24)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnCols[3], "32 열", s.BytesPerRow == 32)
						}),
					)
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"바이트 묶음 간격",
				"데이터 구조를 읽기 쉽게 일정 바이트마다 여백과 구분선을 표시합니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnGroups[0], "1 Byte", s.GroupSize == 1)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnGroups[1], "2 Bytes (Word)", s.GroupSize == 2)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnGroups[2], "4 Bytes (DWord)", s.GroupSize == 4)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnGroups[3], "8 Bytes (QWord)", s.GroupSize == 8)
						}),
					)
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"캔버스 글자 크기",
				fmt.Sprintf("현재 %d sp — 고정폭 16진수 폰트 크기와 줄 간격을 조절합니다.", s.MonoFontSize),
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnFontSmaller, " - 작게 ", false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnFontReset, fmt.Sprintf("현재 %d sp (기본 13sp)", s.MonoFontSize), s.MonoFontSize == 13)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnFontLarger, " + 크게 ", false)
						}),
					)
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"오프셋 주소 진법",
				"좌측 오프셋 열의 주소 표기 진법(16진수, 10진수, 8진수)을 선택합니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnBases[0], "HEX (16진수)", s.AddressBase == "HEX")
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnBases[1], "DEC (10진수)", s.AddressBase == "DEC")
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnBases[2], "OCT (8진수)", s.AddressBase == "OCT")
						}),
					)
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"16진수 영문 대/소문자 표기",
				"Hex 바이트 값의 알파벳(A~F)을 대문자 또는 소문자로 표시합니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnHexCase[0], "대문자 (0A..FF)", !s.LowercaseHex)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnHexCase[1], "소문자 (0a..ff)", s.LowercaseHex)
						}),
					)
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"우측 ASCII 텍스트 패널 표시",
				"Hex 행렬 오른쪽에 가독 가능한 ASCII 문자 영역을 함께 표시합니다.",
				func(gtx C) D {
					return DrawToggleSwitch(gtx, th, &ui.btnShowASCII, s.ShowASCII, "표시 중 (ON)", "숨김 (OFF)")
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"우측 바이너리 구조 미니맵 표시",
				"스크롤바 옆에 파일 전체의 바이트 분포와 북마크 위치를 미니맵으로 표시합니다.",
				func(gtx C) D {
					return DrawToggleSwitch(gtx, th, &ui.btnShowMinimap, s.ShowMinimap, "표시 중 (ON)", "숨김 (OFF)")
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"바이트 묶음 세로 구분선 & 히트맵 오버레이",
				"묶음 단위 세로 가이드라인과 바이트 크기별(0x00..0xFF) 배경 명암 히트맵을 설정합니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawToggleSwitch(gtx, th, &ui.btnShowGrid, s.ShowGridLines, "구분선 ON", "구분선 OFF")
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(22)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawToggleSwitch(gtx, th, &ui.btnDefaultHeat, s.DefaultHeat, "히트맵 ON", "히트맵 OFF")
						}),
					)
				},
			)
		},
	}
}

func (ws *WorkstationApp) buildColorSettingsRows() []func(gtx C) D {
	th := ws.Theme
	s := ws.Settings
	ui := &ws.SettingsUI

	return []func(gtx C) D{
		// 1. Visual Theme Presets Card
		func(gtx C) D {
			return ws.drawSettingCardStacked(gtx,
				"원클릭 전체 테마 프리셋",
				"배경·패널·커서·선택 영역이 조화롭게 구성된 5가지 테마를 즉시 적용합니다.",
				func(gtx C) D {
					if gtx.Constraints.Max.X < gtx.Dp(unit.Dp(820)) {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnThemes[0], themePresets[0].Name, s.ThemePreset == themePresets[0].Code) }),
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnThemes[1], themePresets[1].Name, s.ThemePreset == themePresets[1].Code) }),
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnThemes[2], themePresets[2].Name, s.ThemePreset == themePresets[2].Code) }),
								)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnThemes[3], themePresets[3].Name, s.ThemePreset == themePresets[3].Code) }),
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnThemes[4], themePresets[4].Name, s.ThemePreset == themePresets[4].Code) }),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx C) D { return DrawInstrumentButton(gtx, th, &ui.btnResetColorsOnly, "기본 색상 복원", false, false) }),
								)
							}),
						)
					}
					var children []layout.FlexChild
					for i := range themePresets {
						idx := i
						pr := themePresets[i]
						if idx > 0 {
							children = append(children, layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout))
						}
						children = append(children, layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnThemes[idx], pr.Name, s.ThemePreset == pr.Code)
						}))
					}
					children = append(children,
						layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ui.btnResetColorsOnly, "기본 색상 복원", false, false)
						}),
					)
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, children...)
				},
			)
		},

		// 2. Accent & Cursor Color
		func(gtx C) D {
			return ws.drawColorPickerCard(gtx,
				"포인트 및 커서 색상",
				"현재 커서, 활성 탭 상단 바, 수정된 바이트 강조 색상을 변경합니다.",
				s.AccentHex,
				accentSwatches[:],
				ui.btnAccentSwatches[:],
				&ui.customColorEd[0],
				&ui.btnApplyCustomCol[0],
			)
		},

		// 3. Selection Highlight Color
		func(gtx C) D {
			return ws.drawColorPickerCard(gtx,
				"선택 영역 하이라이트 색상",
				"마우스로 드래그하거나 검색된 바이트 블록의 배경 강조 색상을 변경합니다.",
				s.SelectionHex,
				selectionSwatches[:],
				ui.btnSelectSwatches[:],
				&ui.customColorEd[1],
				&ui.btnApplyCustomCol[1],
			)
		},

		// 4. Main Viewport Background Color
		func(gtx C) D {
			return ws.drawColorPickerCard(gtx,
				"메인 에디터 배경 색상",
				"Hex 및 ASCII 데이터가 표시되는 중앙 캔버스의 바탕 색상을 변경합니다.",
				s.BgHex,
				bgSwatches[:],
				ui.btnBgSwatches[:],
				&ui.customColorEd[2],
				&ui.btnApplyCustomCol[2],
			)
		},

		// 5. Dock & Sidebar Panel Color
		func(gtx C) D {
			return ws.drawColorPickerCard(gtx,
				"사이드바 및 패널 배경 색상",
				"좌측 구조체 트리, 우측 데이터 인스펙터, 하단 분석 콘솔의 배경 색상을 변경합니다.",
				s.PanelHex,
				panelSwatches[:],
				ui.btnPanelSwatches[:],
				&ui.customColorEd[3],
				&ui.btnApplyCustomCol[3],
			)
		},

		// 6. Printable ASCII Byte Text Color
		func(gtx C) D {
			return ws.drawColorPickerCard(gtx,
				"일반 바이트 및 ASCII 글자 색상",
				"가독 가능한 일반 바이트(0x20..0x7E)와 기본 데이터의 글자 색상을 변경합니다.",
				s.AsciiHex,
				asciiSwatches[:],
				ui.btnAsciiSwatches[:],
				&ui.customColorEd[4],
				&ui.btnApplyCustomCol[4],
			)
		},

		// 7. Null Byte (0x00) Color
		func(gtx C) D {
			return ws.drawColorPickerCard(gtx,
				"0x00 (Null 패딩) 바이트 색상",
				"빈 영역인 0x00 바이트가 실제 데이터와 섞이지 않도록 구분하는 색상을 변경합니다.",
				s.NullHex,
				nullSwatches[:],
				ui.btnNullSwatches[:],
				&ui.customColorEd[5],
				&ui.btnApplyCustomCol[5],
			)
		},

		// 8. Custom Byte Highlight Rules (Auto-Colorizer)
		func(gtx C) D {
			return ws.drawHighlightRulesCard(gtx)
		},
	}
}

func (ws *WorkstationApp) drawHighlightRulesCard(gtx C) D {
	p := InstrumentColors
	th := ws.Theme
	ui := &ws.SettingsUI
	rules := ws.Settings.HighlightRules

	return ws.drawSettingCardStacked(gtx,
		"커스텀 바이트 하이라이트 규칙 (Auto-Colorizer)",
		"특정 바이트(0x90), 범위(0x20-0x7E), 패턴(4D 5A)에 원하는 색상을 지정해 Hex 캔버스에서 실시간 강조합니다.",
		func(gtx C) D {
			ui.hlToggleBtns = ensureClickSlice(ui.hlToggleBtns, len(rules))
			ui.hlDelBtns = ensureClickSlice(ui.hlDelBtns, len(rules))
			rows := make([]layout.FlexChild, 0, len(rules)+3)
			for i := range rules {
				idx := i
				r := rules[i]
				col, _, _ := parseHexColor(r.ColorHex, p.SignalAmber)
				rows = append(rows, layout.Rigid(func(gtx C) D {
					return layout.Inset{Bottom: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								sz := gtx.Dp(unit.Dp(16))
								FillRRect(gtx, image.Rect(0, 0, sz, sz), gtx.Dp(unit.Dp(4)), col)
								return D{Size: image.Pt(sz, sz)}
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(180))
								return DrawLabel(gtx, th, r.Name, unit.Sp(11), p.TextAlabaster, r.Enabled)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Flexed(1, func(gtx C) D {
								return DrawMonoLabel(gtx, th, r.Describe(), unit.Sp(10.5), col, true)
							}),
							layout.Rigid(func(gtx C) D {
								lbl := "꺼짐"
								if r.Enabled {
									lbl = "활성"
								}
								return DrawInstrumentButton(gtx, th, &ui.hlToggleBtns[idx], lbl, false, r.Enabled)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D {
								return DrawInstrumentButton(gtx, th, &ui.hlDelBtns[idx], "삭제", false, false)
							}),
						)
					})
				}))
			}
			// Add New Rule Form
			rows = append(rows, layout.Rigid(func(gtx C) D {
				return layout.Inset{Top: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
					cName := bmColorNames[ui.hlColorIdx%len(bmColorNames)]
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawEditorBox(gtx, th, &ui.hlNameEd, "규칙 이름 (예: RET)", unit.Dp(130), false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawEditorBox(gtx, th, &ui.hlSpecEd, "0xC3 / 20-7E / 4D 5A", unit.Dp(150), true)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ui.btnHLColor, cName, false, false)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawInstrumentButton(gtx, th, &ui.btnHLAdd, "규칙 추가", true, false)
						}),
					)
				})
			}))
			if ui.hlMsg != "" {
				rows = append(rows, layout.Rigid(func(gtx C) D {
					return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
						return DrawLabel(gtx, th, ui.hlMsg, unit.Sp(10.5), p.DiagTeal, false)
					})
				}))
			}
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
		},
	)
}

func (ws *WorkstationApp) drawColorPickerCard(
	gtx C,
	title, desc, currentHex string,
	swatches []string,
	swatchBtns []widget.Clickable,
	ed *widget.Editor,
	applyBtn *widget.Clickable,
) D {
	p := InstrumentColors
	th := ws.Theme

	return ws.drawSettingCardStacked(gtx, title, desc, func(gtx C) D {
		var children []layout.FlexChild

		// 1. 8 Rounded Color Chip Swatches (26x26dp)
		for i := 0; i < len(swatches) && i < len(swatchBtns); i++ {
			idx := i
			swHex := swatches[i]
			swCol, _, _ := parseHexColor(swHex, p.SignalAmber)
			selected := strings.EqualFold(currentHex, swHex)

			children = append(children,
				layout.Rigid(func(gtx C) D {
					return swatchBtns[idx].Layout(gtx, func(gtx C) D {
						pointer.CursorPointer.Add(gtx.Ops)
						sz := gtx.Dp(unit.Dp(26))
						rad := gtx.Dp(unit.Dp(6))
						borderCol := p.HairlineRule
						if selected {
							borderCol = ARGB(0xFFFFFFFF)
						} else if swatchBtns[idx].Hovered() {
							borderCol = p.SignalAmber
						}
						FillCardRRect(gtx, image.Rect(0, 0, sz, sz), rad, swCol, borderCol)
						if selected {
							StrokeBox1px(gtx, image.Rect(2, 2, sz-2, sz-2), ARGB(0xFF000000))
						}
						return D{Size: image.Pt(sz, sz)}
					})
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
			)
		}

		// 2. Active Color Preview Chip + #RRGGBB Input + [적용]
		curCol, _, _ := parseHexColor(currentHex, p.SignalAmber)
		children = append(children,
			layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				sz := gtx.Dp(unit.Dp(26))
				rad := gtx.Dp(unit.Dp(6))
				FillCardRRect(gtx, image.Rect(0, 0, sz, sz), rad, curCol, p.SignalAmber)
				return D{Size: image.Pt(sz, sz)}
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawEditorBox(gtx, th, ed, "#RRGGBB", unit.Dp(88), true)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
			layout.Rigid(func(gtx C) D {
				return DrawInstrumentButton(gtx, th, applyBtn, "적용", true, false)
			}),
		)

		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, children...)
	})
}

func (ws *WorkstationApp) buildEditingSettingsRows() []func(gtx C) D {
	th := ws.Theme
	s := ws.Settings
	ui := &ws.SettingsUI

	return []func(gtx C) D{
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"기본 바이트 입력 모드",
				"키보드로 16진수나 문자를 입력할 때 기존 바이트를 덮어쓸지 새로 삽입할지 선택합니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnEditMode[0], "OVERWRITE (덮어쓰기)", s.DefaultOverwrite)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnEditMode[1], "INSERT (바이트 삽입)", !s.DefaultOverwrite)
						}),
					)
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"파일 저장 시 원본 자동 백업 (.bak)",
				"수정된 바이너리를 기존 파일에 덮어쓰기 저장할 때 원본을 .bak 파일로 자동 백업합니다.",
				func(gtx C) D {
					return DrawToggleSwitch(gtx, th, &ui.btnBackupOnSave, s.BackupOnSave, "자동 백업 사용 (ON)", "사용 안 함 (OFF)")
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"새 파일(+ 새 탭) 생성 기본 크기",
				"새 빈 바이너리 탭을 생성할 때 초기 할당할 0x00 바이트 버퍼의 크기를 지정합니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnNewBufSizes[0], settingNewBufSizeLabels[0], s.NewBufferSize == 256)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnNewBufSizes[1], settingNewBufSizeLabels[1], s.NewBufferSize == 512)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnNewBufSizes[2], settingNewBufSizeLabels[2], s.NewBufferSize == 1024)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnNewBufSizes[3], settingNewBufSizeLabels[3], s.NewBufferSize == 4096)
						}),
					)
				},
			)
		},
		func(gtx C) D {
			desc := "Windows 탐색기에서 모든 파일 우클릭 시 'AGY-HEX로 열기' 메뉴를 현재 사용자(HKCU)에 등록합니다 (관리자 권한 불필요)."
			if ui.explorerMenuMsg != "" {
				desc = ui.explorerMenuMsg
			}
			return ws.drawSettingCard(gtx,
				"Windows 탐색기 우클릭 메뉴 ('AGY-HEX로 열기')",
				desc,
				func(gtx C) D {
					if !platform.ExplorerContextMenuSupported() {
						return DrawLabel(gtx, th, "Windows 전용 기능", unit.Sp(11), InstrumentColors.TextMuted, false)
					}
					return DrawToggleSwitch(gtx, th, &ui.btnExplorerCtxMenu, ui.explorerMenuReg, "등록됨 (ON)", "미등록 (OFF)")
				},
			)
		},
	}
}

func (ws *WorkstationApp) buildForensicsSettingsRows() []func(gtx C) D {
	th := ws.Theme
	s := ws.Settings
	ui := &ws.SettingsUI

	return []func(gtx C) D{
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"Data Inspector 기본 바이트 오더",
				"다중 바이트 정수(int16~64) 및 부동소수점(float32/64) 해독 시 기본 엔디안 방식입니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnEndian[0], "Little Endian (x86/ARM 표준)", s.DefaultLittleEndian)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnEndian[1], "Big Endian (네트워크 표준)", !s.DefaultLittleEndian)
						}),
					)
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"문자열 추출기 최소 글자 수",
				"바이너리 내부에서 ASCII 및 UTF-16LE 문자열을 추출할 때 인정할 최소 연속 글자 수입니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnStrMinLens[0], "3 글자", s.StringsMinLength == 3)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnStrMinLens[1], "4 글자 (기본)", s.StringsMinLength == 4)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnStrMinLens[2], "6 글자", s.StringsMinLength == 6)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnStrMinLens[3], "8 글자", s.StringsMinLength == 8)
						}),
					)
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"섀넌 엔트로피 블록 분석 단위",
				"암호화·압축 영역을 탐지하는 엔트로피 히트맵의 블록당 샘플링 바이트 크기입니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnEntropyBlocks[0], "32 B", s.EntropyBlockSize == 32)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnEntropyBlocks[1], "64 B (기본)", s.EntropyBlockSize == 64)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnEntropyBlocks[2], "128 B", s.EntropyBlockSize == 128)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnEntropyBlocks[3], "256 B", s.EntropyBlockSize == 256)
						}),
					)
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCard(gtx,
				"디스어셈블러 디코딩 명령어 개수",
				"현재 커서 오프셋부터 한 번에 연속 디코딩하여 표시할 기계어 명령어 줄 수입니다.",
				func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnDisasmCounts[0], "24 개", s.DisasmMaxInsts == 24)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnDisasmCounts[1], "48 개 (기본)", s.DisasmMaxInsts == 48)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnDisasmCounts[2], "96 개", s.DisasmMaxInsts == 96)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return DrawChoicePill(gtx, th, &ui.btnDisasmCounts[3], "128 개", s.DisasmMaxInsts == 128)
						}),
					)
				},
			)
		},
		func(gtx C) D {
			return ws.drawSettingCardStacked(gtx,
				"ZIP Deflate 해제 안전 제한 (Zip-Bomb 방어)",
				fmt.Sprintf("ZIP 체크섬 검증 시 허용할 최대 비압축 출력 크기(%d~%d MiB)와 최대 압축비(%d:1~%d:1)입니다. 안전상 무제한 옵션은 제공하지 않습니다.",
					checksum.MinZIPMaxDecompMiB, checksum.MaxZIPMaxDecompMiB, checksum.MinZIPMaxCompRatio, checksum.MaxZIPMaxCompRatio),
				func(gtx C) D {
					p := InstrumentColors
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D { return DrawLabel(gtx, th, "출력 크기:", unit.Sp(11), p.TextSilver, false) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnZIPDecompOpts[0], "8 MiB", s.ZIPMaxDecompMiB == 8) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnZIPDecompOpts[1], "32 MiB (기본)", s.ZIPMaxDecompMiB == 32) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnZIPDecompOpts[2], "64 MiB", s.ZIPMaxDecompMiB == 64) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnZIPDecompOpts[3], "128 MiB", s.ZIPMaxDecompMiB == 128) }),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D { return DrawLabel(gtx, th, "최대 압축비:", unit.Sp(11), p.TextSilver, false) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnZIPRatioOpts[0], "20:1", s.ZIPMaxCompRatio == 20) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnZIPRatioOpts[1], "50:1", s.ZIPMaxCompRatio == 50) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnZIPRatioOpts[2], "100:1 (기본)", s.ZIPMaxCompRatio == 100) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawChoicePill(gtx, th, &ui.btnZIPRatioOpts[3], "250:1", s.ZIPMaxCompRatio == 250) }),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D { return DrawLabel(gtx, th, "직접 입력 (MiB):", unit.Sp(10.5), p.TextSilver, false) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawEditorBox(gtx, th, &ui.zipDecompEd, "32", unit.Dp(62), true) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawLabel(gtx, th, "압축비 (N:1):", unit.Sp(10.5), p.TextSilver, false) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawEditorBox(gtx, th, &ui.zipRatioEd, "100", unit.Dp(62), true) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawInstrumentButton(gtx, th, &ui.btnApplyZIPLimit, "적용", true, false) }),
								layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx C) D { return DrawInstrumentButton(gtx, th, &ui.btnResetZIPLimit, "기본값 복원", false, false) }),
							)
						}),
						layout.Rigid(func(gtx C) D {
							if ui.zipLimitMsg == "" {
								return D{}
							}
							return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
								col := p.SignalAmber
								if strings.HasPrefix(ui.zipLimitMsg, "검증 오류") {
									col = p.AlertRust
								}
								return DrawLabel(gtx, th, ui.zipLimitMsg, unit.Sp(10.5), col, true)
							})
						}),
					)
				},
			)
		},
	}
}
