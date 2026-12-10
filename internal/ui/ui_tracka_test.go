package ui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hex_editor_agy/internal/buffer"
	"hex_editor_agy/internal/project"
)

func TestTrackA5SearchSpansAndBatchBookmarks(t *testing.T) {
	buf := buffer.New(bytes.Repeat([]byte("AGY-TEST-12345678"), 16), "")
	hc := NewHexCanvas(buf)

	spans := []HighlightSpan{
		{Offset: 0, Length: 8},
		{Offset: 17, Length: 8},
	}
	hc.SetSearchSpans(spans)
	if len(hc.SearchSpans) != 2 || hc.searchSpansRev != buf.GetRevision() {
		t.Fatalf("expected 2 search spans synced to rev %d, got %d (rev %d)",
			buf.GetRevision(), len(hc.SearchSpans), hc.searchSpansRev)
	}
	hc.ClearSearchSpans()
	if len(hc.SearchSpans) != 0 || hc.searchSpansRev != 0 {
		t.Fatalf("expected ClearSearchSpans to clear spans and rev, got %d / %d", len(hc.SearchSpans), hc.searchSpansRev)
	}

	// Batch bookmark dedup, bounds check, label truncation, and 64-item cap
	items := make([]buffer.Bookmark, 0, 80)
	items = append(items, buffer.Bookmark{Offset: -1, Length: 4, Label: "InvalidNeg"})
	items = append(items, buffer.Bookmark{Offset: buf.Len() + 10, Length: 4, Label: "InvalidOOB"})
	longLabel := strings.Repeat("가", 80)
	items = append(items, buffer.Bookmark{Offset: 0, Length: 4, Label: longLabel})
	items = append(items, buffer.Bookmark{Offset: 0, Length: 4, Label: "DuplicateSameSpan"})
	for i := 1; i <= 75; i++ {
		items = append(items, buffer.Bookmark{
			Offset: i,
			Length: 2,
			Label:  fmt.Sprintf("Match_%02d", i),
		})
	}

	added, skipped := addBatchBookmarks(buf, items)
	if added != maxBatchBookmarks {
		t.Fatalf("expected cap of %d batch bookmarks added, got %d (skipped=%d)", maxBatchBookmarks, added, skipped)
	}
	if skipped != len(items)-maxBatchBookmarks {
		t.Fatalf("expected %d skipped items, got %d", len(items)-maxBatchBookmarks, skipped)
	}

	snap := buf.BookmarksSnapshot()
	if len(snap) != maxBatchBookmarks {
		t.Fatalf("expected %d stored bookmarks, got %d", maxBatchBookmarks, len(snap))
	}
	if len([]rune(snap[0].Label)) > 48 {
		t.Fatalf("expected truncated bookmark label <= 48 runes, got %d", len([]rune(snap[0].Label)))
	}

	// Re-running the same batch must deduplicate all existing spans
	added2, skipped2 := addBatchBookmarks(buf, items[:10])
	if added2 != 0 || skipped2 != 10 {
		t.Fatalf("expected 0 added / 10 skipped on duplicate re-run, got added=%d skipped=%d", added2, skipped2)
	}
}

func TestTrackA6CooperativeCancelAndProgressReader(t *testing.T) {
	// 1. progressReaderAt emits monotonic percentage steps and aborts immediately on cancel
	ctx, cancel := context.WithCancel(context.Background())
	raw := make([]byte, 1000)
	var pcts []int
	pr := newProgressReaderAt(ctx, bytes.NewReader(raw), int64(len(raw)), 10, 90, func(pct int) {
		pcts = append(pcts, pct)
	})
	pr.minInterval = 0

	chunk := make([]byte, 200)
	for off := int64(0); off < 600; off += 200 {
		if n, err := pr.ReadAt(chunk, off); err != nil || n != 200 {
			t.Fatalf("ReadAt(%d) failed: n=%d err=%v", off, n, err)
		}
	}
	if len(pcts) < 3 {
		t.Fatalf("expected at least 3 progress callbacks, got %v", pcts)
	}
	for i := 1; i < len(pcts); i++ {
		if pcts[i] <= pcts[i-1] {
			t.Fatalf("expected strictly increasing progress values, got %v", pcts)
		}
	}

	cancel()
	n, err := pr.ReadAt(chunk, 600)
	if n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected (0, context.Canceled) after cancel, got (%d, %v)", n, err)
	}

	// 2. PanelsState cancellation helpers cleanly cancel active contexts and clear busy state
	ps := NewPanelsState()
	bufA := buffer.New(make([]byte, 64), "")
	bufB := buffer.New(make([]byte, 64), "")

	ctxA, cancelA := context.WithCancel(context.Background())
	ctxIOC, cancelIOC := context.WithCancel(context.Background())
	ctxCarve, cancelCarve := context.WithCancel(context.Background())
	ctxPE, cancelPE := context.WithCancel(context.Background())
	ctxYARA, cancelYARA := context.WithCancel(context.Background())

	ps.mu.Lock()
	ps.analysisCancel = cancelA
	ps.analysisTarget = bufA
	ps.bufAnalyzing = true
	ps.IsAnalyzing = true
	ps.analysisProgress = 42
	ps.analysisStage = "엔트로피 분석"
	ps.mu.Unlock()

	if analyzing, pct, stage := ps.AnalysisProgress(); !analyzing || pct != 42 || stage != "엔트로피 분석" {
		t.Fatalf("unexpected AnalysisProgress snapshot: (%v, %d, %q)", analyzing, pct, stage)
	}

	ps.IOC.mu.Lock()
	ps.IOC.cancel = cancelIOC
	ps.IOC.busy = true
	ps.IOC.busyBuf = bufA
	ps.IOC.mu.Unlock()

	ps.V35.mu.Lock()
	ps.V35.carveCancel = cancelCarve
	ps.V35.carveBusy = true
	ps.V35.carveBusyBuf = bufA
	ps.V35.peCancel = cancelPE
	ps.V35.peBusy = true
	ps.V35.peBusyBuf = bufB
	ps.V35.mu.Unlock()

	ps.V31.yaraMu.Lock()
	ps.V31.yaraCancel = cancelYARA
	ps.V31.yaraBusy = true
	ps.V31.yaraBusyBuf = bufA
	ps.V31.yaraMu.Unlock()

	// CancelForBuffer(bufA) must cancel workers targeting bufA while leaving bufB's PE scan untouched
	ps.CancelForBuffer(bufA)
	if ctxA.Err() == nil || ctxIOC.Err() == nil || ctxCarve.Err() == nil || ctxYARA.Err() == nil {
		t.Fatal("expected CancelForBuffer(bufA) to cancel all contexts targeting bufA")
	}
	if ctxPE.Err() != nil {
		t.Fatal("CancelForBuffer(bufA) must NOT cancel PE analysis targeting bufB")
	}
	if analyzing, _, _ := ps.AnalysisProgress(); analyzing {
		t.Fatal("expected IsAnalyzing=false after CancelForBuffer(bufA)")
	}

	// CancelPEAnalysis cancels the remaining bufB PE scan cleanly
	ps.CancelPEAnalysis()
	if ctxPE.Err() == nil {
		t.Fatal("expected CancelPEAnalysis to cancel PE context")
	}
	ps.V35.mu.Lock()
	peBusy := ps.V35.peBusy
	ps.V35.mu.Unlock()
	if peBusy {
		t.Fatal("expected peBusy=false after CancelPEAnalysis")
	}
}

func TestTrackA7ExternalFileChangeDetectDismissReload(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "watched.bin")
	orig := []byte("AGY_ORIGINAL_PAYLOAD_001")
	if err := os.WriteFile(fp, orig, 0644); err != nil {
		t.Fatalf("write initial file failed: %v", err)
	}

	buf, err := buffer.FromFile(fp)
	if err != nil {
		t.Fatalf("FromFile failed: %v", err)
	}
	ws := &WorkstationApp{
		RootDir: dir,
		Theme:   NewWorkstationTheme(),
		Panels:  NewPanelsState(),
	}
	ws.AddBufferTab(buf)
	defer ws.closeAllBuffers()

	hc := ws.ActiveCanvas()
	if hc == nil {
		t.Fatal("expected active canvas")
	}
	if hc.CheckExternalChange(true) {
		t.Fatal("expected no external change immediately after open")
	}

	// Simulate external modification with different content & bumped mtime
	updated := []byte("AGY_EXTERNAL_UPDATED_PAYLOAD_002!!")
	if err := os.WriteFile(fp, updated, 0644); err != nil {
		t.Fatalf("external write failed: %v", err)
	}
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(fp, future, future)

	if !hc.CheckExternalChange(true) || !hc.extChangeDetected || hc.extChangeDeleted {
		t.Fatalf("expected external modification detected, got detected=%v deleted=%v", hc.extChangeDetected, hc.extChangeDeleted)
	}

	// Dismissing suppresses the banner for this exact file state
	hc.DismissExternalChange()
	if hc.CheckExternalChange(true) {
		t.Fatal("expected dismissed external change to stay suppressed for unchanged modTime/size")
	}

	// A second external modification re-triggers detection
	updated2 := []byte("AGY_EXTERNAL_UPDATED_PAYLOAD_003_LONGER")
	if err := os.WriteFile(fp, updated2, 0644); err != nil {
		t.Fatalf("second external write failed: %v", err)
	}
	future2 := future.Add(5 * time.Second)
	_ = os.Chtimes(fp, future2, future2)
	if !hc.CheckExternalChange(true) {
		t.Fatal("expected second external modification to re-trigger alert")
	}

	// Reload from disk updates buffer contents and clears alert
	if err := ws.reloadTabFromDisk(hc); err != nil {
		t.Fatalf("reloadTabFromDisk failed: %v", err)
	}
	if !bytes.Equal(hc.Buf.Bytes(), updated2) {
		t.Fatalf("reloaded buffer mismatch: got %q want %q", hc.Buf.Bytes(), updated2)
	}
	if hc.CheckExternalChange(true) {
		t.Fatal("expected external change cleared after reloadTabFromDisk")
	}

	// External deletion detection + dismissal
	if err := os.Remove(fp); err != nil {
		t.Fatalf("remove file failed: %v", err)
	}
	if !hc.CheckExternalChange(true) || !hc.extChangeDeleted {
		t.Fatalf("expected external deletion detected, got detected=%v deleted=%v", hc.extChangeDetected, hc.extChangeDeleted)
	}
	hc.DismissExternalChange()
	if hc.CheckExternalChange(true) {
		t.Fatal("expected dismissed deletion alert to stay suppressed")
	}
}

func TestTrackB4WorkstationProjectSaveAndRestoreWithDriftWarning(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "sample1.bin")
	f2 := filepath.Join(dir, "sample2.bin")
	_ = os.WriteFile(f1, []byte("AGY\x01_SAMPLE_ONE_1234567890"), 0644)
	_ = os.WriteFile(f2, []byte("AGY\x01_SAMPLE_TWO_ABCDEFGHIJ"), 0644)

	b1, err := buffer.FromFile(f1)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := buffer.FromFile(f2)
	if err != nil {
		t.Fatal(err)
	}

	ws1 := &WorkstationApp{RootDir: dir, Theme: NewWorkstationTheme(), Panels: NewPanelsState()}
	ws1.AddBufferTab(b1)
	ws1.AddBufferTab(b2)
	defer ws1.closeAllBuffers()

	ws1.ActiveTab = 0
	ws1.Canvases[0].SelectRange(5, 6, 18)
	ws1.Canvases[0].Buf.AddBookmark(buffer.Bookmark{Offset: 5, Length: 6, Label: "KeySpan", Color: 0xFFE5A93C})
	ws1.Panels.DisasmArch = "ARM64"
	ws1.Panels.V31.yaraRuleEd.SetText(`rule test_b4 { strings: $s = "SAMPLE" condition: $s }`)
	ws1.SplitDiffMode = true
	ws1.SplitDiffTargetIdx = 1

	projPath := filepath.Join(dir, "analysis.agyproj")
	snap := ws1.buildProjectSnapshot("case_b4")
	if err := project.Save(projPath, snap); err != nil {
		t.Fatalf("project.Save failed: %v", err)
	}

	// Mutate f2 on disk before restoring to verify SHA-256 drift warning
	_ = os.WriteFile(f2, []byte("AGY\x01_SAMPLE_TWO_MODIFIED!!"), 0644)

	loaded, err := project.Load(projPath)
	if err != nil {
		t.Fatalf("project.Load failed: %v", err)
	}
	ws2 := &WorkstationApp{RootDir: dir, Theme: NewWorkstationTheme(), Panels: NewPanelsState()}
	defer ws2.closeAllBuffers()

	opened, warns := ws2.restoreProject(loaded)
	if opened != 2 {
		t.Fatalf("expected 2 tabs restored, got %d (warns=%v)", opened, warns)
	}
	if len(warns) == 0 || !strings.Contains(warns[0], "SHA-256") {
		t.Fatalf("expected SHA-256 drift warning for modified f2, got warns=%v", warns)
	}
	if ws2.Panels.DisasmArch != "ARM64" || !ws2.SplitDiffMode || ws2.SplitDiffTargetIdx != 1 {
		t.Fatalf("expected arch=ARM64 and SplitDiff restored, got arch=%s split=%v target=%d",
			ws2.Panels.DisasmArch, ws2.SplitDiffMode, ws2.SplitDiffTargetIdx)
	}
	bms := ws2.Canvases[0].Buf.BookmarksSnapshot()
	if len(bms) != 1 || bms[0].Label != "KeySpan" {
		t.Fatalf("expected restored bookmark 'KeySpan', got %+v", bms)
	}
}
