package templates

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"hex_editor_agy/internal/checksum"
)

// ParseTemplateAutoWithChecksums parses a JSON or .hexpat template against header/data bytes
// while resolving totalFileSize for dynamic range expressions (supporting 8MB+ files without full copy).
func ParseTemplateAutoWithChecksums(raw []byte, data []byte, totalFileSize int64) (string, []Field, []checksum.ChecksumSpec, error) {
	if totalFileSize < int64(len(data)) {
		totalFileSize = int64(len(data))
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", nil, nil, fmt.Errorf("빈 템플릿 파일입니다")
	}
	if trimmed[0] == '{' {
		return ParseCustomJSONTemplateWithChecksums(trimmed, data, totalFileSize)
	}
	src := string(raw)
	if IsCHeaderSource(src) {
		if rootName, hx, err := ConvertCHeaderToHexpat(src); err == nil {
			title, fields, specs, perr := ParseScriptTemplateWithChecksums(hx, data, totalFileSize)
			if perr == nil {
				if title == "" || title == "SCRIPT_TEMPLATE" {
					title = "C_HEADER:" + rootName
				}
				return title, fields, specs, nil
			}
		}
	}
	return ParseScriptTemplateWithChecksums(src, data, totalFileSize)
}

// ParseCustomJSONTemplateWithChecksums evaluates a JSON template and extracts any declared checksum specs.
func ParseCustomJSONTemplateWithChecksums(jsonBytes []byte, data []byte, totalFileSize int64) (string, []Field, []checksum.ChecksumSpec, error) {
	if totalFileSize < int64(len(data)) {
		totalFileSize = int64(len(data))
	}
	var spec CustomTemplateSpec
	if err := json.Unmarshal(jsonBytes, &spec); err != nil {
		return "", nil, nil, err
	}
	if len(spec.Fields) == 0 {
		return "", nil, nil, fmt.Errorf("템플릿에 정의된 필드(fields)가 없습니다")
	}
	var bo binary.ByteOrder = binary.LittleEndian
	defaultBig := false
	if strings.EqualFold(strings.TrimSpace(spec.Endian), "be") || strings.EqualFold(strings.TrimSpace(spec.Endian), "big") {
		bo = binary.BigEndian
		defaultBig = true
	}

	title := spec.Name
	if title == "" {
		title = "CUSTOM_JSON_TEMPLATE"
	}
	out := make([]Field, 0, len(spec.Fields)+1)
	out = append(out, Field{
		Name:     title,
		TypeName: "CustomTemplate",
		Offset:   0,
		Size:     minInt(len(data), 64),
		ValueStr: fmt.Sprintf("%d fields (%s)", len(spec.Fields), strings.ToUpper(spec.Endian)),
		Color:    0xFFE5A93C,
		Depth:    0,
	})

	type jsonFieldInfo struct {
		offset   int64
		size     int
		readOnly bool
	}
	fieldMap := make(map[string]jsonFieldInfo, len(spec.Fields))
	vars := make(map[string]scriptVal, len(spec.Fields))

	cursor := int64(0)
	for _, f := range spec.Fields {
		off := int64(f.Offset)
		if off < 0 {
			off = cursor
		}
		col := parseTemplateColor(f.Color, 0xFF56B6C2)
		sz := fieldByteSize(f.Type, f.Length)
		if sz <= 0 || off >= totalFileSize {
			continue
		}
		fullSz := int64(sz)
		if fullSz > totalFileSize-off {
			fullSz = totalFileSize - off
		}
		// Register field metadata even beyond the header slice (e.g. footer checksum in 8MB+ files)
		// so checksum declarations referencing footer fields resolve cleanly.
		fieldMap[f.Name] = jsonFieldInfo{offset: off, size: int(fullSz), readOnly: f.ReadOnly}
		cursor = off + fullSz

		if off < int64(len(data)) {
			readSz := int(fullSz)
			if readSz > len(data)-int(off) {
				readSz = len(data) - int(off)
			}
			valStr := decodeCustomField(data[int(off):int(off)+readSz], f.Type, bo)
			typeName := f.Type
			lowTyp := strings.ToLower(strings.TrimSpace(typeName))
			if defaultBig && readSz > 1 && lowTyp != "ascii" && lowTyp != "bytes" && !strings.HasSuffix(lowTyp, "_be") {
				typeName += "_be"
			}
			out = append(out, Field{
				Name:     f.Name,
				TypeName: typeName,
				Offset:   int(off),
				Size:     readSz,
				ValueStr: valStr,
				Color:    col,
				Depth:    1,
			})
			if numVal, ok := decodeNumericValue(data[int(off):int(off)+readSz], f.Type, bo); ok {
				vars[f.Name] = scriptVal{num: numVal}
			}
		}
	}

	if len(spec.Checksums) == 0 {
		return title, out, nil, nil
	}

	specs := make([]checksum.ChecksumSpec, 0, len(spec.Checksums))
	for idx, cs := range spec.Checksums {
		targetName := cs.Field
		if targetName == "" {
			targetName = fmt.Sprintf("checksum[%d]", idx)
		}
		declPath := fmt.Sprintf("%s.%s", title, targetName)
		outSpec := checksum.ChecksumSpec{
			TemplateName:  title,
			Path:          declPath,
			Label:         cs.Label,
			AlgorithmName: cs.Algorithm,
			BigEndian:     defaultBig,
			ReadOnly:      cs.ReadOnly,
		}
		if cs.Endian != "" {
			ed := strings.ToLower(strings.TrimSpace(cs.Endian))
			if ed == "be" || ed == "big" {
				outSpec.BigEndian = true
			} else if ed == "le" || ed == "little" {
				outSpec.BigEndian = false
			} else {
				outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: 알 수 없는 endian 값 %q", idx, cs.Endian)
				specs = append(specs, outSpec)
				continue
			}
		}

		// Resolve checksum field offset & width
		if cs.Field != "" {
			fi, ok := fieldMap[cs.Field]
			if !ok {
				outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: 참조한 필드 %q를 템플릿에서 찾을 수 없습니다", idx, cs.Field)
				specs = append(specs, outSpec)
				continue
			}
			outSpec.FieldOffset = fi.offset
			outSpec.FieldLength = fi.size
			if fi.readOnly {
				outSpec.ReadOnly = true
			}
		} else {
			offVal, err := evalJSONNumOrExpr(cs.Offset, vars, totalFileSize)
			if err != nil {
				outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: offset 계산 오류: %v", idx, err)
				specs = append(specs, outSpec)
				continue
			}
			outSpec.FieldOffset = offVal
			outSpec.FieldLength = cs.Width
		}
		if cs.Width > 0 {
			outSpec.FieldLength = cs.Width
		}

		// Resolve calculation range (start + length OR start + end)
		startVal, err := evalJSONNumOrExpr(cs.Start, vars, totalFileSize)
		if err != nil {
			outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: start 계산 오류: %v", idx, err)
			specs = append(specs, outSpec)
			continue
		}
		if cs.Length != nil && cs.End != nil {
			outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: length와 end를 동시에 지정할 수 없습니다", idx)
			specs = append(specs, outSpec)
			continue
		}
		var lenVal int64
		if cs.Length != nil {
			lenVal, err = evalJSONNumOrExpr(cs.Length, vars, totalFileSize)
			if err != nil {
				outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: length 계산 오류: %v", idx, err)
				specs = append(specs, outSpec)
				continue
			}
		} else if cs.End != nil {
			endVal, err := evalJSONNumOrExpr(cs.End, vars, totalFileSize)
			if err != nil {
				outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: end 계산 오류: %v", idx, err)
				specs = append(specs, outSpec)
				continue
			}
			diff, ok := checkedSub64(endVal, startVal)
			if !ok {
				outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: end - start 정수 오버플로", idx)
				specs = append(specs, outSpec)
				continue
			}
			lenVal = diff
		} else {
			outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: length 또는 end 중 하나를 지정해야 합니다", idx)
			specs = append(specs, outSpec)
			continue
		}

		outSpec.RangeOffset = startVal
		outSpec.RangeLength = lenVal
		if cs.ExcludeSelf != nil {
			outSpec.ExcludeSelf = *cs.ExcludeSelf
			outSpec.ExcludeSelfExplicit = true
		}

		// Optional Rocksoft custom CRC parameters (when Poly is specified or algorithm is custom-crc)
		algNorm := strings.ToUpper(strings.TrimSpace(cs.Algorithm))
		if cs.Poly != nil || algNorm == "CRC-CUSTOM" || algNorm == "CUSTOM-CRC" || algNorm == "CRC_CUSTOM" {
			polyVal, perr := evalJSONUint64OrExpr(cs.Poly, vars, totalFileSize)
			if perr != nil {
				outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: 커스텀 CRC poly 오류: %v", idx, perr)
				specs = append(specs, outSpec)
				continue
			}
			var initVal, xorVal uint64
			if cs.Init != nil {
				initVal, perr = evalJSONUint64OrExpr(cs.Init, vars, totalFileSize)
				if perr != nil {
					outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: 커스텀 CRC init 오류: %v", idx, perr)
					specs = append(specs, outSpec)
					continue
				}
			}
			if cs.XorOut != nil {
				xorVal, perr = evalJSONUint64OrExpr(cs.XorOut, vars, totalFileSize)
				if perr != nil {
					outSpec.DeclError = fmt.Sprintf("JSON checksum[%d]: 커스텀 CRC xorout 오류: %v", idx, perr)
					specs = append(specs, outSpec)
					continue
				}
			}
			bitWidth := cs.CRCWidth
			if bitWidth == 0 && outSpec.FieldLength > 0 {
				bitWidth = outSpec.FieldLength * 8
			}
			refIn := cs.RefIn != nil && *cs.RefIn
			refOut := cs.RefOut != nil && *cs.RefOut
			outSpec.CustomCRC = &checksum.CustomCRCParams{
				Width:  bitWidth,
				Poly:   polyVal,
				Init:   initVal,
				XorOut: xorVal,
				RefIn:  refIn,
				RefOut: refOut,
			}
		}
		specs = append(specs, outSpec)
	}

	return title, out, specs, nil
}

func evalJSONUint64OrExpr(v any, vars map[string]scriptVal, totalFileSize int64) (uint64, error) {
	if v == nil {
		return 0, fmt.Errorf("값이 비어 있습니다")
	}
	if s, ok := v.(string); ok {
		trimmed := strings.TrimSpace(s)
		if u, err := strconv.ParseUint(trimmed, 0, 64); err == nil {
			return u, nil
		}
	}
	iv, err := evalJSONNumOrExpr(v, vars, totalFileSize)
	if err != nil {
		return 0, err
	}
	return uint64(iv), nil
}

func evalJSONNumOrExpr(v any, vars map[string]scriptVal, totalFileSize int64) (int64, error) {
	if v == nil {
		return 0, fmt.Errorf("값이 비어 있습니다")
	}
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x > float64(math.MaxInt64/2) || x < float64(math.MinInt64/2) {
			return 0, fmt.Errorf("숫자 범위 초과")
		}
		return int64(x), nil
	case int:
		return int64(x), nil
	case int64:
		return x, nil
	case string:
		expr := strings.TrimSpace(x)
		if expr == "" {
			return 0, fmt.Errorf("빈 표현식")
		}
		if strings.EqualFold(expr, "eof") {
			return totalFileSize, nil
		}
		toks, err := tokenizeScript(expr)
		if err != nil {
			return 0, err
		}
		exprVars := make(map[string]scriptVal, len(vars)+4)
		for k, val := range vars {
			exprVars[k] = val
		}
		exprVars["eof"] = scriptVal{num: totalFileSize}
		exprVars["EOF"] = scriptVal{num: totalFileSize}
		exprVars["filesize"] = scriptVal{num: totalFileSize}
		vm := &scriptVM{
			toks:       toks,
			vars:       exprVars,
			totalSize:  totalFileSize,
			maxStep:    512,
			strictVars: true,
		}
		res, err := vm.evalExpr()
		if err != nil {
			return 0, err
		}
		if vm.peek().kind != tokEOF {
			return 0, fmt.Errorf("표현식 끝에 해석되지 않은 토큰 %q", vm.peek().val)
		}
		return res.num, nil
	default:
		return 0, fmt.Errorf("지원하지 않는 값 타입(%T)", v)
	}
}

func decodeNumericValue(slice []byte, typ string, bo binary.ByteOrder) (int64, bool) {
	n := len(slice)
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "uint8", "byte":
		if n >= 1 {
			return int64(slice[0]), true
		}
	case "int8":
		if n >= 1 {
			return int64(int8(slice[0])), true
		}
	case "uint16":
		if n >= 2 {
			return int64(bo.Uint16(slice[:2])), true
		}
	case "int16":
		if n >= 2 {
			return int64(int16(bo.Uint16(slice[:2]))), true
		}
	case "uint32":
		if n >= 4 {
			return int64(bo.Uint32(slice[:4])), true
		}
	case "int32":
		if n >= 4 {
			return int64(int32(bo.Uint32(slice[:4]))), true
		}
	case "uint64":
		if n >= 8 {
			u := bo.Uint64(slice[:8])
			if u <= math.MaxInt64 {
				return int64(u), true
			}
		}
	case "int64":
		if n >= 8 {
			return int64(bo.Uint64(slice[:8])), true
		}
	}
	return 0, false
}

// Checked 64-bit integer arithmetic helpers (prevent silent overflow in template range expressions).
func checkedAdd64(a, b int64) (int64, bool) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, false
	}
	return a + b, true
}

func checkedSub64(a, b int64) (int64, bool) {
	if (b < 0 && a > math.MaxInt64+b) || (b > 0 && a < math.MinInt64+b) {
		return 0, false
	}
	return a - b, true
}

func checkedMul64(a, b int64) (int64, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	if a == math.MinInt64 && b == -1 || b == math.MinInt64 && a == -1 {
		return 0, false
	}
	res := a * b
	if res/b != a {
		return 0, false
	}
	return res, true
}
