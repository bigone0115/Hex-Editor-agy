# AGY-HEX 동적 템플릿 체크섬 선언 가이드

AGY-HEX는 사용자 정의 `.json` 템플릿과 `.hexpat` 동적 스크립트에서 체크섬 필드를 명시적으로 선언하여, 기존 **체크섬 검사/복구 모달** 및 **Notion 마크다운 리포트**와 안전하게 연동할 수 있습니다.

> [!IMPORTANT]
> 템플릿을 로드하거나 파일을 여는 것만으로 바이트를 자동 수정하지 않습니다. 모든 복구는 체크섬 모달에서 계산 결과·오프셋·`기존 값 → 새 값` 미리보기 확인 후 사용자가 선택한 항목만 단일 Undo 트랜잭션으로 적용됩니다.

---

## 1. 지원 알고리즘 및 저장 폭

| 알고리즘 이름 | 별칭 | 저장 폭 |
| :--- | :--- | :---: |
| `CRC-32 (IEEE)` | `CRC-32`, `CRC32` | 4 bytes |
| `CRC-32C (Castagnoli)` | `CRC-32C`, `CRC32C` | 4 bytes |
| `Adler-32` | `ADLER32` | 4 bytes |
| `CRC-16/CCITT-FALSE` | `CRC-16`, `CRC16` | 2 bytes |
| `CRC-16/MODBUS` | `CRC16_MODBUS`, `CRC16_IBM` | 2 bytes |

---

## 2. JSON 템플릿 문법 (`.json`)

기존 `fields` 배열 외에 선택 사항으로 `checksums` 배열을 추가합니다. `start`, `length`, `end`에는 상수 또는 앞서 파싱된 필드 변수와 `size()`/`eof`를 활용한 산술식(`+`, `-`, `*`, `/`)을 사용할 수 있습니다.

```json
{
  "name": "MY_PACKET",
  "endian": "le",
  "fields": [
    { "name": "payload_len", "type": "uint32", "offset": 4 },
    { "name": "header_crc", "type": "uint32", "offset": 8, "readonly": false }
  ],
  "checksums": [
    {
      "field": "header_crc",
      "label": "패킷 전체 CRC-32",
      "algorithm": "CRC-32",
      "start": 0,
      "length": "12 + payload_len",
      "exclude_self": true,
      "endian": "le"
    }
  ]
}
```

---

## 3. 동적 스크립트 문법 (`.hexpat`)

필드 선언 이후 `checksum(...)` 구문을 추가합니다.

```text
name "MY_DYNAMIC_PACKET";
endian little;

char[4] magic;
u32 payload_len;
u32 packet_crc32;
bytes[payload_len] payload;

checksum(packet_crc32, "CRC-32", start=0, length=12 + payload_len, exclude_self=true, endian="little", label="패킷 CRC-32");
```

- `length=<expr>` 또는 `end=<expr>` 중 하나를 지정합니다(동시 지정 불가).
- 체크섬 필드가 계산 범위에 포함되는 경우 `exclude_self=true` 또는 `exclude_self=false`를 반드시 명시해야 합니다.
- `readonly=true`를 지정하면 검사만 수행하고 복구 적용을 차단합니다.

---

## 4. 안전 검증 및 차단 조건

- 체크섬 필드 또는 계산 범위가 파일 크기를 벗어나거나 음수 길이·정수 오버플로가 발생한 경우
- 알 수 없는 알고리즘이거나 필드 저장 폭과 알고리즘 크기가 불일치하는 경우
- 체크섬 필드가 계산 범위에 포함되는데 `exclude_self` 정책이 누락된 경우
- 두 개 이상의 체크섬 선언이 서로의 필드를 참조하는 **순환 의존** 또는 동일 오프셋 중복 선언이 감지된 경우
- `readonly: true` 제약이 설정된 필드 (검사 결과는 표시하되 복구 차단)
