// AGY-HEX v3.1 Sample YARA Rules (configs/sample_rules.yar)

rule AGY_Firmware_Header : firmware {
    meta:
        description = "AGY-HEX 내장 데모 펌웨어 헤더 및 시그니처 탐지"
    strings:
        $magic = { 41 47 59 01 }
        $rev   = "REV4" ascii
        $aes   = "AES-256" nocase
    condition:
        $magic and any of ($rev, $aes)
}

rule PE_Executable_Header : executable windows {
    meta:
        description = "Windows PE (MZ + PE00) 실행 파일 탐지"
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        @mz[1] == 0 and $pe
}

rule ELF_Executable_Header : executable linux {
    meta:
        description = "Linux ELF 바이너리 헤더 탐지"
    strings:
        $elf = { 7F 45 4C 46 }
    condition:
        @elf[1] == 0
}

rule ZIP_Or_Archive_Header : archive {
    meta:
        description = "ZIP / DOCX / JAR / APK PK 헤더 탐지"
    strings:
        $pk = { 50 4B 03 04 }
    condition:
        $pk
}

rule Embedded_URL_Or_Telemetry : network {
    meta:
        description = "바이너리 내부 HTTP/HTTPS URL 문자열 탐지"
    strings:
        $url = /https?:\/\/[a-zA-Z0-9._\/-]+/i
    condition:
        any of them
}
