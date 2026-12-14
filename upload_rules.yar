import "pe"

rule PE_Remote_Memory_And_APC {
    condition:
        pe.is_pe and
        pe.imports(pe.IMPORT_ANY, /^(kernel32|kernelbase)\.dll$/i, /^VirtualAllocEx$/) > 0 and
        pe.imports(pe.IMPORT_ANY, /^(kernel32|kernelbase)\.dll$/i, /^WriteProcessMemory$/) > 0 and
        pe.imports(pe.IMPORT_ANY, /^(kernel32|kernelbase)\.dll$/i, /^QueueUserAPC(2)?$/) > 0
}

rule PE_Keyboard_Hook_And_HTTP {
    condition:
        pe.is_pe and
        pe.imports(pe.IMPORT_ANY, /^user32\.dll$/i, /^SetWindowsHookEx[AW]$/) > 0 and
        pe.imports(pe.IMPORT_ANY, /^user32\.dll$/i, /^GetAsyncKeyState$/) > 0 and
        (pe.imports(pe.IMPORT_ANY, /^winhttp\.dll$/i, /^WinHttpSendRequest$/) > 0 or
         pe.imports(pe.IMPORT_ANY, /^wininet\.dll$/i, /^HttpSendRequest[AW]$/) > 0)
}

rule PE_Remote_Memory_And_Thread {
    condition:
        pe.is_pe and
        pe.imports(pe.IMPORT_ANY, /^(kernel32|kernelbase)\.dll$/i, /^(VirtualAllocEx|VirtualProtectEx)$/) > 0 and
        pe.imports(pe.IMPORT_ANY, /^(kernel32|kernelbase)\.dll$/i, /^WriteProcessMemory$/) > 0 and
        pe.imports(pe.IMPORT_ANY, /^(kernel32|kernelbase)\.dll$/i, /^CreateRemoteThread(Ex)?$/) > 0
}

rule PDF_OpenAction_And_JavaScript {
    strings:
        $header = "%PDF-"
        $open_action = /\/OpenAction[\x00\x09\x0a\x0c\x0d ()<>\[\]{}\/%]/
        $javascript = /\/JavaScript[\x00\x09\x0a\x0c\x0d ()<>\[\]{}\/%]/
    condition:
        $header at 0 and $open_action and $javascript
}

rule Office_VBA_Project_Member {
    strings:
        $types = "[Content_Types].xml"
        $vba = /(word|xl|ppt)\/vbaProject\.bin/ nocase
    condition:
        uint32(0) == 0x04034b50 and
        for any i in (1..#types) : (
            @types[i] >= 30 and uint32(@types[i] - 30) == 0x04034b50 and
            uint16(@types[i] - 4) == !types[i]
        ) and
        for any i in (1..#vba) : (
            @vba[i] >= 30 and uint32(@vba[i] - 30) == 0x04034b50 and
            uint16(@vba[i] - 4) == !vba[i]
        )
}

rule Script_PowerShell_Encoded_Command {
    strings:
        $invocation = /(^|\n)[ \t]{0,32}(powershell|pwsh)(\.exe)?[ \t][^\r\n]{0,100}-EncodedCommand[ \t]{1,8}[A-Za-z0-9+\/]{12,64}/ ascii wide nocase
    condition:
        text_candidate and $invocation
}

rule Script_JavaScript_Eval_Decoded_Text {
    strings:
        $invocation = /\beval[ \t]{0,12}\([ \t]{0,12}atob[ \t]{0,12}\(/ ascii wide
    condition:
        text_candidate and $invocation
}

rule Script_Shell_Download_To_Interpreter {
    strings:
        $invocation = /(^|\n)[ \t]{0,32}(curl|wget)[ \t][^\r\n|]{1,160}\|[ \t]{0,16}(\/bin\/)?(bash|sh)([ \t\r\n]|$)/ ascii
    condition:
        text_candidate and $invocation
}
