use std::borrow::Cow;
use yara_x::mods::pe::Function;

const SOCKETS: &str = "wsock32.dll";
const AUTOMATION: &str = "oleaut32.dll";

/// The name of an imported function. YARA-X looks up numbers of wsock32.dll in the table of
/// ws2_32.dll and knows an old numbering of oleaut32.dll, so numbers that differ are named here.
pub fn function_name<'f>(library: &str, function: &'f Function) -> Cow<'f, str> {
    let number = function.ordinal;
    let named_here = if library.eq_ignore_ascii_case(SOCKETS) {
        number.and_then(socket_function)
    } else if library.eq_ignore_ascii_case(AUTOMATION) {
        number.and_then(automation_function)
    } else {
        None
    };
    named_here.unwrap_or_else(|| Cow::Borrowed(function.name()))
}

fn socket_function(number: u32) -> Option<Cow<'static, str>> {
    let name = match number {
        10 => "inet_addr",
        11 => "inet_ntoa",
        12 => "ioctlsocket",
        24 => "MigrateWinsockConfiguration",
        1000 => "WSApSetPostRoutine",
        1100 => "inet_network",
        1101 => "getnetbyname",
        1102 => "rcmd",
        1103 => "rexec",
        1104 => "rresvport",
        1105 => "sethostname",
        1106 => "dn_expand",
        1107 => "WSARecvEx",
        1108 => "s_perror",
        1109 => "GetAddressByNameA",
        1110 => "GetAddressByNameW",
        1111 => "EnumProtocolsA",
        1112 => "EnumProtocolsW",
        1113 => "GetTypeByNameA",
        1114 => "GetTypeByNameW",
        1115 => "GetNameByTypeA",
        1116 => "GetNameByTypeW",
        1117 => "SetServiceA",
        1118 => "SetServiceW",
        1119 => "GetServiceA",
        1120 => "GetServiceW",
        1130 => "NPLoadNameSpaces",
        1140 => "TransmitFile",
        1141 => "AcceptEx",
        1142 => "GetAcceptExSockaddrs",
        25..=50 | 58..=99 => return Some(Cow::Owned(format!("ord{number}"))),
        _ => return None,
    };
    Some(Cow::Borrowed(name))
}

fn automation_function(number: u32) -> Option<Cow<'static, str>> {
    let name = match number {
        144 => "BSTR_UserFree64",
        145 => "BSTR_UserMarshal64",
        151 => "BSTR_UserSize64",
        300 => "BSTR_UserUnmarshal64",
        301 => "DllCanUnloadNow",
        302 => "DllGetClassObject",
        320 => "DllRegisterServer",
        321 => "DllUnregisterServer",
        324 => "LPSAFEARRAY_UserFree64",
        328 => "LPSAFEARRAY_UserMarshal64",
        350 => "LPSAFEARRAY_UserSize64",
        351 => "LPSAFEARRAY_UserUnmarshal64",
        352 => "OACreateTypeLib2",
        353 => "SafeArrayAddRef",
        354 => "SafeArrayReleaseData",
        355 => "SafeArrayReleaseDescriptor",
        356 => "SysAddRefString",
        357 => "SysReleaseString",
        358 => "VARIANT_UserFree64",
        359 => "VARIANT_UserMarshal64",
        380 => "VARIANT_UserSize64",
        381 => "VARIANT_UserUnmarshal64",
        444 => "OaEnablePerUserTLibRegistration",
        445 => "HWND_UserFree",
        446 => "HWND_UserMarshal",
        447 => "HWND_UserSize",
        448 => "HWND_UserUnmarshal",
        449 => "HWND_UserFree64",
        450 => "HWND_UserMarshal64",
        451 => "HWND_UserSize64",
        452 => "HWND_UserUnmarshal64",
        500 => "OACleanup",
        _ => return None,
    };
    Some(Cow::Borrowed(name))
}
